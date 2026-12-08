from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.shortcuts import (
get_object_or_404,
redirect,
render,
)
from django.db.models import Q
from django.utils import timezone

from .forms import (
ThreatReportForm,
ThreatReportUpdateForm,
)
from .models import ThreatReport,ThreatCategory
from django.core.paginator import Paginator

from django.core.mail import send_mail

from .models import InvestigationNote
from .forms import InvestigationNoteForm

from .audit_utils import record_audit

@login_required
def create_report(request):

 if request.method == "POST":


    form = ThreatReportForm(
        request.POST,
        request.FILES
    )

    if form.is_valid():

        report = form.save(commit=False)

        report.submitted_by = request.user

        report.save()

        messages.success(
            request,
            "Threat report submitted successfully."
        )

        return redirect("my_reports")

 else:

    form = ThreatReportForm()

 return render(
    request,
    "reports/create_report.html",
    {
        "form": form
    }
 )


@login_required
def my_reports(request):

 reports = ThreatReport.objects.filter(
    submitted_by=request.user
 ).order_by("-created_at")

 return render(
    request,
    "reports/my_reports.html",
    {
        "reports": reports
    }
 )


@login_required
def security_dashboard(request):

    if not (
        request.user.is_superuser
        or request.user.profile.role in [
            "SECURITY",
            "ADMIN"
        ]
    ):
        return redirect("dashboard")

    # Get filter values
    search = request.GET.get("search", "").strip()
    status = request.GET.get("status", "")
    severity = request.GET.get("severity", "")

    # Get all reports
    all_reports = ThreatReport.objects.all()

    # Reports to display
    reports = all_reports

    # Search
    if search:
        reports = reports.filter(
            Q(title__icontains=search) |
            Q(description__icontains=search) |
            Q(affected_url__icontains=search) |
            Q(affected_ip__icontains=search)
        )

    # Status filter
    if status:
        reports = reports.filter(status=status)

    # Severity filter
    if severity:
        reports = reports.filter(severity=severity)

    # Latest reports first
    reports = reports.order_by("-created_at")

    # Pagination
    paginator = Paginator(reports, 5)

    page_number = request.GET.get("page")

    reports = paginator.get_page(page_number)

    # Statistics
    pending_count = all_reports.filter(
        status="PENDING"
    ).count()

    investigating_count = all_reports.filter(
        status="INVESTIGATING"
    ).count()

    resolved_count = all_reports.filter(
        status="RESOLVED"
    ).count()

    return render(
        request,
        "reports/security_dashboard.html",
        {
            "reports": reports,
            "pending_count": pending_count,
            "investigating_count": investigating_count,
            "resolved_count": resolved_count,
            "search": search,
            "selected_status": status,
            "selected_severity": severity,
        }
    )

@login_required
def security_report_detail(request, report_id):

    if not (
        request.user.is_superuser
        or getattr(
            getattr(request.user, "profile", None),
            "role",
            None
        ) in ["SECURITY", "ADMIN"]
    ):
        return redirect("dashboard")

    # Get the selected report
    report = get_object_or_404(
        ThreatReport,
        id=report_id
    )

    # Initialize forms
    note_form = InvestigationNoteForm()
    form = ThreatReportUpdateForm(instance=report)

    # Handle investigation-note submissions separately
    if request.method == "POST" and "add_investigation_note" in request.POST:
        note_form = InvestigationNoteForm(request.POST)

        if note_form.is_valid():
            investigation_note = note_form.save(commit=False)
            investigation_note.report = report
            investigation_note.author = request.user
            investigation_note.save()

            record_audit(
                request=request,
                action="NOTES_ADDED",
                report=report,
                description="An investigation note was added."
            )

            messages.success(
                request,
                "Investigation note added successfully."
            )

            return redirect(
                "security_report_detail",
                report_id=report.id
            )

    # Handle report updates separately
    elif request.method == "POST" and "update_investigation" in request.POST:

        old_status = report.status
        old_notes = getattr(report, "investigation_notes", "")
        old_investigator_id = getattr(
            report,
            "investigated_by_id",
            None
        )

        form = ThreatReportUpdateForm(
            request.POST,
            instance=report
        )

        if form.is_valid():
            updated_report = form.save(commit=False)

            # Record status changes
            if old_status != updated_report.status:
                record_audit(
                    request=request,
                    action="STATUS_CHANGED",
                    report=updated_report,
                    description="Threat report status was changed.",
                    old_value=old_status,
                    new_value=updated_report.status
                )

            # Record investigation-note changes
            if old_notes != getattr(
                updated_report,
                "investigation_notes",
                ""
            ):
                record_audit(
                    request=request,
                    action="NOTES_UPDATED",
                    report=updated_report,
                    description="Investigation notes were updated."
                )

            # Record investigator assignment changes
            if old_investigator_id != updated_report.investigated_by_id:
                record_audit(
                    request=request,
                    action="REPORT_ASSIGNED",
                    report=updated_report,
                    description="The report investigator assignment changed.",
                    old_value=old_investigator_id or "Unassigned",
                    new_value=updated_report.investigated_by_id or "Unassigned"
                )

            # Record who updated the investigation
            updated_report.investigated_by = request.user

            # Manage resolution timestamp
            if updated_report.status == ThreatReport.Status.RESOLVED:
                if not updated_report.resolved_at:
                    updated_report.resolved_at = timezone.now()
            else:
                updated_report.resolved_at = None

            updated_report.save()

            # Send email only when status changes to RESOLVED
            if (
                updated_report.status == ThreatReport.Status.RESOLVED
                and old_status != ThreatReport.Status.RESOLVED
                and updated_report.submitted_by.email
            ):
                send_mail(
                    subject="CyberShield - Threat Report Resolved",
                    message=f"""
Dear {updated_report.submitted_by.username},

Your cybersecurity threat report has been reviewed and resolved by our Security Team.

Report Details
--------------
Report ID: #{updated_report.id}
Report Title: {updated_report.title}
Threat Category: {updated_report.category}
Severity: {updated_report.get_severity_display()}
Status: Resolved
Resolved On: {updated_report.resolved_at.strftime("%d %B %Y, %I:%M %p")}

Thank you for reporting this security issue.

Regards,
CyberShield Security Team

This is an automated notification. Please do not reply to this email.
""",
                    from_email=None,
                    recipient_list=[
                        updated_report.submitted_by.email
                    ],
                    fail_silently=False,
                )

            # Display this success message only once
            messages.success(
                request,
                "Threat report updated successfully."
            )

            return redirect(
                "security_report_detail",
                report_id=report.id
            )

    return render(
        request,
        "reports/security_report_detail.html",
        {
            "report": report,
            "note_form": note_form,
            "investigation_notes": (
                report.investigation_notes_history
                .select_related("author")
                .all()
            ),
            "form": form,
        }
    )

@login_required
def security_analytics(request):
    profile = getattr(request.user, "profile", None)
    role = getattr(profile, "role", None)

    # Only security staff, admins, and superusers can view analytics.
    if not (
        request.user.is_superuser
        or role in ["SECURITY", "ADMIN"]
    ):
        return redirect("dashboard")

    reports = ThreatReport.objects.all()

    # 1. Overall report counts
    total_reports = reports.count()
    pending_count = reports.filter(status="PENDING").count()
    investigating_count = reports.filter(
        status="INVESTIGATING"
    ).count()
    resolved_count = reports.filter(status="RESOLVED").count()

    # 2. Severity counts
    low_count = reports.filter(severity="LOW").count()
    medium_count = reports.filter(severity="MEDIUM").count()
    high_count = reports.filter(severity="HIGH").count()
    critical_count = reports.filter(severity="CRITICAL").count()

    # 3. Category chart data
    category_rows = (
        reports.values("category__name")
        .annotate(total=Count("id"))
        .order_by("-total")
    )

    category_labels = []
    category_counts = []

    for item in category_rows:
        category_labels.append(
            item["category__name"] or "Uncategorized"
        )
        category_counts.append(item["total"])

    # 4. Monthly report trend
    monthly_rows = (
        reports.annotate(month=TruncMonth("created_at"))
        .values("month")
        .annotate(total=Count("id"))
        .order_by("month")
    )

    monthly_labels = []
    monthly_counts = []

    for item in monthly_rows:
        if item["month"]:
            monthly_labels.append(
                item["month"].strftime("%b %Y")
            )
            monthly_counts.append(item["total"])

    # 5. Data used by the charts
    status_labels = [
        "Pending",
        "Investigating",
        "Resolved",
    ]
    status_counts = [
        pending_count,
        investigating_count,
        resolved_count,
    ]

    severity_labels = [
        "Low",
        "Medium",
        "High",
        "Critical",
    ]
    severity_counts = [
        low_count,
        medium_count,
        high_count,
        critical_count,
    ]

    context = {
        "total_reports": total_reports,
        "pending_count": pending_count,
        "investigating_count": investigating_count,
        "resolved_count": resolved_count,
        "low_count": low_count,
        "medium_count": medium_count,
        "high_count": high_count,
        "critical_count": critical_count,

        "status_labels": status_labels,
        "status_counts": status_counts,
        "severity_labels": severity_labels,
        "severity_counts": severity_counts,
        "category_labels": category_labels,
        "category_counts": category_counts,
        "monthly_labels": monthly_labels,
        "monthly_counts": monthly_counts,
        "severity_data": [
          {"name": "Low", "count": low_count},
         {"name": "Medium", "count": medium_count},
         {"name": "High", "count": high_count},
          {"name": "Critical", "count": critical_count},
       ],

       "category_data": [
         {"name": label, "count": count}
         for label, count in zip(category_labels, category_counts)
       ],
    }

    return render(
        request,
        "reports/security_analytics.html",
        context,
    )
from django.contrib.auth.decorators import login_required
from django.http import HttpResponseForbidden
from .models import AuditLog


@login_required
def security_audit_logs(request):
    profile = getattr(request.user, "profile", None)
    role = getattr(profile, "role", None)

    if not (
        request.user.is_superuser
        or role in ["SECURITY", "ADMIN"]
    ):
        return HttpResponseForbidden(
            "You are not authorized to view audit logs."
        )

    logs = AuditLog.objects.select_related(
        "actor", "report"
    ).all()

    search = request.GET.get("search", "").strip()
    action = request.GET.get("action", "").strip()

    if search:
        from django.db.models import Q

        logs = logs.filter(
            Q(description__icontains=search)
            | Q(action__icontains=search)
            | Q(actor__username__icontains=search)
            | Q(report__title__icontains=search)
        )

    if action:
        logs = logs.filter(action=action)

    return render(
        request,
        "dashboard/security_audit_logs.html",
        {
            "logs": logs[:200],
            "search": search,
            "selected_action": action,
        }
    )

from .models import RiskAssessment, ThreatReport
from .forms import RiskAssessmentForm
from .audit_utils import record_audit
from django.contrib.auth.decorators import login_required
from django.shortcuts import get_object_or_404, render, redirect
from django.http import HttpResponseForbidden


@login_required
def risk_assessment_view(request, report_id):
    profile = getattr(request.user, "profile", None)
    role = getattr(profile, "role", None)

    # Only authorized security staff and administrators
    # can create or update risk assessments.
    if not (
        request.user.is_superuser
        or role in ["SECURITY", "ADMIN"]
    ):
        return HttpResponseForbidden(
            "You are not authorized to assess threat risk."
        )

    report = get_object_or_404(
        ThreatReport,
        pk=report_id
    )

    assessment = RiskAssessment.objects.filter(
        report=report
    ).first()

    if request.method == "POST":
        form = RiskAssessmentForm(
            request.POST,
            instance=assessment
        )

        if form.is_valid():
            risk_assessment = form.save(commit=False)
            risk_assessment.report = report
            risk_assessment.assessor = request.user
            risk_assessment.save()

            record_audit(
                request=request,
                action="RISK_ASSESSED",
                report=report,
                description=(
                    "Risk assessment created or updated. "
                    f"Risk score: {risk_assessment.risk_score}; "
                    f"Risk level: {risk_assessment.risk_level}."
                )
            )

            return redirect(
                "risk_assessment",
                report_id=report.id
            )
    else:
        form = RiskAssessmentForm(
            instance=assessment
        )

    return render(
        request,
        "dashboard/risk_assessment.html",
        {
            "report": report,
            "form": form,
            "assessment": assessment,
        }
    )


from django.db.models import Count
from django.db.models.functions import TruncMonth

import os
import re
import ipaddress
import base64
from urllib.parse import urlsplit

import requests

@login_required
def threat_intelligence(request):
    profile = getattr(request.user, "profile", None)
    role = getattr(profile, "role", None)

    # Only security staff, admins, and superusers can access this page.
    if not (
        request.user.is_superuser
        or role in ["SECURITY", "ADMIN"]
    ):
        return redirect("dashboard")

    error = ""
    result = None
    indicator = ""
    indicator_type = "domain"

    if request.method == "POST":
        indicator = request.POST.get("indicator", "").strip()
        indicator_type = request.POST.get(
            "indicator_type", "domain"
        )

        api_key = os.environ.get(
            "VIRUSTOTAL_API_KEY", ""
        ).strip()

        if not indicator:
            error = "Please enter an IP address, domain, or URL."

        elif indicator_type not in ["ip", "domain", "url"]:
            error = "Please select a valid indicator type."

        elif not api_key:
            error = (
                "API key not found. Set "
                "VIRUSTOTAL_API_KEY in your terminal."
            )

        else:
            try:
                # 1. Check an IP address
                if indicator_type == "ip":
                    indicator = str(
                        ipaddress.ip_address(indicator)
                    )

                    endpoint = (
                        "https://www.virustotal.com/api/v3/"
                        f"ip_addresses/{indicator}"
                    )

                # 2. Check a domain
                elif indicator_type == "domain":
                    indicator = indicator.lower().rstrip(".")

                    valid_domain = re.fullmatch(
                        r"(?=.{1,253}$)"
                        r"(?:[a-z0-9]"
                        r"(?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
                        r"[a-z]{2,63}",
                        indicator,
                    )

                    if not valid_domain:
                        raise ValueError(
                            "Enter a valid domain, such as example.com."
                        )

                    endpoint = (
                        "https://www.virustotal.com/api/v3/"
                        f"domains/{indicator}"
                    )

                # 3. Check a URL
                else:
                    parsed_url = urlsplit(indicator)

                    if (
                        parsed_url.scheme not in ["http", "https"]
                        or not parsed_url.hostname
                        or parsed_url.username is not None
                        or parsed_url.password is not None
                        or any(ch.isspace() for ch in indicator)
                    ):
                        raise ValueError(
                            "Enter a valid URL starting with "
                            "http:// or https://."
                        )

                    url_id = (
                        base64.urlsafe_b64encode(
                            indicator.encode("utf-8")
                        )
                        .decode("ascii")
                        .rstrip("=")
                    )

                    endpoint = (
                        "https://www.virustotal.com/api/v3/"
                        f"urls/{url_id}"
                    )

                # Send the request to VirusTotal
                response = requests.get(
                    endpoint,
                    headers={
                        "x-apikey": api_key,
                        "accept": "application/json",
                    },
                    timeout=15,
                )

                if response.status_code == 404:
                    error = (
                        "No existing report was found. "
                        "This does not mean the indicator is safe."
                    )

                elif response.status_code in [401, 403]:
                    error = (
                        "API key rejected or access denied. "
                        "Check your key and API permissions."
                    )

                elif response.status_code == 429:
                    error = (
                        "API request limit reached. "
                        "Please wait before trying again."
                    )

                else:
                    response.raise_for_status()
                    payload = response.json()

                    attributes = (
                        payload.get("data", {})
                        .get("attributes", {})
                    )

                    stats = attributes.get(
                        "last_analysis_stats", {}
                    )

                    result = {
                        "indicator": indicator,
                        "indicator_type": indicator_type,
                        "malicious": stats.get("malicious", 0),
                        "suspicious": stats.get("suspicious", 0),
                        "harmless": stats.get("harmless", 0),
                        "undetected": stats.get("undetected", 0),
                        "reputation": attributes.get("reputation"),
                        "country": attributes.get("country"),
                        "as_owner": attributes.get("as_owner"),
                    }

            except ValueError as exc:
                error = str(exc) or "Please enter a valid indicator."

            except requests.Timeout:
                error = (
                    "VirusTotal took too long to respond. "
                    "Please try again."
                )

            except requests.HTTPError:
                error = (
                    "VirusTotal could not complete the request. "
                    "Check the indicator and try again."
                )

            except requests.RequestException:
                error = (
                    "Could not connect to VirusTotal. "
                    "Check your internet connection."
                )

    return render(
        request,
        "reports/threat_intelligence.html",
        {
            "error": error,
            "result": result,
            "indicator": indicator,
            "indicator_type": indicator_type,
        },
    )

