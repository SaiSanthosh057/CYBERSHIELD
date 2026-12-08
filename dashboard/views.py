from django.contrib.auth.decorators import login_required
from django.shortcuts import render



from django.shortcuts import render
from django.contrib.auth.decorators import login_required
from reports.models import ThreatReport


@login_required
def dashboard_view(request):
    # Reports submitted by the currently logged-in user
    reports = ThreatReport.objects.filter(
        submitted_by=request.user
    )

    # Calculate the statistics
    context = {
        "my_reports_count": reports.count(),

        "pending_count": reports.filter(
            status=ThreatReport.Status.PENDING
        ).count(),

        "investigating_count": reports.filter(
            status=ThreatReport.Status.INVESTIGATING
        ).count(),

        "resolved_count": reports.filter(
            status=ThreatReport.Status.RESOLVED
        ).count(),
    }

    return render(request, "dashboard/dashboard.html", context)




from django.contrib.auth.decorators import login_required
from django.shortcuts import render
from django.db.models import Q

from reports.models import ThreatReport


@login_required
def security_dashboard(request):

    print("🔥 SECURITY DASHBOARD VIEW IS RUNNING")

    search = request.GET.get("search", "").strip()

    print("🔥 SEARCH VALUE:", search)

    status = request.GET.get("status", "")
    severity = request.GET.get("severity", "")

    reports = ThreatReport.objects.all()

    if search:
        reports = reports.filter(title__icontains=search)

    if status:
        reports = reports.filter(status=status)

    if severity:
        reports = reports.filter(severity=severity)

    reports = reports.order_by("-created_at")

    context = {
        "reports": reports,
        "search": search,
        "selected_status": status,
        "selected_severity": severity,
        "pending_count": ThreatReport.objects.filter(
            status="PENDING"
        ).count(),
        "investigating_count": ThreatReport.objects.filter(
            status="INVESTIGATING"
        ).count(),
        "resolved_count": ThreatReport.objects.filter(
            status="RESOLVED"
        ).count(),
    }

    return render(
        request,
        "dashboard/security_dashboard.html",
        context
    )