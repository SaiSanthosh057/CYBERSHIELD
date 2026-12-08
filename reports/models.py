from django.contrib.auth.models import User
from django.db import models


class ThreatCategory(models.Model):
    name = models.CharField(max_length=100, unique=True)
    description = models.TextField(blank=True)

    class Meta:
        verbose_name_plural = "Threat Categories"
        ordering = ["name"]

    def __str__(self):
        return self.name


class ThreatReport(models.Model):

    class Severity(models.TextChoices):
        LOW = "LOW", "Low"
        MEDIUM = "MEDIUM", "Medium"
        HIGH = "HIGH", "High"
        CRITICAL = "CRITICAL", "Critical"

    class Status(models.TextChoices):
        PENDING = "PENDING", "Pending"
        INVESTIGATING = "INVESTIGATING", "Investigating"
        RESOLVED = "RESOLVED", "Resolved"
    class CATEGORY(models.TextChoices):
        Phishing="phishing","phishing"
        Fake_Website="fakewebsite","fakewebsite"
        Suspicious_Email="suspicious_email","suspicious_email"
        Malware="malware","Malware"
        Account_Compromise="account_compromise","Account_compromise"
        Online_Fraud="online_fraud","Online_Fraud"
        Other="other","Other"

    title = models.CharField(
        max_length=200
    )

    description = models.TextField()

    category = models.ForeignKey(
        ThreatCategory,
        choices=CATEGORY,
        on_delete=models.PROTECT,
        related_name="reports"
    )

    severity = models.CharField(
     max_length=20,
     choices=Severity,
     default='low'
    )

    affected_url = models.URLField(
        blank=True
    )

    affected_ip = models.GenericIPAddressField(
        blank=True,
        null=True
    )

    evidence = models.FileField(
        upload_to="evidence/",
        blank=True,
        null=True
    )

    submitted_by = models.ForeignKey(
        User,
        on_delete=models.CASCADE,
        related_name="threat_reports"
    )

    status = models.CharField(
     max_length=20,
     choices=Status,
     default='pending'
    )


    investigation_notes = models.TextField(
        blank=True
    )

    investigated_by = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="investigated_reports"
    )

    resolved_at = models.DateTimeField(
        null=True,
        blank=True
    )

    created_at = models.DateTimeField(
        auto_now_add=True
    )

    updated_at = models.DateTimeField(
        auto_now=True
    )

    def __str__(self):
        return self.title


class Investigation(models.Model):

    report = models.OneToOneField(
        ThreatReport,
        on_delete=models.CASCADE,
        related_name="investigation"
    )

    assigned_to = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="assigned_investigations"
    )

    

    investigation_notes = models.TextField(
        blank=True
    )

    resolution_notes = models.TextField(
        blank=True
    )

    started_at = models.DateTimeField(
        blank=True,
        null=True
    )

    completed_at = models.DateTimeField(
        blank=True,
        null=True
    )

    created_at = models.DateTimeField(
        auto_now_add=True
    )

    updated_at = models.DateTimeField(
        auto_now=True
    )

    def __str__(self):
        return f"Investigation - Report #{self.report.id}"



from django.conf import settings
from django.db import models


class AuditLog(models.Model):
    actor = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="cybershield_audit_logs"
    )

    report = models.ForeignKey(
        "reports.ThreatReport",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="audit_logs"
    )

    action = models.CharField(max_length=50)
    description = models.TextField(blank=True)
    old_value = models.CharField(max_length=255, blank=True)
    new_value = models.CharField(max_length=255, blank=True)

    ip_address = models.GenericIPAddressField(
        null=True,
        blank=True
    )

    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]
        verbose_name = "Audit Log"
        verbose_name_plural = "Audit Logs"

    def __str__(self):
        return f"{self.action} - {self.created_at}"


from django.conf import settings
from django.db import models


class InvestigationNote(models.Model):
    report = models.ForeignKey(
        "reports.ThreatReport",
        on_delete=models.CASCADE,
        related_name="investigation_notes_history"
    )

    author = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="cybershield_investigation_notes"
    )

    note = models.TextField()

    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]
        verbose_name = "Investigation Note"
        verbose_name_plural = "Investigation Notes"

    def __str__(self):
        return f"Note for Report #{self.report_id}"



from django.conf import settings
from django.db import models


class RiskAssessment(models.Model):
    report = models.OneToOneField(
        "reports.ThreatReport",
        on_delete=models.CASCADE,
        related_name="risk_assessment"
    )

    assessor = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="cybershield_risk_assessments"
    )

    likelihood = models.PositiveSmallIntegerField()
    impact = models.PositiveSmallIntegerField()

    rationale = models.TextField()

    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    @property
    def risk_score(self):
        return self.likelihood * self.impact

    @property
    def risk_level(self):
        score = self.risk_score

        if score <= 4:
            return "LOW"
        elif score <= 9:
            return "MEDIUM"
        elif score <= 16:
            return "HIGH"
        return "CRITICAL"

    def __str__(self):
        return (
            f"Risk assessment for Report "
            f"#{self.report_id}: {self.risk_level}"
        )

