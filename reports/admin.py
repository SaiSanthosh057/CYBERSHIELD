from django.contrib import admin
from .models import ThreatCategory, ThreatReport, Investigation


from django.contrib import admin

from .models import ThreatCategory, ThreatReport


@admin.register(ThreatCategory)
class ThreatCategoryAdmin(admin.ModelAdmin):

    list_display = (
        "name",
        "description",
    )

    search_fields = (
        "name",
    )


@admin.register(ThreatReport)
class ThreatReportAdmin(admin.ModelAdmin):

    list_display = (
        "title",
        "category",
        "severity",
        "status",
        "submitted_by",
        "created_at",
    )

    list_filter = (
        "category",
        "severity",
        "status",
    )

    search_fields = (
        "title",
        "description",
        "submitted_by__username",
    )



@admin.register(Investigation)
class InvestigationAdmin(admin.ModelAdmin):
    list_display = (
        "report",
        "assigned_to",
        "started_at",
        "completed_at",
    )

    search_fields = (
        "report__title",
        "assigned_to__username",
    )



from django.contrib import admin
from .models import AuditLog


@admin.register(AuditLog)
class AuditLogAdmin(admin.ModelAdmin):
    list_display = (
        "created_at",
        "actor",
        "action",
        "report",
        "ip_address",
    )

    list_filter = ("action", "created_at")
    search_fields = (
        "actor__username",
        "action",
        "description",
        "report__title",
    )

    readonly_fields = (
        "actor",
        "report",
        "action",
        "description",
        "old_value",
        "new_value",
        "ip_address",
        "created_at",
    )

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False

from django.contrib import admin
from .models import RiskAssessment


@admin.register(RiskAssessment)
class RiskAssessmentAdmin(admin.ModelAdmin):
    list_display = (
        "report",
        "assessor",
        "likelihood",
        "impact",
        "created_at",
        "updated_at",
    )

    list_filter = (
        "likelihood",
        "impact",
        "created_at",
    )

    search_fields = (
        "report__title",
        "assessor__username",
        "rationale",
    )

    readonly_fields = (
        "report",
        "assessor",
        "likelihood",
        "impact",
        "rationale",
        "created_at",
        "updated_at",
    )

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False