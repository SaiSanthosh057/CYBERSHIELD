from django.urls import path

from .views import security_audit_logs
from .views import (
    create_report,
    my_reports,
    security_dashboard,
    security_report_detail,
    threat_intelligence,
     security_analytics
)
from .views import risk_assessment_view



urlpatterns = [

    path(
        "create/",
        create_report,
        name="create_report"
    ),
    path(
      "my-reports/",
      my_reports,
      name="my_reports"
    ),

    path(
     "security/",
     security_dashboard,
     name="security_dashboard"
    ),
    path(
    "security/report/<int:report_id>/",
    security_report_detail,
    name="security_report_detail"
    ),

    path(
     "security/analytics/",
     security_analytics,
     name="security_analytics"
    ),
    path(
      "security/audit-logs/",
      security_audit_logs,
      name="security_audit_logs"
   ),

   path(
      "security/report/<int:report_id>/risk/",
      risk_assessment_view,
      name="risk_assessment"
   ),
   path(
     "security/threat-intelligence/",
     threat_intelligence,
     name="threat_intelligence",
    ),

   
     


]
