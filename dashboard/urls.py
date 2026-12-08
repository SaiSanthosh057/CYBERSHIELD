from django.urls import path
from .views import ( 
    security_dashboard ,
    dashboard_view
)
from reports.views import security_report_detail

urlpatterns = [
    path("", dashboard_view, name="dashboard"),
    path(
    'security/',security_dashboard,name='security_dashboard'),
    path('security/report/<int:report_id>/',security_report_detail, name='security_report_detail'),
]
