from django.urls import path

from .views import (
    register_view,
    login_view,
    logout_view,
      security_requests,
      approve_security_request,
        reject_security_request,
     profile_view
)

urlpatterns = [
    path("register/",register_view,name="register"),
    path("login/",login_view,name="login"),
    path("profile/", profile_view, name="profile"),
    path("logout/",logout_view,name="logout"),
    path(
        "security-requests/",
        security_requests,
        name="security_requests"
    ),

    path(
        "security-requests/<int:profile_id>/approve/",
        approve_security_request,
        name="approve_security_request"
    ),

    path(
        "security-requests/<int:profile_id>/reject/",
        reject_security_request,
        name="reject_security_request"
    ),


    
]
