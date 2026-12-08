
from django.contrib.auth import login, logout
from django.contrib.auth.forms import AuthenticationForm
from django.contrib.auth.decorators import login_required

from .forms import RegistrationForm
from .models import Profile
from django.contrib import messages
from django.shortcuts import render, redirect, get_object_or_404
from django.views.decorators.http import require_POST



def register_view(request):
    if request.user.is_authenticated:
        return redirect("dashboard")

    if request.method == "POST":
        form = RegistrationForm(request.POST)

        if form.is_valid():
            user = form.save()

            # Get the Profile created by your existing signal,
            # or create one if it does not exist.
            profile, created = Profile.objects.get_or_create(
                user=user
            )

            requested_role = form.cleaned_data["requested_role"]

            # Never grant SECURITY directly during registration.
            profile.role = Profile.Role.USER
            profile.requested_role = requested_role

            if requested_role == Profile.Role.SECURITY:
                profile.approval_status = (
                    Profile.ApprovalStatus.PENDING
                )
            else:
                profile.approval_status = (
                    Profile.ApprovalStatus.NOT_REQUIRED
                )

            profile.save()

            login(request, user)

            if requested_role == Profile.Role.SECURITY:
                messages.info(
                    request,
                    "Your Security Team request has been submitted. "
                    "You can use normal user features while waiting "
                    "for superadmin approval."
                )
            else:
                messages.success(
                    request,
                    "Your account has been created successfully."
                )

            return redirect("dashboard")

    else:
        form = RegistrationForm()

    return render(
        request,
        "accounts/register.html",
        {"form": form}
    )

def login_view(request):
    if request.user.is_authenticated:
        return redirect("dashboard")

    if request.method == "POST":
        form = AuthenticationForm(
            request,
            data=request.POST
        )

        if form.is_valid():
            user = form.get_user()
            login(request, user)
            return redirect("dashboard")

    else:
        form = AuthenticationForm()

    return render(
        request,
        "accounts/login.html",
        {"form": form}
    )


@login_required
def profile_view(request):
    return render(
        request,
        "accounts/profile.html"
    )


@login_required
def security_requests(request):
    # Only a Django superuser can approve requests.
    if not request.user.is_superuser:
        messages.error(
            request,
            "Only the superadmin can manage Security Team requests."
        )
        return redirect("dashboard")

    pending_requests = Profile.objects.filter(
        requested_role=Profile.Role.SECURITY,
        approval_status=Profile.ApprovalStatus.PENDING
    ).select_related("user").order_by("user__date_joined")

    return render(
        request,
        "accounts/security_requests.html",
        {"pending_requests": pending_requests}
    )


@login_required
@require_POST
def approve_security_request(request, profile_id):
    if not request.user.is_superuser:
        messages.error(request, "Permission denied.")
        return redirect("dashboard")

    profile = get_object_or_404(
        Profile,
        id=profile_id,
        requested_role=Profile.Role.SECURITY,
        approval_status=Profile.ApprovalStatus.PENDING
    )

    profile.role = Profile.Role.SECURITY
    profile.approval_status = Profile.ApprovalStatus.APPROVED
    profile.save(update_fields=["role", "approval_status"])

    messages.success(
        request,
        f"Security Team access approved for {profile.user.username}."
    )

    return redirect("security_requests")


@login_required
@require_POST
def reject_security_request(request, profile_id):
    if not request.user.is_superuser:
        messages.error(request, "Permission denied.")
        return redirect("dashboard")

    profile = get_object_or_404(
        Profile,
        id=profile_id,
        requested_role=Profile.Role.SECURITY,
        approval_status=Profile.ApprovalStatus.PENDING
    )

    profile.role = Profile.Role.USER
    profile.approval_status = Profile.ApprovalStatus.REJECTED
    profile.save(update_fields=["role", "approval_status"])

    messages.success(
        request,
        f"Security Team request rejected for {profile.user.username}."
    )

    return redirect("security_requests")



@login_required
def logout_view(request):
    logout(request)
    return redirect("login")
