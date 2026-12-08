
from django.contrib.auth.models import User
from django.db import models


class Profile(models.Model):

    class Role(models.TextChoices):
        USER = "USER", "User"
        SECURITY = "SECURITY", "Security Team"
        ADMIN = "ADMIN", "Administrator"

    class ApprovalStatus(models.TextChoices):
        NOT_REQUIRED = "NOT_REQUIRED", "Not Required"
        PENDING = "PENDING", "Pending Approval"
        APPROVED = "APPROVED", "Approved"
        REJECTED = "REJECTED", "Rejected"

    user = models.OneToOneField(
        User,
        on_delete=models.CASCADE,
        related_name="profile"
    )

    # Actual role used to control permissions.
    role = models.CharField(
        max_length=20,
        choices=Role.choices,
        default=Role.USER
    )

    # Role selected during registration.
    requested_role = models.CharField(
        max_length=20,
        choices=Role.choices,
        default=Role.USER
    )

    # Approval status for security-team requests.
    approval_status = models.CharField(
        max_length=20,
        choices=ApprovalStatus.choices,
        default=ApprovalStatus.NOT_REQUIRED
    )

    def __str__(self):
        return f"{self.user.username} - {self.get_role_display()}"
