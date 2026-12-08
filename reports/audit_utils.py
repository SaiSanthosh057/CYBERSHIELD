
from .models import AuditLog


def record_audit(
    request,
    action,
    report=None,
    description="",
    old_value="",
    new_value=""
):
    ip_address = request.META.get("REMOTE_ADDR")

    return AuditLog.objects.create(
        actor=request.user if request.user.is_authenticated else None,
        report=report,
        action=action,
        description=description,
        old_value=str(old_value)[:255],
        new_value=str(new_value)[:255],
        ip_address=ip_address
    )
