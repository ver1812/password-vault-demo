from django.contrib.sessions.models import Session
from django.db import transaction
from django.utils import timezone

from .models import Account, AuthAttempt


@transaction.atomic
def cleanup_expired_accounts(now):
    expired_ids = list(
        Account.objects.select_for_update()
        .filter(expires_at__lte=now)
        .order_by("pk")
        .values_list("pk", flat=True)
    )
    if expired_ids:
        Account.objects.filter(pk__in=expired_ids).delete()
    return len(expired_ids)


def cleanup_expired():
    now = timezone.now()
    accounts = cleanup_expired_accounts(now)
    sessions, _ = Session.objects.filter(expire_date__lte=now).delete()
    counters, _ = AuthAttempt.objects.filter(expires_at__lte=now).delete()
    return accounts, sessions, counters
