from datetime import UTC, datetime

from django.db import transaction
from django.utils import timezone
from django.utils.crypto import salted_hmac

from .http import error
from .models import AuthAttempt


@transaction.atomic
def throttle(scope, identity, limit, seconds):
    now = int(timezone.now().timestamp())
    deadline = now - now % seconds + seconds
    key = salted_hmac(
        "vault.auth-attempt", f"{scope}:{identity}:{deadline}", algorithm="sha256"
    ).hexdigest()
    counter, _ = AuthAttempt.objects.select_for_update().get_or_create(
        key=key, defaults={"expires_at": datetime.fromtimestamp(deadline, tz=UTC)}
    )
    if counter.count >= limit:
        response = error("Too many attempts. Try again later.", 429)
        response["Retry-After"] = str(deadline - now)
        return response
    counter.count += 1
    counter.save(update_fields=["count"])
    return None
