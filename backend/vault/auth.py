from django.conf import settings
from django.contrib.auth import authenticate, login, logout
from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import ValidationError
from django.db import transaction
from django.http import JsonResponse
from django.middleware.csrf import get_token, rotate_token
from django.utils import timezone

from . import validation
from .http import InvalidPayload, error, json_endpoint
from .cleanup import cleanup_expired_accounts
from .models import Account, AdmissionGate, account_deadline
from .throttle import throttle


def _session_response(request, status=200):
    signed_in = request.user.is_authenticated
    return JsonResponse(
        {
            "username": request.user.username if signed_in else None,
            "csrf_token": get_token(request),
            "expires_at": request.user.expires_at.isoformat() if signed_in else None,
        },
        status=status,
    )


def _start_session(request, account):
    login(request, account, backend="django.contrib.auth.backends.ModelBackend")
    request.session.set_expiry(account.expires_at)


@json_endpoint(("GET",))
def session(request, data):
    return _session_response(request)


@json_endpoint(("POST",))
def signup(request, data):
    if request.user.is_authenticated:
        return error("Sign out before creating another account.", 409)
    limited = throttle("signup", request.client_ip, 3, 3600)
    if limited:
        return limited
    name, password = validation.credentials(data)
    account = Account(username=name)
    try:
        validate_password(password, account)
    except ValidationError:
        return error("Choose a password with 15–128 characters that is hard to guess.", 400)
    account.set_password(password)
    with transaction.atomic():
        AdmissionGate.objects.select_for_update().get(pk="demo")
        now = timezone.now()
        cleanup_expired_accounts(now)
        if Account.objects.filter(expires_at__gt=now).count() >= settings.ACCOUNT_LIMIT:
            return error("The demo is at capacity. Try again after a workspace expires.", 409)
        if Account.objects.filter(username=name).exists():
            return error("Choose another username.", 409)
        account.expires_at = account_deadline()
        account.save(force_insert=True)
        _start_session(request, account)
    return _session_response(request, status=201)


@json_endpoint(("POST",))
def signin(request, data):
    if request.user.is_authenticated:
        return error("Sign out before signing in again.", 409)
    limited = throttle("signin-ip", request.client_ip, 20, 900)
    if limited:
        return limited
    try:
        name, password = validation.credentials(data)
    except InvalidPayload:
        return error("Unable to sign in with those details.", 401)
    limited = throttle("signin-account-ip", f"{request.client_ip}:{name}", 5, 900)
    if limited:
        return limited
    account = authenticate(request, username=name, password=password)
    if account is None or account.expires_at <= timezone.now():
        return error("Unable to sign in with those details.", 401)
    with transaction.atomic():
        current = Account.objects.select_for_update().filter(pk=account.pk, is_active=True).first()
        if current is None or current.expires_at <= timezone.now():
            return error("Unable to sign in with those details.", 401)
        _start_session(request, current)
    return _session_response(request)


@json_endpoint(("POST",))
def signout(request, data):
    validation.fields(data, set())
    logout(request)
    rotate_token(request)
    return _session_response(request)
