from django.contrib.auth import logout
from django.utils import timezone


class AccountExpiryMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        if request.user.is_authenticated and request.user.expires_at <= timezone.now():
            logout(request)
        return self.get_response(request)
