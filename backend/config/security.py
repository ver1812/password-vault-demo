import ipaddress
import logging

from django.conf import settings
from django.core.exceptions import DisallowedHost
from django.http import HttpResponseBadRequest

CSP = (
    "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; "
    "style-src 'self'; style-src-attr 'none'; connect-src 'self'; font-src 'self'; "
    "img-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; "
    "frame-ancestors 'none'"
)


class IngressMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        edge = request.META.pop("HTTP_CF_CONNECTING_IP", "")
        proto = request.META.pop("HTTP_X_FORWARDED_PROTO", "")
        request.META.pop("HTTP_X_FORWARDED_HOST", None)
        request.META.pop("HTTP_X_FORWARDED_FOR", None)
        peer = self._address(request.META.get("REMOTE_ADDR", ""))
        request.client_ip = str(peer) if peer else "unknown"
        if settings.PROXY_MODE == "render":
            # Render Free's public HTTPS edge establishes the scheme and overwrites this header.
            request.META["wsgi.url_scheme"] = "https"
            edge_address = self._address(edge)
            request.client_ip = str(edge_address) if edge_address else "unknown"
        elif peer and any(peer in network for network in settings.TRUSTED_PROXY_NETWORKS):
            # A trusted proxy can establish the scheme. Use the peer itself for throttling.
            if proto in {"http", "https"}:
                request.META["wsgi.url_scheme"] = proto
        return self.get_response(request)

    @staticmethod
    def _address(value):
        try:
            return ipaddress.ip_address(value)
        except ValueError:
            return None


class ResponseHeadersMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        try:
            request.get_host()
        except DisallowedHost:
            response = HttpResponseBadRequest("Invalid host.")
        else:
            response = self.get_response(request)
        response["Content-Security-Policy"] = CSP
        response["X-Content-Type-Options"] = "nosniff"
        response["Referrer-Policy"] = "no-referrer"
        response["X-Frame-Options"] = "DENY"
        response["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        if request.path == "/api" or request.path.startswith("/api/"):
            response["Cache-Control"] = "no-store"
        return response


class SafeFormatter(logging.Formatter):
    def format(self, record):
        return f"{record.levelname} {record.name}: event details suppressed"
