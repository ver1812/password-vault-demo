from django.conf import settings
from django.http import FileResponse, HttpResponse, HttpResponseNotFound
from django.urls import path, re_path
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_safe

from vault import auth, views
from vault.http import error, not_found


@csrf_exempt
def missing_api(request):
    return not_found()


def missing_asset(request):
    return HttpResponseNotFound("Asset not found.", content_type="text/plain")


@require_safe
def spa(request):
    try:
        html = (settings.SPA_ROOT / "index.html").open("rb")
    except FileNotFoundError:
        return HttpResponse("The Password Vault interface has not been built.", status=503)
    response = FileResponse(html, content_type="text/html")
    response["Cache-Control"] = "no-cache"
    return response


def server_error(request):
    if request.path.startswith("/api"):
        return error("The service could not complete the request.", 500)
    return HttpResponse("The service could not complete the request.", status=500)


handler500 = server_error

urlpatterns = [
    path("api/health/", views.health),
    path("api/session/", auth.session),
    path("api/signup/", auth.signup),
    path("api/login/", auth.signin),
    path("api/logout/", auth.signout),
    path("api/vault/", views.vault_record),
    path("api/entries/", views.entries),
    path("api/entries/<uuid:entry_id>/", views.entry_record),
    path("api/entries/<uuid:entry_id>/delete/", views.delete_entry),
    re_path(r"^api(?:/.*)?$", missing_api),
    re_path(r"^(?:assets|static)(?:/.*)?$", missing_asset),
    re_path(r"^.*$", spa),
]
