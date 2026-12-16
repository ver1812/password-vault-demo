import json
from functools import wraps

from django.core.exceptions import RequestDataTooBig
from django.http import JsonResponse


def error(message, status):
    return JsonResponse({"error": message}, status=status)


def not_found():
    return error("Not found.", 404)


def unauthorized():
    return error("Sign in to continue.", 401)


def csrf_failure(request, reason=""):
    return error("Your security token expired or the request came from another origin.", 403)


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError
        result[key] = value
    return result


def _read_json(request):
    try:
        return json.loads(request.body.decode("utf-8"), object_pairs_hook=_unique_object)
    except (ValueError, RecursionError):
        raise InvalidPayload from None


class InvalidPayload(ValueError):
    pass


def json_endpoint(methods, *, authenticated=False):
    def decorator(view):
        @wraps(view)
        def wrapped(request, **kwargs):
            if request.method not in methods:
                response = error("Method not allowed.", 405)
                response["Allow"] = ", ".join(methods)
                return response
            if authenticated and not request.user.is_authenticated:
                return unauthorized()
            try:
                data = None
                if request.method not in {"GET", "HEAD"}:
                    if request.content_type != "application/json":
                        return error("Send a JSON object.", 400)
                    data = _read_json(request)
                    if not isinstance(data, dict):
                        raise InvalidPayload
                return view(request, data, **kwargs)
            except RequestDataTooBig:
                return error("Request body is too large.", 413)
            except InvalidPayload:
                return error("Invalid request fields or values.", 400)

        return wrapped

    return decorator
