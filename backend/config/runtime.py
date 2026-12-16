import ipaddress
import re
import ssl
from pathlib import Path

from django.core.exceptions import ImproperlyConfigured


def _database(url, production, base_dir):
    if not url and not production:
        return {
            "ENGINE": "django.db.backends.sqlite3",
            "NAME": base_dir / "db.sqlite3",
            "OPTIONS": {"transaction_mode": "IMMEDIATE"},
        }

    from psycopg import ProgrammingError
    from psycopg.conninfo import conninfo_to_dict

    allowed = {
        "dbname",
        "user",
        "password",
        "host",
        "port",
        "sslmode",
        "sslrootcert",
        "channel_binding",
    }
    try:
        if not url.startswith(("postgresql://", "postgres://")):
            raise ValueError
        parts = conninfo_to_dict(url)
        if parts.keys() - allowed or any(
            not parts.get(field) for field in ("dbname", "host", "user", "password")
        ):
            raise ValueError
        if any(character in parts["host"] for character in (",", "/", "\\")):
            raise ValueError
        options = {
            name: parts[name]
            for name in ("sslmode", "sslrootcert", "channel_binding")
            if name in parts
        }
        if production:
            if options.get("sslmode") != "verify-full":
                raise ValueError
            if options.get("channel_binding", "require") != "require":
                raise ValueError
            options["channel_binding"] = "require"
            if options.get("sslrootcert", "system") == "system":
                options["sslrootcert"] = ssl.get_default_verify_paths().cafile
                if not options["sslrootcert"]:
                    raise ValueError
    except (ProgrammingError, ValueError):
        description = (
            "DATABASE_URL requires PostgreSQL with verify-full TLS and channel binding."
            if production
            else "DATABASE_URL requires a PostgreSQL connection URI."
        )
        raise ImproperlyConfigured(description) from None

    return {
        "ENGINE": "django.db.backends.postgresql",
        "NAME": parts["dbname"],
        "HOST": parts["host"],
        "USER": parts["user"],
        "PASSWORD": parts["password"],
        "PORT": parts.get("port", "5432"),
        "OPTIONS": {**options, "connect_timeout": 10},
    }


def _hosts(value):
    hosts = [host.strip().lower() for host in value.split(",") if host.strip()]
    if not hosts or any(
        not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?", host) or ".." in host
        for host in hosts
    ):
        raise ImproperlyConfigured("DJANGO_ALLOWED_HOSTS requires exact hostnames.")
    return hosts


def _proxy_networks(value):
    try:
        networks = tuple(ipaddress.ip_network(part.strip()) for part in value.split(","))
        if any(network.prefixlen == 0 for network in networks):
            raise ValueError
        return networks
    except ValueError:
        raise ImproperlyConfigured("Proxy trust requires explicit peer CIDRs.") from None


def configuration(env, base_dir):
    mode = env.get("DJANGO_ENV", "local")
    if mode not in {"local", "production"} or (env.get("RENDER") and mode != "production"):
        raise ImproperlyConfigured("DJANGO_ENV must be local or production. Hosts require production.")
    production = mode == "production"
    secret = env.get("DJANGO_SECRET_KEY", "").strip()
    hosts = ["localhost", "127.0.0.1", "[::1]", "testserver"]
    proxy_mode = "direct"
    proxy_networks = ()
    if production:
        if len(secret) < 50 or len(set(secret)) < 10:
            raise ImproperlyConfigured("Production requires a strong DJANGO_SECRET_KEY.")
        proxy_mode = env.get("DJANGO_PROXY_MODE", "direct")
        if proxy_mode not in {"direct", "cidr", "render"}:
            raise ImproperlyConfigured("DJANGO_PROXY_MODE must be direct, cidr, or render.")
        render_host = env.get("RENDER_EXTERNAL_HOSTNAME", "")
        if proxy_mode == "render" and not (
            env.get("RENDER") == "true"
            and env.get("RENDER_SERVICE_TYPE") == "web"
            and re.fullmatch(r"[a-z0-9-]+\.onrender\.com", render_host)
        ):
            raise ImproperlyConfigured("Render proxy mode requires a Render web service.")
        if proxy_mode == "cidr":
            proxy_networks = _proxy_networks(env.get("DJANGO_TRUSTED_PROXY_CIDRS", ""))
        hosts = _hosts(env.get("DJANGO_ALLOWED_HOSTS", "") or render_host)
        if proxy_mode == "render" and render_host not in hosts:
            raise ImproperlyConfigured("Allowed hosts must include the Render service hostname.")
    try:
        account_limit = int(env.get("VAULT_ACCOUNT_LIMIT", "50"))
        if account_limit < 1:
            raise ValueError
    except ValueError:
        raise ImproperlyConfigured("VAULT_ACCOUNT_LIMIT requires a positive integer.") from None

    return {
        "PRODUCTION": production,
        "SECRET_KEY": secret or "local-vault-development-only-key",
        "ALLOWED_HOSTS": hosts,
        "DATABASES": {"default": _database(env.get("DATABASE_URL", ""), production, base_dir)},
        "PROXY_MODE": proxy_mode,
        "TRUSTED_PROXY_NETWORKS": proxy_networks,
        "ACCOUNT_LIMIT": account_limit,
        "SPA_ROOT": Path(env.get("VAULT_SPA_ROOT") or base_dir.parent / "frontend" / "dist"),
    }
