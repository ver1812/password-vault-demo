import base64
import json
import tempfile
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from io import StringIO
from pathlib import Path
from threading import Barrier
from unittest import skipUnless

from django.conf import settings
from django.contrib.sessions.models import Session
from django.core.exceptions import ImproperlyConfigured
from django.core.management import call_command
from django.db import close_old_connections, connection
from django.test import Client, SimpleTestCase, TestCase, TransactionTestCase, override_settings
from django.utils import timezone

from config.runtime import configuration

from .models import Account, Entry, RetiredEntryId, Vault

PASSWORD = "Squirrel!trumpet-72931"


def encoded(length, marker=1):
    return base64.urlsafe_b64encode(bytes([marker]) * length).decode().rstrip("=")


def envelopes(marker=1):
    common = {"version": 1, "nonce": encoded(12, marker), "ciphertext": encoded(48, marker)}
    return {
        "passphrase_envelope": {
            **common,
            "salt": encoded(16, marker),
            "memory_kib": 65536,
            "iterations": 3,
            "parallelism": 4,
        },
        "recovery_envelope": {**common, "salt": encoded(32, marker)},
    }


def new_vault():
    return {"id": str(uuid.uuid4()), **envelopes()}


def new_entry():
    return {
        "id": str(uuid.uuid4()),
        "version": 1,
        "nonce": encoded(12),
        "ciphertext": encoded(32),
    }


def send(client, method, path, body, **headers):
    token = client.get("/api/session/").json()["csrf_token"]
    return client.generic(
        method, path, json.dumps(body), content_type="application/json",
        HTTP_X_CSRFTOKEN=token, **headers,
    )


def create_account(client, username):
    return send(client, "POST", "/api/signup/", {"username": username, "password": PASSWORD})


class API(TestCase):
    def setUp(self):
        self.client = Client(enforce_csrf_checks=True)

    def sign_in_and_create_vault(self):
        self.assertEqual(create_account(self.client, "demo-user").status_code, 201)
        vault = new_vault()
        self.assertEqual(send(self.client, "POST", "/api/vault/", vault).status_code, 201)
        return vault

    def test_session_csrf_separate_password_and_sign_out(self):
        session = self.client.get("/api/session/").json()
        self.assertIsNone(session["username"])
        self.assertIsNone(session["expires_at"])
        payload = {"username": "Demo-User", "password": PASSWORD}
        no_token = self.client.post("/api/signup/", payload, content_type="application/json")
        self.assertEqual(no_token.status_code, 403)
        cross_origin = send(
            self.client, "POST", "/api/signup/", payload, HTTP_ORIGIN="https://elsewhere.test",
        )
        self.assertEqual(cross_origin.status_code, 403)
        created = create_account(self.client, "Demo-User")
        self.assertEqual(created.status_code, 201)
        self.assertEqual(created.json()["username"], "demo-user")
        self.assertIsNotNone(created.json()["expires_at"])
        self.assertTrue(Account.objects.get().password.startswith("argon2$argon2id$"))
        signed_out = send(self.client, "POST", "/api/logout/", {})
        self.assertIsNone(signed_out.json()["username"])
        private = self.client.get("/api/vault/")
        self.assertEqual(private.status_code, 401)
        self.assertEqual(private["Cache-Control"], "no-store")
        signed_in = send(self.client, "POST", "/api/login/", payload)
        self.assertEqual(signed_in.json()["username"], "demo-user")
        self.assertEqual(signed_in.json()["expires_at"], created.json()["expires_at"])

    def test_owner_scope_and_missing_records(self):
        owner_vault = self.sign_in_and_create_vault()
        entry = new_entry()
        self.assertEqual(send(self.client, "POST", "/api/entries/", entry).status_code, 201)

        other = Client(enforce_csrf_checks=True)
        self.assertEqual(create_account(other, "other-user").status_code, 201)
        self.assertNotEqual(
            self.client.cookies[settings.SESSION_COOKIE_NAME].value,
            other.cookies[settings.SESSION_COOKIE_NAME].value,
        )
        self.assertEqual(other.get("/api/vault/").status_code, 404)
        other_vault = {"id": owner_vault["id"], **envelopes(2)}
        self.assertEqual(send(other, "POST", "/api/vault/", other_vault).status_code, 201)
        self.assertEqual(other.get("/api/entries/").json(), {"entries": []})
        update = {key: value for key, value in entry.items() if key != "id"}
        update["expected_revision"] = 1
        foreign = send(other, "PATCH", f'/api/entries/{entry["id"]}/', update)
        missing = send(other, "PATCH", f"/api/entries/{uuid.uuid4()}/", update)
        self.assertEqual(foreign.status_code, 404)
        self.assertEqual(foreign.content, missing.content)
        self.assertEqual(
            send(other, "POST", f'/api/entries/{entry["id"]}/delete/', {"expected_revision": 1})
            .status_code,
            404,
        )
        self.assertEqual(self.client.get("/api/vault/").json()["recovery_envelope"],
                         owner_vault["recovery_envelope"])
        self.assertEqual(other.get("/api/vault/").json()["recovery_envelope"],
                         other_vault["recovery_envelope"])

    def test_envelope_replacement_is_atomic_and_revision_checked(self):
        vault = self.sign_in_and_create_vault()
        retry = send(self.client, "POST", "/api/vault/", vault)
        self.assertEqual(retry.status_code, 200)
        self.assertEqual(retry.json()["revision"], 1)

        invalid = envelopes(2)
        invalid["recovery_envelope"]["nonce"] += "="
        denied = send(self.client, "PATCH", "/api/vault/", {**invalid, "expected_revision": 1})
        self.assertEqual(denied.status_code, 400)
        self.assertEqual(self.client.get("/api/vault/").json(), retry.json())
        rotated = send(self.client, "PATCH", "/api/vault/", {**envelopes(3), "expected_revision": 1})
        self.assertEqual(rotated.json(), {"id": vault["id"], "revision": 2, **envelopes(3)})
        stale = send(self.client, "PATCH", "/api/vault/", {**envelopes(4), "expected_revision": 1})
        self.assertEqual(stale.status_code, 409)
        self.assertEqual(self.client.get("/api/vault/").json(), rotated.json())

    def test_entry_retry_limits_revisions_and_delete(self):
        self.sign_in_and_create_vault()
        entry = {**new_entry(), "ciphertext": encoded(16 * 1024)}
        first = send(self.client, "POST", "/api/entries/", entry)
        self.assertEqual(first.status_code, 201)
        duplicate = send(self.client, "POST", "/api/entries/", entry)
        self.assertEqual(duplicate.status_code, 200)
        self.assertEqual(duplicate.json(), first.json())
        different = send(self.client, "POST", "/api/entries/", {**entry, "nonce": encoded(12, 2)})
        self.assertEqual(different.status_code, 409)
        oversized = send(
            self.client, "POST", "/api/entries/", {**new_entry(), "ciphertext": encoded(16385)},
        )
        self.assertEqual(oversized.status_code, 400)
        payload = {"version": 1, "nonce": encoded(12, 3), "ciphertext": encoded(32, 3)}
        detail = f'/api/entries/{entry["id"]}/'
        self.assertEqual(send(self.client, "PATCH", detail, {**payload, "expected_revision": True})
                         .status_code, 400)
        updated = send(self.client, "PATCH", detail, {**payload, "expected_revision": 1})
        self.assertEqual(updated.json()["revision"], 2)
        self.assertEqual(send(self.client, "PATCH", detail, {**payload, "expected_revision": 1})
                         .status_code, 409)
        delete = f"{detail}delete/"
        self.assertEqual(send(self.client, "POST", delete, {"expected_revision": 1}).status_code, 409)
        self.assertEqual(send(self.client, "POST", delete, {"expected_revision": 2}).status_code, 204)
        self.assertEqual(self.client.get("/api/entries/").json(), {"entries": []})
        delayed = send(self.client, "POST", "/api/entries/", entry)
        self.assertEqual(delayed.status_code, 409)
        self.assertFalse(Entry.objects.exists())
        self.assertEqual(str(RetiredEntryId.objects.get().public_id), entry["id"])

    def test_unexpected_and_oversized_request_data_is_not_echoed(self):
        self.sign_in_and_create_vault()
        marker = "fictional plaintext marker"
        result = send(self.client, "POST", "/api/entries/", {**new_entry(), "label": marker})
        self.assertEqual(result.status_code, 400)
        self.assertNotContains(result, marker, status_code=400)
        result = send(self.client, "POST", "/api/entries/", {"label": marker * 2000})
        self.assertEqual(result.status_code, 413)
        self.assertNotContains(result, marker, status_code=413)
        self.assertFalse(Entry.objects.exists())

    def test_expired_demo_access_is_denied_and_data_is_deleted(self):
        self.sign_in_and_create_vault()
        self.assertEqual(send(self.client, "POST", "/api/entries/", new_entry()).status_code, 201)
        old = timezone.now() - timedelta(seconds=1)
        Account.objects.update(expires_at=old)
        Session.objects.update(expire_date=old)
        self.assertEqual(self.client.get("/api/entries/").status_code, 401)
        denied = send(
            self.client, "POST", "/api/login/", {"username": "demo-user", "password": PASSWORD},
        )
        self.assertEqual(denied.status_code, 401)
        call_command("cleanup_expired", stdout=StringIO())
        self.assertFalse(Account.objects.exists())
        self.assertFalse(Vault.objects.exists())
        self.assertFalse(Entry.objects.exists())
        self.assertFalse(Session.objects.exists())

    @override_settings(ACCOUNT_LIMIT=1)
    def test_signup_capacity_and_signin_throttling(self):
        self.sign_in_and_create_vault()
        other = Client(enforce_csrf_checks=True)
        self.assertEqual(create_account(other, "second-user").status_code, 409)
        for _ in range(5):
            rejected = send(
                other, "POST", "/api/login/", {"username": "demo-user", "password": "no"},
            )
            self.assertEqual(rejected.status_code, 401)
        limited = send(
            other, "POST", "/api/login/", {"username": "demo-user", "password": PASSWORD},
        )
        self.assertEqual(limited.status_code, 429)
        self.assertGreater(int(limited["Retry-After"]), 0)


class Runtime(SimpleTestCase):
    def test_render_derives_host_and_requires_postgresql_tls(self):
        env = {
            "DJANGO_ENV": "production",
            "DJANGO_SECRET_KEY": "example-" + "abcdefghijklmnopqrstuvwxyz" * 2,
            "DJANGO_PROXY_MODE": "render",
            "RENDER": "true",
            "RENDER_SERVICE_TYPE": "web",
            "RENDER_EXTERNAL_HOSTNAME": "test-vault.onrender.com",
            "DATABASE_URL": "postgres://vault:local-fixture@db.example/vault"
            "?sslmode=verify-full&sslrootcert=/tmp/vault-fixture-root.pem",
        }
        config = configuration(env, Path("."))
        self.assertEqual(config["ALLOWED_HOSTS"], ["test-vault.onrender.com"])
        self.assertEqual(config["DATABASES"]["default"]["OPTIONS"]["sslmode"], "verify-full")
        with self.assertRaises(ImproperlyConfigured):
            configuration({**env, "DATABASE_URL": env["DATABASE_URL"].replace("verify-full", "require")}, Path("."))
        with self.assertRaises(ImproperlyConfigured):
            configuration({**env, "RENDER_SERVICE_TYPE": "pserv"}, Path("."))

    def test_static_spa_fallback_and_private_api_headers(self):
        with tempfile.TemporaryDirectory() as root:
            Path(root, "index.html").write_text("<p>Vault interface</p>", encoding="utf-8")
            Path(root, "assets").mkdir()
            with override_settings(SPA_ROOT=Path(root), STATIC_ROOT=Path(root, "assets")):
                page = self.client.get("/workspace")
                self.assertEqual(page.status_code, 200)
                self.assertEqual(b"".join(page.streaming_content), b"<p>Vault interface</p>")
                self.assertIn("worker-src 'self'", page["Content-Security-Policy"])
                self.assertIn("'wasm-unsafe-eval'", page["Content-Security-Policy"])
                self.assertEqual(self.client.get("/assets/missing.js").status_code, 404)
                api = self.client.get("/api/missing/")
                self.assertEqual(api.status_code, 404)
                self.assertEqual(api["Cache-Control"], "no-store")
                self.assertEqual(api.json(), {"error": "Not found."})


@skipUnless(connection.vendor == "postgresql", "requires PostgreSQL row locks")
class ConcurrentAPI(TransactionTestCase):
    def test_competing_writes_have_one_winner(self):
        account = Account.objects.create_user(username="competing-user", password=PASSWORD)
        clients = [Client(enforce_csrf_checks=True), Client(enforce_csrf_checks=True)]
        for client in clients:
            client.force_login(account)
        self.assertEqual(send(clients[0], "POST", "/api/vault/", new_vault()).status_code, 201)
        barrier = Barrier(2, timeout=10)

        def rotate(index):
            close_old_connections()
            try:
                barrier.wait()
                return send(
                    clients[index], "PATCH", "/api/vault/",
                    {**envelopes(index + 2), "expected_revision": 1},
                )
            finally:
                close_old_connections()

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(rotate, range(2)))
        self.assertEqual(sorted(response.status_code for response in results), [200, 409])
        winner = next(response for response in results if response.status_code == 200)
        self.assertEqual(clients[0].get("/api/vault/").json(), winner.json())
