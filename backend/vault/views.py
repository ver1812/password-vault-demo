from django.db import connection, transaction
from django.http import HttpResponse, JsonResponse
from django.utils import timezone

from . import validation
from .http import error, json_endpoint, not_found, unauthorized
from .models import Account, Entry, RetiredEntryId, Vault

ENVELOPES = {"passphrase_envelope", "recovery_envelope"}


def _account(request):
    account = Account.objects.select_for_update().filter(pk=request.user.pk, is_active=True).first()
    if account is not None and account.expires_at > timezone.now():
        return account
    return None


def _vault_record(vault):
    return {
        "id": str(vault.public_id),
        "revision": vault.revision,
        "passphrase_envelope": vault.passphrase_envelope,
        "recovery_envelope": vault.recovery_envelope,
    }


def _entry_record(entry):
    return {
        "id": str(entry.public_id),
        "revision": entry.revision,
        "version": entry.version,
        "nonce": entry.nonce,
        "ciphertext": entry.ciphertext,
    }


def _revision_conflict():
    return error("This record changed. Reload the latest version and try again.", 409)


@json_endpoint(("GET",))
def health(request, data):
    with connection.cursor() as cursor:
        cursor.execute("SELECT 1")
    return JsonResponse({"status": "ok"})


@json_endpoint(("GET", "POST", "PATCH"), authenticated=True)
@transaction.atomic
def vault_record(request, data):
    owner = _account(request)
    if owner is None:
        return unauthorized()
    vault = Vault.objects.filter(owner=owner).first()
    if request.method == "GET":
        return JsonResponse(_vault_record(vault)) if vault else not_found()
    if request.method == "POST":
        validation.fields(data, ENVELOPES | {"id"})
        public_id = validation.public_id(data["id"])
        passphrase, recovery = validation.envelopes(data)
        if vault is not None:
            if (
                vault.public_id == public_id
                and vault.passphrase_envelope == passphrase
                and vault.recovery_envelope == recovery
            ):
                return JsonResponse(_vault_record(vault))
            return error("A vault already exists for this account.", 409)
        vault = Vault.objects.create(
            owner=owner, public_id=public_id, passphrase_envelope=passphrase,
            recovery_envelope=recovery,
        )
        return JsonResponse(_vault_record(vault), status=201)

    if vault is None:
        return not_found()
    validation.fields(data, ENVELOPES | {"expected_revision"})
    expected = validation.revision(data["expected_revision"])
    passphrase, recovery = validation.envelopes(data)
    if expected != vault.revision or expected == validation.MAX_REVISION:
        return _revision_conflict()
    vault.passphrase_envelope = passphrase
    vault.recovery_envelope = recovery
    vault.revision += 1
    vault.save(update_fields=["passphrase_envelope", "recovery_envelope", "revision"])
    return JsonResponse(_vault_record(vault))


@json_endpoint(("GET", "POST"), authenticated=True)
@transaction.atomic
def entries(request, data):
    owner = _account(request)
    if owner is None:
        return unauthorized()
    vault = Vault.objects.filter(owner=owner).first()
    if vault is None:
        return not_found()
    if request.method == "GET":
        records = vault.entry_set.order_by("pk")
        return JsonResponse({"entries": [_entry_record(entry) for entry in records]})

    payload = validation.entry_payload(data, {"id"})
    public_id = validation.public_id(data["id"])
    existing = vault.entry_set.filter(public_id=public_id).first()
    if existing is not None:
        if all(getattr(existing, field) == value for field, value in payload.items()):
            return JsonResponse(_entry_record(existing))
        return error("An entry with this ID already exists.", 409)
    if vault.retiredentryid_set.filter(public_id=public_id).exists():
        return error("This entry was deleted. Start a new entry to save it again.", 409)
    count = vault.entry_set.count()
    if count >= validation.MAX_ENTRIES:
        return error("This vault has reached its limit of 50 entries.", 409)
    if count + vault.retiredentryid_set.count() >= validation.MAX_ENTRY_IDS:
        return error("This demo has reached its lifetime limit of 500 entry IDs.", 409)
    entry = vault.entry_set.create(public_id=public_id, **payload)
    return JsonResponse(_entry_record(entry), status=201)


@json_endpoint(("PATCH",), authenticated=True)
@transaction.atomic
def entry_record(request, data, entry_id):
    owner = _account(request)
    if owner is None:
        return unauthorized()
    entry = Entry.objects.filter(vault__owner=owner, public_id=entry_id).first()
    if entry is None:
        return not_found()
    payload = validation.entry_payload(data, {"expected_revision"})
    expected = validation.revision(data["expected_revision"])
    if expected != entry.revision or expected == validation.MAX_REVISION:
        return _revision_conflict()
    for field, value in payload.items():
        setattr(entry, field, value)
    entry.revision += 1
    entry.save(update_fields=[*payload, "revision"])
    return JsonResponse(_entry_record(entry))


@json_endpoint(("POST",), authenticated=True)
@transaction.atomic
def delete_entry(request, data, entry_id):
    owner = _account(request)
    if owner is None:
        return unauthorized()
    entry = Entry.objects.filter(vault__owner=owner, public_id=entry_id).first()
    if entry is None:
        return not_found()
    validation.fields(data, {"expected_revision"})
    if validation.revision(data["expected_revision"]) != entry.revision:
        return _revision_conflict()
    RetiredEntryId.objects.create(vault_id=entry.vault_id, public_id=entry.public_id)
    entry.delete()
    return HttpResponse(status=204)
