from datetime import timedelta

from django.contrib.auth.models import AbstractUser
from django.db import models
from django.utils import timezone


def account_deadline():
    return timezone.now() + timedelta(hours=24)


class Account(AbstractUser):
    expires_at = models.DateTimeField(default=account_deadline, db_index=True)


class AdmissionGate(models.Model):
    """A seeded singleton row serializes demo account admission."""

    name = models.CharField(max_length=16, primary_key=True)


class AuthAttempt(models.Model):
    key = models.CharField(max_length=64, primary_key=True)
    expires_at = models.DateTimeField(db_index=True)
    count = models.PositiveIntegerField(default=0)


class Vault(models.Model):
    owner = models.OneToOneField(Account, on_delete=models.CASCADE)
    public_id = models.UUIDField()
    revision = models.PositiveBigIntegerField(default=1)
    passphrase_envelope = models.JSONField()
    recovery_envelope = models.JSONField()


class Entry(models.Model):
    vault = models.ForeignKey(Vault, on_delete=models.CASCADE)
    public_id = models.UUIDField()
    revision = models.PositiveBigIntegerField(default=1)
    version = models.PositiveSmallIntegerField()
    nonce = models.CharField(max_length=16)
    ciphertext = models.TextField()

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["vault", "public_id"], name="vault_entry_unique_id")
        ]


class RetiredEntryId(models.Model):
    vault = models.ForeignKey(Vault, on_delete=models.CASCADE)
    public_id = models.UUIDField()

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["vault", "public_id"], name="vault_retired_unique_id")
        ]
