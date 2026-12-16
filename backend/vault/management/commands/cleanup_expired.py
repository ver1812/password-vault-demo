from django.core.management.base import BaseCommand

from ...cleanup import cleanup_expired


class Command(BaseCommand):
    help = "Delete expired demo accounts, encrypted vault records, sessions and rate counters."

    def handle(self, *args, **options):
        accounts, sessions, counters = cleanup_expired()
        self.stdout.write(f"Removed {accounts} account(s), {sessions} session(s), {counters} counter(s).")
