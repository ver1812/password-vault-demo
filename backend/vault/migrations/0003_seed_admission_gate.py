from django.db import migrations


def seed_gate(apps, schema_editor):
    gate = apps.get_model("vault", "AdmissionGate")
    gate.objects.using(schema_editor.connection.alias).get_or_create(pk="demo")


def unseed_gate(apps, schema_editor):
    gate = apps.get_model("vault", "AdmissionGate")
    gate.objects.using(schema_editor.connection.alias).filter(pk="demo").delete()


class Migration(migrations.Migration):
    dependencies = [("vault", "0002_retiredentryid")]
    operations = [migrations.RunPython(seed_gate, reverse_code=unseed_gate)]
