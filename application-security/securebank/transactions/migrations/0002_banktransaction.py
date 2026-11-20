"""Preserve legacy transfers while introducing the shared operation model."""

import django.db.models.deletion
from django.conf import settings
from django.db import migrations, models


def populate_requesters(apps, schema_editor):
    BankTransaction = apps.get_model("transactions", "BankTransaction")
    alias = schema_editor.connection.alias
    # Historical contract: the actor owned the source account. Legacy rows have
    # no actor field, so we use source ownership at the time of this migration.
    operations = BankTransaction.objects.using(alias).select_related("source_account")
    for operation in operations.iterator():
        BankTransaction.objects.using(alias).filter(pk=operation.pk).update(
            requester_id=operation.source_account.user_id
        )


def check_legacy_compatibility(apps, schema_editor):
    BankTransaction = apps.get_model("transactions", "BankTransaction")
    operations = BankTransaction.objects.using(schema_editor.connection.alias)
    if operations.exclude(
        transaction_type="WIRE_TRANSFER",
        requester_id=models.F("source_account__user_id"),
    ).exists():
        raise RuntimeError(
            "Cannot reverse this migration: some operations cannot be represented "
            "by the legacy Transfer model."
        )


class Migration(migrations.Migration):
    dependencies = [
        ("transactions", "0001_initial"),
        migrations.swappable_dependency(settings.AUTH_USER_MODEL),
    ]

    operations = [
        migrations.RenameModel(old_name="Transfer", new_name="BankTransaction"),
        migrations.RemoveConstraint(
            model_name="banktransaction", name="transactions_transfer_amount_positive",
        ),
        migrations.RemoveConstraint(
            model_name="banktransaction", name="transactions_transfer_accounts_different",
        ),
        migrations.RemoveConstraint(
            model_name="banktransaction", name="transactions_transfer_currency_eur",
        ),
        migrations.RemoveConstraint(
            model_name="banktransaction", name="transactions_transfer_status_valid",
        ),
        migrations.RemoveConstraint(
            model_name="banktransaction", name="transactions_transfer_source_idempotency_unique",
        ),
        migrations.RemoveConstraint(
            model_name="banktransaction", name="transactions_transfer_execution_consistent",
        ),
        migrations.AddField(
            model_name="banktransaction",
            name="transaction_type",
            field=models.CharField(
                max_length=18,
                choices=[
                    ("WIRE_TRANSFER", "Wire transfer"),
                    ("ACCOUNT_DEPOSIT", "Account deposit"),
                    ("ACCOUNT_WITHDRAWAL", "Account withdrawal"),
                ],
                default="WIRE_TRANSFER",
            ),
            preserve_default=False,
        ),
        migrations.AddField(
            model_name="banktransaction",
            name="requester",
            field=models.ForeignKey(
                to=settings.AUTH_USER_MODEL,
                on_delete=django.db.models.deletion.PROTECT,
                related_name="bank_transactions",
                null=True,
            ),
        ),
        migrations.RunPython(populate_requesters, migrations.RunPython.noop),
        migrations.AlterField(
            model_name="banktransaction",
            name="requester",
            field=models.ForeignKey(
                to=settings.AUTH_USER_MODEL,
                on_delete=django.db.models.deletion.PROTECT,
                related_name="bank_transactions",
            ),
        ),
        migrations.AlterField(
            model_name="banktransaction",
            name="source_account",
            field=models.ForeignKey(
                to="banking.bankaccount",
                on_delete=django.db.models.deletion.PROTECT,
                related_name="outgoing_transactions",
                null=True,
                blank=True,
            ),
        ),
        migrations.AlterField(
            model_name="banktransaction",
            name="destination_account",
            field=models.ForeignKey(
                to="banking.bankaccount",
                on_delete=django.db.models.deletion.PROTECT,
                related_name="incoming_transactions",
                null=True,
                blank=True,
            ),
        ),
        migrations.AddConstraint(
            model_name="banktransaction",
            constraint=models.CheckConstraint(
                condition=models.Q(amount_cents__gt=0), name="bank_tx_amount_positive",
            ),
        ),
        migrations.AddConstraint(
            model_name="banktransaction",
            constraint=models.CheckConstraint(
                condition=models.Q(transaction_type__in=[
                    "WIRE_TRANSFER", "ACCOUNT_DEPOSIT", "ACCOUNT_WITHDRAWAL",
                ]),
                name="bank_tx_type_valid",
            ),
        ),
        migrations.AddConstraint(
            model_name="banktransaction",
            constraint=models.CheckConstraint(
                condition=(
                    (models.Q(
                        transaction_type="WIRE_TRANSFER",
                        source_account__isnull=False,
                        destination_account__isnull=False,
                    ) & ~models.Q(source_account=models.F("destination_account")))
                    | models.Q(
                        transaction_type="ACCOUNT_DEPOSIT",
                        source_account__isnull=True,
                        destination_account__isnull=False,
                    )
                    | models.Q(
                        transaction_type="ACCOUNT_WITHDRAWAL",
                        source_account__isnull=False,
                        destination_account__isnull=True,
                    )
                ),
                name="bank_tx_accounts_for_type",
            ),
        ),
        migrations.AddConstraint(
            model_name="banktransaction",
            constraint=models.CheckConstraint(
                condition=models.Q(currency="EUR"), name="bank_tx_currency_eur",
            ),
        ),
        migrations.AddConstraint(
            model_name="banktransaction",
            constraint=models.CheckConstraint(
                condition=models.Q(status__in=["PENDING_APPROVAL", "COMPLETED", "REJECTED"]),
                name="bank_tx_status_valid",
            ),
        ),
        migrations.AddConstraint(
            model_name="banktransaction",
            constraint=models.UniqueConstraint(
                fields=["requester", "idempotency_key"],
                name="bank_tx_requester_key_unique",
            ),
        ),
        migrations.AddConstraint(
            model_name="banktransaction",
            constraint=models.CheckConstraint(
                condition=(
                    models.Q(status="COMPLETED", executed_at__isnull=False)
                    | models.Q(
                        status__in=["PENDING_APPROVAL", "REJECTED"],
                        executed_at__isnull=True,
                    )
                ),
                name="bank_tx_execution_consistent",
            ),
        ),
        # This runs first on reversal, before making accounts non-null again.
        migrations.RunPython(migrations.RunPython.noop, check_legacy_compatibility),
    ]
