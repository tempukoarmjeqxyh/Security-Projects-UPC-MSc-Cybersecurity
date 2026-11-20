
import uuid
from datetime import datetime, timezone

from django.contrib.auth import get_user_model
from django.db import connection
from django.db.migrations.executor import MigrationExecutor
from django.test import TransactionTestCase

from accounts.models import UserProfile


class BankTransactionMigrationTests(TransactionTestCase):
    old_target = ("transactions", "0001_initial")
    new_target = ("transactions", "0003_banktransaction_rejection_code_and_more")

    def migrate_to(self, target):
        executor = MigrationExecutor(connection)
        executor.migrate([target])
        return executor.loader.project_state([target]).apps

    def setUp(self):
        old_apps = self.migrate_to(self.old_target)
        OldAccount = old_apps.get_model("banking", "BankAccount")
        OldTransfer = old_apps.get_model("transactions", "Transfer")
        User = get_user_model()
        self.actor = User.objects.create_user(username="legacy_sender")
        recipient = User.objects.create_user(username="legacy_recipient")
        for user in (self.actor, recipient):
            UserProfile.objects.create(user=user)
        source = OldAccount.objects.create(user_id=self.actor.pk, balance_cents=8000)
        destination = OldAccount.objects.create(user_id=recipient.pk, balance_cents=5000)
        self.source_id = source.pk
        self.destination_id = destination.pk
        self.completed_key = uuid.uuid4()
        self.completed_id = None
        for index, status in enumerate(("COMPLETED", "PENDING_APPROVAL", "REJECTED")):
            operation = OldTransfer.objects.create(
                id=uuid.uuid4(),
                source_account_id=source.pk,
                destination_account_id=destination.pk,
                amount_cents=2000 + index,
                currency="EUR",
                status=status,
                executed_at=datetime(2026, 10, 1, 12, tzinfo=timezone.utc) if status == "COMPLETED" else None,
                idempotency_key=self.completed_key if status == "COMPLETED" else uuid.uuid4(),
            )
            # A fixed historical date also detects accidental auto_now_add resets.
            OldTransfer.objects.filter(pk=operation.pk).update(
                created_at=datetime(2026, 10, 1, 11, tzinfo=timezone.utc)
            )
            if status == "COMPLETED":
                self.completed_id = operation.pk
        # The old scope allowed the same key for another source owner.
        OldTransfer.objects.create(
            source_account_id=destination.pk,
            destination_account_id=source.pk,
            amount_cents=100,
            idempotency_key=self.completed_key,
        )
        self.before = list(OldTransfer.objects.order_by("id").values())
        self.balances_before = list(OldAccount.objects.order_by("id").values_list("id", "balance_cents"))

    def tearDown(self):
        # Leave the TEST database at its latest schema for the rest of the suite.
        try:
            self.migrate_to(self.new_target)
        finally:
            super().tearDown()

    def test_migration_preserves_history_and_completed_request_can_be_replayed(self):
        apps = self.migrate_to(self.new_target)
        NewOperation = apps.get_model("transactions", "BankTransaction")
        NewAccount = apps.get_model("banking", "BankAccount")
        self.assertEqual(NewOperation.objects.count(), len(self.before))
        for old in self.before:
            new = NewOperation.objects.values().get(pk=old["id"])
            self.assertEqual({key: new[key] for key in old}, old)
            self.assertEqual(new["transaction_type"], "WIRE_TRANSFER")
            owner = NewAccount.objects.get(pk=old["source_account_id"]).user_id
            self.assertEqual(new["requester_id"], owner)
        self.assertEqual(
            list(NewAccount.objects.order_by("id").values_list("id", "balance_cents")),
            self.balances_before,
        )

        from ..services import transfer_between_customers

        replay = transfer_between_customers(
            actor=self.actor, recipient_account_id=self.destination_id,
            amount_cents=2000, idempotency_key=self.completed_key,
        )
        self.assertEqual(replay.pk, self.completed_id)
        self.assertEqual(NewOperation.objects.count(), len(self.before))
        self.assertEqual(
            list(NewAccount.objects.order_by("id").values_list("id", "balance_cents")),
            self.balances_before,
        )

    def test_wire_only_data_can_round_trip_to_legacy_schema(self):
        self.migrate_to(self.new_target)
        old_apps = self.migrate_to(self.old_target)
        OldTransfer = old_apps.get_model("transactions", "Transfer")
        self.assertEqual(list(OldTransfer.objects.order_by("id").values()), self.before)
        self.migrate_to(self.new_target)

    def test_reverse_is_refused_when_a_deposit_would_be_lost(self):
        apps = self.migrate_to(self.new_target)
        NewOperation = apps.get_model("transactions", "BankTransaction")
        deposit = NewOperation.objects.create(
            requester_id=self.actor.pk,
            transaction_type="ACCOUNT_DEPOSIT",
            destination_account_id=self.destination_id,
            amount_cents=100,
            idempotency_key=uuid.uuid4(),
        )
        with self.assertRaisesRegex(RuntimeError, "Cannot reverse this migration"):
            self.migrate_to(self.old_target)
        self.assertTrue(NewOperation.objects.filter(pk=deposit.pk).exists())
        self.assertEqual(NewOperation.objects.count(), len(self.before) + 1)

    def test_rejection_migration_preserves_all_types_and_historical_reasons_stay_null(self):
        apps = self.migrate_to(("transactions", "0002_banktransaction"))
        Operation = apps.get_model("transactions", "BankTransaction")
        for kind in ("ACCOUNT_DEPOSIT", "ACCOUNT_WITHDRAWAL"):
            for status in ("PENDING_APPROVAL", "COMPLETED", "REJECTED"):
                Operation.objects.create(
                    requester_id=self.actor.pk, transaction_type=kind,
                    source_account_id=self.source_id if kind == "ACCOUNT_WITHDRAWAL" else None,
                    destination_account_id=self.source_id if kind == "ACCOUNT_DEPOSIT" else None,
                    amount_cents=2000, idempotency_key=uuid.uuid4(), status=status,
                    executed_at=datetime(2026, 10, 1, 12, tzinfo=timezone.utc) if status == "COMPLETED" else None,
                )
        before = list(Operation.objects.order_by("id").values())
        apps = self.migrate_to(self.new_target)
        Operation = apps.get_model("transactions", "BankTransaction")
        after = list(Operation.objects.order_by("id").values())
        self.assertEqual(len(after), len(before))
        for original, migrated in zip(before, after):
            self.assertIsNone(migrated.pop("rejection_code"))
            self.assertEqual(migrated, original)
        Account = apps.get_model("banking", "BankAccount")
        self.assertEqual(
            list(Account.objects.order_by("id").values_list("id", "balance_cents")),
            self.balances_before,
        )
