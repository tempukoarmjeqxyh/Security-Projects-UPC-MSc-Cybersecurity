import uuid

from django.contrib.auth import get_user_model
from django.db import IntegrityError, transaction
from django.db.models.deletion import ProtectedError
from django.test import TestCase
from django.utils import timezone

from banking.models import BankAccount

from ..models import BankTransaction


class BankTransactionTests(TestCase):
    def setUp(self):
        users = get_user_model().objects
        self.source = BankAccount.objects.create(
            user=users.create_user(username="sender"), balance_cents=10000
        )
        self.destination = BankAccount.objects.create(
            user=users.create_user(username="recipient"), balance_cents=3000
        )
        self.key = uuid.uuid4()

    def create_transfer(self, **overrides):
        values = {
            "source_account": self.source,
            "requester": self.source.user,
            "transaction_type": BankTransaction.Type.WIRE_TRANSFER,
            "destination_account": self.destination,
            "amount_cents": 2000,
            "idempotency_key": self.key,
        }
        values.update(overrides)
        return BankTransaction.objects.create(**values)

    # test that a valid transfer is created with the correct default values
    def test_valid_transfer_defaults_to_pending(self):
        transfer = self.create_transfer()
        transfer.refresh_from_db()

        self.assertIsInstance(transfer.pk, uuid.UUID)
        self.assertEqual(transfer.pk.version, 4)
        self.assertEqual(transfer.status, BankTransaction.Status.PENDING_APPROVAL)
        self.assertEqual(transfer.currency, "EUR")
        self.assertEqual(transfer.amount_cents, 2000)
        self.assertIsNotNone(transfer.created_at)
        self.assertIsNone(transfer.executed_at)
        self.assertEqual(transfer.idempotency_key, self.key)
        self.assertEqual(self.source.outgoing_transactions.get(), transfer)
        self.assertEqual(self.destination.incoming_transactions.get(), transfer)

    #test that the database rejects zero and negative amounts, and that the amount remains unchanged after the failed update
    def test_database_rejects_zero_and_negative_amounts(self):
        transfer = self.create_transfer()
        for amount in (0, -1):
            with self.subTest(amount=amount):
                with self.assertRaises(IntegrityError):
                    with transaction.atomic():
                        BankTransaction.objects.filter(pk=transfer.pk).update(
                            amount_cents=amount
                        )
        transfer.refresh_from_db()
        self.assertEqual(transfer.amount_cents, 2000)

    #test that the database rejects transfers with the same source and destination accounts
    def test_database_rejects_same_source_and_destination(self):
        with self.assertRaises(IntegrityError):
            with transaction.atomic():
                self.create_transfer(destination_account=self.source)

    #test that the database rejects invalid currency and status values, and that the transfer remains unchanged after the failed update
    def test_database_rejects_invalid_currency_and_status(self):
        transfer = self.create_transfer()
        for invalid in ({"currency": "USD"}, {"status": "UNKNOWN"}):
            with self.subTest(invalid=invalid):
                with self.assertRaises(IntegrityError):
                    with transaction.atomic():
                        BankTransaction.objects.filter(pk=transfer.pk).update(**invalid)

    # A requester may reuse a key only when referring to the same operation.
    def test_idempotency_key_is_unique_per_requester(self):
        first = self.create_transfer()
        with self.assertRaises(IntegrityError):
            with transaction.atomic():
                self.create_transfer()

        other_source = self.create_transfer(
            source_account=self.destination, destination_account=self.source,
            requester=self.destination.user
        )
        other_key = self.create_transfer(idempotency_key=uuid.uuid4())
        self.assertNotEqual(first.pk, other_source.pk)
        self.assertNotEqual(first.pk, other_key.pk)
        self.assertEqual(BankTransaction.objects.count(), 3)

    #test that the idempotency key is required and has no default value, and that the database rejects transfers with a null idempotency key
    def test_idempotency_key_is_required_and_has_no_default(self):
        self.assertFalse(BankTransaction._meta.get_field("idempotency_key").has_default())
        with self.assertRaises(IntegrityError):
            with transaction.atomic():
                self.create_transfer(idempotency_key=None)

    #test that the database rejects inconsistent combinations of status and executed_at values, and that the transfer remains unchanged after the failed update
    def test_database_rejects_inconsistent_execution_date(self):
        transfer = self.create_transfer()
        invalid_combinations = [
            (BankTransaction.Status.COMPLETED, None),
            (BankTransaction.Status.PENDING_APPROVAL, timezone.now()),
            (BankTransaction.Status.REJECTED, timezone.now()),
        ]
        for status, executed_at in invalid_combinations:
            with self.subTest(status=status):
                with self.assertRaises(IntegrityError):
                    with transaction.atomic():
                        BankTransaction.objects.filter(pk=transfer.pk).update(
                            status=status, executed_at=executed_at
                        )
        transfer.refresh_from_db()
        self.assertEqual(transfer.status, BankTransaction.Status.PENDING_APPROVAL)
        self.assertIsNone(transfer.executed_at)
    #test that the database accepts valid combinations of status and executed_at values, and that the transfer is updated correctly
    def test_valid_status_and_execution_date_combinations(self):
        for status, executed_at in [
            (BankTransaction.Status.PENDING_APPROVAL, None),
            (BankTransaction.Status.REJECTED, None),
            (BankTransaction.Status.COMPLETED, timezone.now()),
        ]:
            with self.subTest(status=status):
                transfer = self.create_transfer(
                    status=status,
                    executed_at=executed_at,
                    idempotency_key=uuid.uuid4(),
                )
                transfer.refresh_from_db()
                self.assertEqual(transfer.status, status)
                self.assertEqual(transfer.executed_at, executed_at)
    # test that the database protects referenced accounts from deletion, and that the transfer remains unchanged after the failed deletion attempts
    def test_referenced_accounts_are_protected(self):
        transfer = self.create_transfer()
        for account in (self.source, self.destination):
            with self.subTest(account=account.pk):
                with self.assertRaises(ProtectedError):
                    account.delete()
                self.assertTrue(BankAccount.objects.filter(pk=account.pk).exists())
        self.assertTrue(BankTransaction.objects.filter(pk=transfer.pk).exists())

    # test that creating a transfer does not change the balances of the source and destination accounts
    def test_creating_transfer_does_not_change_balances(self):
        for status, executed_at in [
            (BankTransaction.Status.PENDING_APPROVAL, None),
            (BankTransaction.Status.REJECTED, None),
            (BankTransaction.Status.COMPLETED, timezone.now()),
        ]:
            with self.subTest(status=status):
                self.create_transfer(
                    status=status,
                    executed_at=executed_at,
                    idempotency_key=uuid.uuid4(),
                )
                self.source.refresh_from_db()
                self.destination.refresh_from_db()
                self.assertEqual(self.source.balance_cents, 10000)
                self.assertEqual(self.destination.balance_cents, 3000)

    def test_account_combinations_are_enforced_for_every_type(self):
        accounts = (None, self.source, self.destination)
        for kind in BankTransaction.Type.values:
            for source in accounts:
                for destination in accounts:
                    valid = (
                        (kind == BankTransaction.Type.WIRE_TRANSFER
                         and source is not None and destination is not None
                         and source.pk != destination.pk)
                        or (kind == BankTransaction.Type.ACCOUNT_DEPOSIT
                            and source is None and destination is not None)
                        or (kind == BankTransaction.Type.ACCOUNT_WITHDRAWAL
                            and source is not None and destination is None)
                    )
                    with self.subTest(kind=kind, source=source, destination=destination):
                        values = dict(
                            transaction_type=kind, source_account=source,
                            destination_account=destination, idempotency_key=uuid.uuid4(),
                        )
                        if valid:
                            self.create_transfer(**values)
                        else:
                            with self.assertRaises(IntegrityError):
                                with transaction.atomic():
                                    self.create_transfer(**values)
        self.assertEqual(BankTransaction.objects.count(), 6)
        self.source.refresh_from_db()
        self.destination.refresh_from_db()
        self.assertEqual((self.source.balance_cents, self.destination.balance_cents), (10000, 3000))

    def test_invalid_or_missing_type_and_missing_requester_are_rejected(self):
        for changes in (
            {"transaction_type": "UNKNOWN"},
            {"transaction_type": ""},
            {"requester": None},
        ):
            with self.subTest(changes=tuple(changes)):
                with self.assertRaises(IntegrityError):
                    with transaction.atomic():
                        self.create_transfer(**changes)
        self.assertFalse(BankTransaction._meta.get_field("transaction_type").has_default())

    def test_one_requester_cannot_reuse_a_key_across_operation_types(self):
        self.create_transfer()
        for kind, source, destination in (
            (BankTransaction.Type.ACCOUNT_DEPOSIT, None, self.destination),
            (BankTransaction.Type.ACCOUNT_WITHDRAWAL, self.source, None),
        ):
            with self.subTest(kind=kind):
                with self.assertRaises(IntegrityError):
                    with transaction.atomic():
                        self.create_transfer(
                            transaction_type=kind,
                            source_account=source,
                            destination_account=destination,
                        )
        self.assertEqual(BankTransaction.objects.count(), 1)

    def test_deposits_without_source_have_a_non_nullable_unique_scope(self):
        self.create_transfer(
            transaction_type=BankTransaction.Type.ACCOUNT_DEPOSIT,
            source_account=None,
        )
        with self.assertRaises(IntegrityError):
            with transaction.atomic():
                self.create_transfer(
                    transaction_type=BankTransaction.Type.ACCOUNT_DEPOSIT,
                    source_account=None, destination_account=self.source,
                )
        other_requester = self.create_transfer(
            transaction_type=BankTransaction.Type.ACCOUNT_DEPOSIT,
            source_account=None, requester=self.destination.user,
        )
        self.assertEqual(other_requester.idempotency_key, self.key)

    def test_requester_is_protected_even_without_owning_an_account(self):
        requester = get_user_model().objects.create_user(username="requester")
        self.create_transfer(
            requester=requester,
            transaction_type=BankTransaction.Type.ACCOUNT_DEPOSIT,
            source_account=None,
        )
        with self.assertRaises(ProtectedError):
            requester.delete()

    def test_shared_constraints_also_apply_to_deposits_and_withdrawals(self):
        for kind, source, destination in (
            (BankTransaction.Type.ACCOUNT_DEPOSIT, None, self.destination),
            (BankTransaction.Type.ACCOUNT_WITHDRAWAL, self.source, None),
        ):
            operation = self.create_transfer(
                transaction_type=kind, source_account=source,
                destination_account=destination, idempotency_key=uuid.uuid4(),
            )
            for invalid in (
                {"amount_cents": 0}, {"amount_cents": -1}, {"currency": "USD"},
                {"status": "UNKNOWN"}, {"status": "COMPLETED", "executed_at": None},
                {"executed_at": timezone.now()},
            ):
                with self.subTest(kind=kind, changes=tuple(invalid)):
                    with self.assertRaises(IntegrityError):
                        with transaction.atomic():
                            BankTransaction.objects.filter(pk=operation.pk).update(**invalid)
