import sqlite3
import uuid
from decimal import Decimal
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.contrib.auth.models import AnonymousUser
from django.db import IntegrityError, OperationalError, transaction
from django.db.models.query import QuerySet
from django.test import TestCase

from accounts.models import UserProfile
from banking.models import BankAccount

from ..models import BankTransaction
from ..services import (
    MAX_BALANCE_CENTS,
    IdempotencyConflict,
    InvalidTransfer,
    TransferNotExecutable,
    TransferRetryableError,
    UnauthorizedTransfer,
    transfer_between_customers,
)


class TransferServiceTests(TestCase):
    #creates a emitter with 100 EUR and a recipient with 30 EUR, and a idempotency key
    def setUp(self):
        self.actor = get_user_model().objects.create_user(username="sender")
        self.recipient = get_user_model().objects.create_user(username="recipient")
        for user in (self.actor, self.recipient):
            UserProfile.objects.create(user=user)
        self.source = BankAccount.objects.create(user=self.actor, balance_cents=10000)
        self.destination = BankAccount.objects.create(
            user=self.recipient, balance_cents=3000
        )
        self.key = uuid.uuid4()
    #sends a transfer w default amount but allows to override
    def send(self, **overrides):
        arguments = dict(
            actor=self.actor,
            recipient_account_id=self.destination.pk,
            amount_cents=2000,
            idempotency_key=self.key,
        )
        arguments.update(overrides)
        return transfer_between_customers(**arguments)
    #does a refresh from db  and asserts the balances
    def assert_balances(self, source=10000, destination=3000):
        self.source.refresh_from_db()
        self.destination.refresh_from_db()
        self.assertEqual(self.source.balance_cents, source)
        self.assertEqual(self.destination.balance_cents, destination)
    #sends 20 EUR
    def test_transfers_twenty_euros(self):
        result = self.send()
        result.refresh_from_db()
        self.assert_balances(8000, 5000)
        self.assertEqual(self.source.balance_cents + self.destination.balance_cents, 13000)
        self.assertEqual(BankTransaction.objects.count(), 1)
        self.assertEqual(result.source_account_id, self.source.pk)
        self.assertEqual(result.requester_id, self.actor.pk)
        self.assertEqual(result.transaction_type, BankTransaction.Type.WIRE_TRANSFER)
        self.assertEqual(result.status, BankTransaction.Status.COMPLETED)
        self.assertIsNotNone(result.executed_at)
    #rejects invalid amoounts
    def test_invalid_amounts_leave_no_changes(self):
        for amount in (True, False, None, "2000", 20.0, Decimal("2000"), 0, -1, 1000001):
            with self.subTest(amount=amount):
                with self.assertRaises(InvalidTransfer):
                    self.send(amount_cents=amount)
                self.assert_balances()
                self.assertFalse(BankTransaction.objects.exists())
    # accepts send all moneyof the source account
    def test_accepts_exact_available_balance_and_replay_after_emptying(self):
        first = self.send(amount_cents=10000)
        second = self.send(amount_cents=10000)
        self.assertEqual(first.pk, second.pk)
        self.assert_balances(0, 13000)
        self.assertEqual(BankTransaction.objects.count(), 1)
    # tests 1 cent and 10.000 EUR
    def test_inclusive_amount_limits(self):
        BankAccount.objects.filter(pk=self.source.pk).update(balance_cents=1000001)
        self.send(amount_cents=1)
        self.send(amount_cents=1000000, idempotency_key=uuid.uuid4())
        self.assert_balances(0, 1003001)
    #tests sending insuficient funds
    def test_insufficient_funds_preserve_rejected_record(self):
        result = self.send(amount_cents=10001)
        self.assert_balances()
        self.assertEqual(BankTransaction.objects.count(), 1)
        self.assertEqual(result.status, BankTransaction.Status.REJECTED)
        self.assertEqual(result.rejection_code, "insufficient_funds")
        self.assertIsNone(result.executed_at)
    #rejects anonymus users 
    def test_anonymous_and_unsaved_actors_are_rejected(self):
        for actor in (AnonymousUser(), get_user_model()(username="unsaved")):
            with self.subTest(actor=type(actor).__name__):
                with self.assertRaises(UnauthorizedTransfer):
                    self.send(actor=actor)
    #tests the sender profile 
    def test_sender_is_checked_against_database_not_cached_profile(self):
        # Keep the Python actor active while changing persisted authorization.
        for change in ("inactive_user", "admin", "missing_profile", "inactive_account", "missing_account"):
            with self.subTest(change=change):
                with transaction.atomic():
                    if change == "inactive_user":
                        get_user_model().objects.filter(pk=self.actor.pk).update(is_active=False)
                    elif change == "admin":
                        UserProfile.objects.filter(user=self.actor).update(role=UserProfile.Role.ADMIN)
                    elif change == "missing_profile":
                        UserProfile.objects.filter(user=self.actor).delete()
                    elif change == "inactive_account":
                        BankAccount.objects.filter(pk=self.source.pk).update(is_active=False)
                    else:
                        BankAccount.objects.filter(pk=self.source.pk).delete()
                    with self.assertRaises(UnauthorizedTransfer):
                        self.send()
                    transaction.set_rollback(True)
        self.assert_balances()
        self.assertFalse(BankTransaction.objects.exists())
    #tests invalid recipients id
    def test_invalid_recipient_identifiers(self):
        for recipient_id in (None, True, 1.5, "invalid", -1, 0, 2**80, 999999, self.source.pk):
            with self.subTest(recipient_id=recipient_id):
                with self.assertRaises(InvalidTransfer):
                    self.send(recipient_account_id=recipient_id)
        self.assert_balances()
        self.assertFalse(BankTransaction.objects.exists())
    #test recipient must have an active customer profile and account
    def test_recipient_must_have_active_customer_and_account(self):
        for change in ("inactive_user", "admin", "missing_profile", "inactive_account"):
            with self.subTest(change=change):
                with transaction.atomic():
                    if change == "inactive_user":
                        get_user_model().objects.filter(pk=self.recipient.pk).update(is_active=False)
                    elif change == "admin":
                        UserProfile.objects.filter(user=self.recipient).update(role=UserProfile.Role.ADMIN)
                    elif change == "missing_profile":
                        UserProfile.objects.filter(user=self.recipient).delete()
                    else:
                        BankAccount.objects.filter(pk=self.destination.pk).update(is_active=False)
                    with self.assertRaises(InvalidTransfer):
                        self.send()
                    transaction.set_rollback(True)
        self.assert_balances()
        self.assertFalse(BankTransaction.objects.exists())
    #tests that the same idempotency key is reused and invalid keys are rejected
    def test_valid_uuid_string_is_reused_and_invalid_keys_rejected(self):
        result = self.send(idempotency_key=str(self.key))
        self.assertEqual(result.pk, self.send().pk)
        for key in (None, "", "invalid", 123, True):
            with self.subTest(key=key):
                with self.assertRaises(InvalidTransfer):
                    self.send(idempotency_key=key)
        self.assert_balances(8000, 5000)
        self.assertEqual(BankTransaction.objects.count(), 1)
    #test that if the same key is used with different amount or recipient, it raises a errir
    def test_same_key_with_other_amount_or_recipient_conflicts(self):
        self.send()
        user = get_user_model().objects.create_user(username="third")
        UserProfile.objects.create(user=user)
        other = BankAccount.objects.create(user=user)
        for arguments in ({"amount_cents": 2001}, {"recipient_account_id": other.pk}):
            with self.subTest(arguments=arguments):
                with self.assertRaises(IdempotencyConflict):
                    self.send(**arguments)
        self.assert_balances(8000, 5000)
        self.assertEqual(BankTransaction.objects.count(), 1)
    
    
    def test_unique_collision_is_resolved_after_rollback(self):
        completed = self.send()
        original_first = QuerySet.first
        hidden = False

        def miss_existing_once(queryset):
            nonlocal hidden
            if queryset.model is BankTransaction and not hidden:
                hidden = True
                return None
            return original_first(queryset)

        # Simulate a stale lookup; the actual INSERT hits SQLite's unique constraint.
        with patch.object(QuerySet, "first", miss_existing_once):
            replay = self.send()
        self.assertEqual(replay.pk, completed.pk)
        self.assert_balances(8000, 5000)
        self.assertEqual(BankTransaction.objects.count(), 1)

    def test_existing_pending_and_rejected_are_never_executed(self):
        for status in (BankTransaction.Status.PENDING_APPROVAL, BankTransaction.Status.REJECTED):
            with self.subTest(status=status):
                key = uuid.uuid4()
                existing = BankTransaction.objects.create(
                    source_account=self.source, destination_account=self.destination,
                    amount_cents=2000, idempotency_key=key, status=status,
                    requester=self.actor, transaction_type=BankTransaction.Type.WIRE_TRANSFER,
                )
                if status == BankTransaction.Status.PENDING_APPROVAL:
                    with self.assertRaises(TransferNotExecutable):
                        self.send(idempotency_key=key)
                else:
                    self.assertEqual(self.send(idempotency_key=key).pk, existing.pk)
                existing.refresh_from_db()
                self.assertEqual(existing.status, status)
                self.assertIsNone(existing.executed_at)
        self.assert_balances()
        self.assertEqual(BankTransaction.objects.count(), 2)

    def test_key_reserved_by_another_operation_type_conflicts(self):
        for kind, source, destination in (
            (BankTransaction.Type.ACCOUNT_DEPOSIT, None, self.destination),
            (BankTransaction.Type.ACCOUNT_WITHDRAWAL, self.source, None),
        ):
            key = uuid.uuid4()
            BankTransaction.objects.create(
                requester=self.actor, transaction_type=kind,
                source_account=source, destination_account=destination,
                amount_cents=2000, idempotency_key=key,
            )
            with self.subTest(kind=kind):
                with self.assertRaises(IdempotencyConflict):
                    self.send(idempotency_key=key)
        self.assert_balances()
        self.assertEqual(BankTransaction.objects.count(), 2)

    def test_key_scope_survives_a_change_of_source_account(self):
        completed = self.send()
        replacement_owner = get_user_model().objects.create_user(username="newowner")
        BankAccount.objects.filter(pk=self.source.pk).update(user=replacement_owner)
        replacement = BankAccount.objects.create(user=self.actor, balance_cents=9000)
        with self.assertRaises(IdempotencyConflict):
            self.send()
        self.assert_balances(8000, 5000)
        replacement.refresh_from_db()
        self.assertEqual(replacement.balance_cents, 9000)
        self.assertEqual(BankTransaction.objects.get().pk, completed.pk)

    def test_overflow_rolls_back_debit_and_preserves_rejected_record(self):
        BankAccount.objects.filter(pk=self.destination.pk).update(balance_cents=MAX_BALANCE_CENTS)
        result = self.send()
        self.assert_balances(10000, MAX_BALANCE_CENTS)
        self.assertEqual(BankTransaction.objects.count(), 1)
        self.assertEqual(result.status, BankTransaction.Status.REJECTED)
        self.assertEqual(result.rejection_code, "balance_limit_exceeded")
        self.assertIsNone(result.executed_at)

    def test_exact_maximum_destination_balance_is_allowed(self):
        BankAccount.objects.filter(pk=self.destination.pk).update(balance_cents=MAX_BALANCE_CENTS - 2000)
        self.send()
        self.assert_balances(8000, MAX_BALANCE_CENTS)

    def test_unexpected_failure_after_debit_rolls_back_everything(self):
        def fail_after_debit(*args):
            self.assertEqual(BankAccount.objects.get(pk=self.source.pk).balance_cents, 8000)
            raise RuntimeError("Injected failure after debit")

        with patch("transactions.services._credit_destination", side_effect=fail_after_debit):
            with self.assertRaisesRegex(RuntimeError, "Injected failure"):
                self.send()
        self.assert_balances()
        self.assertFalse(BankTransaction.objects.exists())

    def test_unexpected_database_errors_are_not_hidden(self):
        for error in (IntegrityError("unexpected constraint"), OperationalError("unexpected database failure")):
            with self.subTest(error=type(error).__name__):
                with patch("transactions.services._credit_destination", side_effect=error):
                    with self.assertRaises(type(error)):
                        self.send()
                self.assert_balances()
                self.assertFalse(BankTransaction.objects.exists())

    def test_sqlite_lock_after_debit_is_retryable_and_rolls_back(self):
        cause = sqlite3.OperationalError("database is locked")
        cause.sqlite_errorcode = sqlite3.SQLITE_BUSY
        error = OperationalError("database is locked")
        error.__cause__ = cause
        with patch("transactions.services._credit_destination", side_effect=error):
            with self.assertRaises(TransferRetryableError):
                self.send()
        self.assert_balances()
        self.assertFalse(BankTransaction.objects.exists())
        self.send()
        self.assert_balances(8000, 5000)
