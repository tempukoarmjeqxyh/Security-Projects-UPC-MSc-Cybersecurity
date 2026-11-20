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

from .. import services
from ..models import BankTransaction


class SimulatedDepositTests(TestCase):
    def setUp(self):
        self.actor = get_user_model().objects.create_user(username="deposit_client")
        self.other = get_user_model().objects.create_user(username="other_client")
        for user in (self.actor, self.other):
            UserProfile.objects.create(user=user)
        self.account = BankAccount.objects.create(user=self.actor, balance_cents=10000)
        self.other_account = BankAccount.objects.create(user=self.other, balance_cents=3000)
        self.key = uuid.uuid4()

    def deposit(self, **overrides):
        arguments = dict(actor=self.actor, amount_cents=2000, idempotency_key=self.key)
        arguments.update(overrides)
        return services.deposit_to_own_account(**arguments)

    def assert_balances(self, own=10000, other=3000):
        self.account.refresh_from_db()
        self.other_account.refresh_from_db()
        self.assertEqual(self.account.balance_cents, own)
        self.assertEqual(self.other_account.balance_cents, other)

    def test_twenty_euro_deposit_records_correct_operation(self):
        result = self.deposit()
        result.refresh_from_db()
        self.assert_balances(12000)
        self.assertEqual(BankTransaction.objects.count(), 1)
        self.assertEqual(result.requester_id, self.actor.pk)
        self.assertEqual(result.transaction_type, BankTransaction.Type.ACCOUNT_DEPOSIT)
        self.assertIsNone(result.source_account_id)
        self.assertEqual(result.destination_account_id, self.account.pk)
        self.assertEqual(result.amount_cents, 2000)
        self.assertEqual(result.currency, "EUR")
        self.assertEqual(result.status, BankTransaction.Status.COMPLETED)
        self.assertIsNotNone(result.executed_at)
        self.assertEqual(result.idempotency_key, self.key)

    def test_identical_retry_returns_same_id_and_credits_once(self):
        first = self.deposit(idempotency_key=str(self.key))
        replay = self.deposit()
        self.assertEqual(first.pk, replay.pk)
        self.assert_balances(12000)
        self.assertEqual(BankTransaction.objects.count(), 1)

    def test_same_key_with_another_amount_conflicts(self):
        self.deposit()
        with self.assertRaises(services.IdempotencyConflict):
            self.deposit(amount_cents=2001)
        self.assert_balances(12000)
        self.assertEqual(BankTransaction.objects.count(), 1)

    def test_transfer_key_cannot_be_reused_for_deposit(self):
        services.transfer_between_customers(
            actor=self.actor, recipient_account_id=self.other_account.pk,
            amount_cents=2000, idempotency_key=self.key,
        )
        with self.assertRaises(services.IdempotencyConflict):
            self.deposit()
        self.assert_balances(8000, 5000)
        self.assertEqual(BankTransaction.objects.count(), 1)

    def test_deposit_key_cannot_be_reused_for_transfer(self):
        self.deposit()
        with self.assertRaises(services.IdempotencyConflict):
            services.transfer_between_customers(
                actor=self.actor, recipient_account_id=self.other_account.pk,
                amount_cents=2000, idempotency_key=self.key,
            )
        self.assert_balances(12000)
        self.assertEqual(BankTransaction.objects.count(), 1)

    def test_invalid_amounts_and_uuid_keys_leave_no_changes(self):
        for amount in (True, False, None, "2000", 20.0, Decimal("2000"), [], 0, -1, 1000001):
            with self.subTest(amount_type=type(amount).__name__):
                with self.assertRaises(services.InvalidTransfer):
                    self.deposit(amount_cents=amount)
        for key in (None, "", "invalid", 123, True, []):
            with self.subTest(key_type=type(key).__name__):
                with self.assertRaises(services.InvalidTransfer):
                    self.deposit(idempotency_key=key)
        self.assert_balances()
        self.assertFalse(BankTransaction.objects.exists())

    def test_anonymous_and_unsaved_users_are_rejected(self):
        for actor in (AnonymousUser(), get_user_model()(username="unsaved")):
            with self.assertRaises(services.UnauthorizedTransfer):
                self.deposit(actor=actor)
        self.assert_balances()
        self.assertFalse(BankTransaction.objects.exists())

    def test_current_database_permissions_and_account_state_are_required(self):
        for change in ("inactive_user", "admin", "missing_profile", "inactive_account", "missing_account"):
            with self.subTest(change=change), transaction.atomic():
                if change == "inactive_user":
                    get_user_model().objects.filter(pk=self.actor.pk).update(is_active=False)
                elif change == "admin":
                    UserProfile.objects.filter(user=self.actor).update(role="ADMIN")
                elif change == "missing_profile":
                    UserProfile.objects.filter(user=self.actor).delete()
                elif change == "inactive_account":
                    BankAccount.objects.filter(pk=self.account.pk).update(is_active=False)
                else:
                    BankAccount.objects.filter(pk=self.account.pk).delete()
                with self.assertRaises(services.UnauthorizedTransfer):
                    self.deposit()
                transaction.set_rollback(True)
        self.assert_balances()
        self.assertFalse(BankTransaction.objects.exists())

    def test_arbitrary_destination_is_not_accepted(self):
        with self.assertRaises(TypeError):
            services.deposit_to_own_account(
                actor=self.actor, amount_cents=2000, idempotency_key=self.key,
                recipient_account_id=self.other_account.pk,
            )
        self.assert_balances()
        self.assertFalse(BankTransaction.objects.exists())

    def test_inclusive_amount_limits(self):
        self.deposit(amount_cents=1)
        self.deposit(amount_cents=1000000, idempotency_key=uuid.uuid4())
        self.assert_balances(1010001)
        self.assertEqual(BankTransaction.objects.count(), 2)

    def test_overflow_preserves_rejected_record_without_credit(self):
        BankAccount.objects.filter(pk=self.account.pk).update(balance_cents=services.MAX_BALANCE_CENTS - 1999)
        result = self.deposit()
        self.assert_balances(services.MAX_BALANCE_CENTS - 1999)
        self.assertEqual(BankTransaction.objects.count(), 1)
        self.assertEqual(result.status, BankTransaction.Status.REJECTED)
        self.assertEqual(result.rejection_code, "balance_limit_exceeded")
        self.assertIsNone(result.executed_at)

    def test_exact_storage_limit_and_replay_at_that_limit(self):
        BankAccount.objects.filter(pk=self.account.pk).update(balance_cents=services.MAX_BALANCE_CENTS - 2000)
        first = self.deposit()
        self.assertEqual(first.pk, self.deposit().pk)
        self.assert_balances(services.MAX_BALANCE_CENTS)
        self.assertEqual(BankTransaction.objects.count(), 1)

    def test_failure_after_credit_rolls_back_balance_and_record(self):
        credit = services._credit_destination

        def credit_then_fail(*args, **kwargs):
            credit(*args, **kwargs)
            self.assertEqual(BankAccount.objects.get(pk=self.account.pk).balance_cents, 12000)
            self.assertEqual(BankTransaction.objects.count(), 1)
            raise RuntimeError("Injected failure after credit")

        with patch("transactions.services._credit_destination", side_effect=credit_then_fail):
            with self.assertRaisesRegex(RuntimeError, "Injected failure after credit"):
                self.deposit()
        self.assert_balances()
        self.assertFalse(BankTransaction.objects.exists())

    def test_pending_or_rejected_deposits_are_not_executed(self):
        for status in (BankTransaction.Status.PENDING_APPROVAL, BankTransaction.Status.REJECTED):
            key = uuid.uuid4()
            existing = BankTransaction.objects.create(
                requester=self.actor, transaction_type=BankTransaction.Type.ACCOUNT_DEPOSIT,
                source_account=None, destination_account=self.account,
                amount_cents=2000, idempotency_key=key, status=status,
            )
            if status == BankTransaction.Status.PENDING_APPROVAL:
                with self.assertRaises(services.TransferNotExecutable):
                    self.deposit(idempotency_key=key)
            else:
                self.assertEqual(self.deposit(idempotency_key=key).pk, existing.pk)
            existing.refresh_from_db()
            self.assertEqual(existing.status, status)
            self.assertIsNone(existing.executed_at)
        self.assert_balances()
        self.assertEqual(BankTransaction.objects.count(), 2)

    def test_unique_collision_is_resolved_only_after_rollback(self):
        completed = self.deposit()
        original_first = QuerySet.first
        hidden = False

        def miss_existing_once(queryset):
            nonlocal hidden
            if queryset.model is BankTransaction and not hidden:
                hidden = True
                return None
            return original_first(queryset)

        # Force an actual INSERT against the existing unique requester/key pair.
        with patch.object(QuerySet, "first", miss_existing_once):
            replay = self.deposit()
        self.assertEqual(replay.pk, completed.pk)
        self.assert_balances(12000)
        self.assertEqual(BankTransaction.objects.count(), 1)

    def test_unexpected_database_errors_after_credit_are_propagated(self):
        credit = services._credit_destination
        for error in (IntegrityError("Unexpected constraint"), OperationalError("Unexpected failure")):
            def fail(*args, **kwargs):
                credit(*args, **kwargs)
                raise error
            with self.subTest(error_type=type(error).__name__):
                with patch("transactions.services._credit_destination", side_effect=fail):
                    with self.assertRaises(type(error)):
                        self.deposit()
                self.assert_balances()
                self.assertFalse(BankTransaction.objects.exists())

    def test_lock_after_credit_rolls_back_and_can_retry_original_key(self):
        cause = sqlite3.OperationalError("database is locked")
        cause.sqlite_errorcode = sqlite3.SQLITE_BUSY
        error = OperationalError("database is locked")
        error.__cause__ = cause
        credit = services._credit_destination

        def credit_then_lock(*args, **kwargs):
            credit(*args, **kwargs)
            raise error

        with patch("transactions.services._credit_destination", side_effect=credit_then_lock):
            with self.assertRaises(services.TransferRetryableError):
                self.deposit()
        self.assert_balances()
        self.assertFalse(BankTransaction.objects.exists())
        self.deposit()
        self.assert_balances(12000)

    def test_changed_destination_conflicts_even_for_same_requester(self):
        completed = self.deposit()
        new_owner = get_user_model().objects.create_user(username="new_owner")
        BankAccount.objects.filter(pk=self.account.pk).update(user=new_owner)
        replacement = BankAccount.objects.create(user=self.actor)
        with self.assertRaises(services.IdempotencyConflict):
            self.deposit()
        replacement.refresh_from_db()
        self.assertEqual(replacement.balance_cents, 0)
        self.assert_balances(12000)
        self.assertEqual(BankTransaction.objects.get().pk, completed.pk)

    def test_credit_requires_account_still_owned_by_actor(self):
        new_owner = get_user_model().objects.create_user(username="new_owner")
        credit = services._credit_destination

        def change_owner_then_credit(*args, **kwargs):
            BankAccount.objects.filter(pk=self.account.pk).update(user=new_owner)
            return credit(*args, **kwargs)

        with patch("transactions.services._credit_destination", side_effect=change_owner_then_credit):
            with self.assertRaises(services.InvalidTransfer):
                self.deposit()
        self.assert_balances()
        self.assertEqual(self.account.user_id, self.actor.pk)
        self.assertFalse(BankTransaction.objects.exists())
