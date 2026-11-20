
import sqlite3
import uuid
from decimal import Decimal
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.contrib.auth.models import AnonymousUser
from django.db import IntegrityError, OperationalError, connection, transaction
from django.db.models.query import QuerySet
from django.test import TestCase, TransactionTestCase

from accounts.models import UserProfile
from banking.models import BankAccount

from .. import services
from ..models import BankTransaction


class SimulatedWithdrawalTests(TestCase):
    def setUp(self):
        self.actor = get_user_model().objects.create_user(username="withdrawal_client")
        self.other = get_user_model().objects.create_user(username="other_client")
        for user in (self.actor, self.other):
            UserProfile.objects.create(user=user)
        self.account = BankAccount.objects.create(user=self.actor, balance_cents=10000)
        self.other_account = BankAccount.objects.create(user=self.other, balance_cents=3000)
        self.key = uuid.uuid4()

    def withdraw(self, **overrides):
        arguments = dict(actor=self.actor, amount_cents=2000, idempotency_key=self.key)
        arguments.update(overrides)
        return services.withdraw_from_own_account(**arguments)

    def assert_balances(self, own=10000, other=3000):
        self.account.refresh_from_db()
        self.other_account.refresh_from_db()
        self.assertEqual(self.account.balance_cents, own)
        self.assertEqual(self.other_account.balance_cents, other)

    def test_twenty_euro_withdrawal_records_correct_operation(self):
        result = self.withdraw()
        result.refresh_from_db()
        self.assert_balances(8000)
        self.assertEqual(BankTransaction.objects.count(), 1)
        self.assertEqual(result.requester_id, self.actor.pk)
        self.assertEqual(result.transaction_type, BankTransaction.Type.ACCOUNT_WITHDRAWAL)
        self.assertEqual(result.source_account_id, self.account.pk)
        self.assertIsNone(result.destination_account_id)
        self.assertEqual(result.amount_cents, 2000)
        self.assertEqual(result.currency, "EUR")
        self.assertEqual(result.status, BankTransaction.Status.COMPLETED)
        self.assertIsNotNone(result.executed_at)
        self.assertEqual(result.idempotency_key, self.key)

    def test_exact_available_balance_and_replay_after_emptying(self):
        first = self.withdraw(amount_cents=10000)
        replay = self.withdraw(amount_cents=10000)
        self.assertEqual(first.pk, replay.pk)
        self.assert_balances(0)
        self.assertEqual(BankTransaction.objects.count(), 1)

    def test_insufficient_funds_preserve_rejected_record_without_debit(self):
        result = self.withdraw(amount_cents=10001)
        self.assert_balances()
        self.assertEqual(BankTransaction.objects.count(), 1)
        self.assertEqual(result.status, BankTransaction.Status.REJECTED)
        self.assertEqual(result.rejection_code, "insufficient_funds")
        self.assertIsNone(result.executed_at)

    def test_identical_retry_accepts_uuid_string_and_debits_once(self):
        first = self.withdraw(idempotency_key=str(self.key))
        replay = self.withdraw()
        self.assertEqual(first.pk, replay.pk)
        self.assert_balances(8000)
        self.assertEqual(BankTransaction.objects.count(), 1)

    def test_same_key_with_another_amount_conflicts(self):
        self.withdraw()
        with self.assertRaises(services.IdempotencyConflict):
            self.withdraw(amount_cents=2001)
        self.assert_balances(8000)
        self.assertEqual(BankTransaction.objects.count(), 1)

    def test_key_conflicts_with_deposit_and_transfer_in_both_directions(self):
        operations = {
            "withdrawal": self.withdraw,
            "deposit": lambda: services.deposit_to_own_account(
                actor=self.actor, amount_cents=2000, idempotency_key=self.key,
            ),
            "transfer": lambda: services.transfer_between_customers(
                actor=self.actor, recipient_account_id=self.other_account.pk,
                amount_cents=2000, idempotency_key=self.key,
            ),
        }
        for first, second in (
            ("withdrawal", "deposit"), ("deposit", "withdrawal"),
            ("withdrawal", "transfer"), ("transfer", "withdrawal"),
        ):
            with self.subTest(first=first, second=second), transaction.atomic():
                original = operations[first]()
                balances = list(BankAccount.objects.order_by("pk").values_list("balance_cents", flat=True))
                with self.assertRaises(services.IdempotencyConflict):
                    operations[second]()
                self.assertEqual(
                    list(BankAccount.objects.order_by("pk").values_list("balance_cents", flat=True)),
                    balances,
                )
                self.assertEqual(BankTransaction.objects.get().pk, original.pk)
                transaction.set_rollback(True)

    def test_invalid_amounts_leave_no_changes(self):
        for amount in (True, False, None, "2000", 20.0, Decimal("2000"), [], 0, -1, 1000001):
            with self.subTest(amount_type=type(amount).__name__):
                with self.assertRaises(services.InvalidTransfer):
                    self.withdraw(amount_cents=amount)
                self.assert_balances()
                self.assertFalse(BankTransaction.objects.exists())

    def test_invalid_uuid_keys_leave_no_changes(self):
        for key in (None, "", "invalid", 123, True, [], {}):
            with self.subTest(key_type=type(key).__name__):
                with self.assertRaises(services.InvalidTransfer):
                    self.withdraw(idempotency_key=key)
        self.assert_balances()
        self.assertFalse(BankTransaction.objects.exists())

    def test_anonymous_and_unsaved_users_are_rejected(self):
        for actor in (AnonymousUser(), get_user_model()(username="unsaved")):
            with self.assertRaises(services.UnauthorizedTransfer):
                self.withdraw(actor=actor)
        self.assert_balances()
        self.assertFalse(BankTransaction.objects.exists())

    def test_database_permissions_and_account_state_override_cached_objects(self):
        # Populate related-object caches before changing persisted authorization.
        self.actor.profile
        self.actor.bank_account
        for change in (
            "inactive_user", "admin", "missing_profile", "inactive_account",
            "missing_account", "deleted_user",
        ):
            with self.subTest(change=change), transaction.atomic():
                if change == "inactive_user":
                    get_user_model().objects.filter(pk=self.actor.pk).update(is_active=False)
                elif change == "admin":
                    UserProfile.objects.filter(user=self.actor).update(role=UserProfile.Role.ADMIN)
                elif change == "missing_profile":
                    UserProfile.objects.filter(user=self.actor).delete()
                elif change == "inactive_account":
                    BankAccount.objects.filter(pk=self.account.pk).update(is_active=False)
                else:
                    BankAccount.objects.filter(pk=self.account.pk).delete()
                    if change == "deleted_user":
                        get_user_model().objects.filter(pk=self.actor.pk).delete()
                with self.assertRaises(services.UnauthorizedTransfer):
                    self.withdraw()
                self.assertFalse(BankTransaction.objects.exists())
                transaction.set_rollback(True)
        self.assert_balances()

    def test_arbitrary_source_is_not_accepted(self):
        with self.assertRaises(TypeError):
            services.withdraw_from_own_account(
                actor=self.actor, amount_cents=2000, idempotency_key=self.key,
                source_account_id=self.other_account.pk,
            )
        self.assert_balances()
        self.assertFalse(BankTransaction.objects.exists())

    def test_inclusive_amount_limits(self):
        BankAccount.objects.filter(pk=self.account.pk).update(balance_cents=1000001)
        self.withdraw(amount_cents=1)
        self.withdraw(amount_cents=1000000, idempotency_key=uuid.uuid4())
        self.assert_balances(0)
        self.assertEqual(BankTransaction.objects.count(), 2)

    def test_failure_after_debit_rolls_back_balance_and_record(self):
        debit = services._debit_own_account

        def debit_then_fail(*args, **kwargs):
            debit(*args, **kwargs)
            self.assertEqual(BankAccount.objects.get(pk=self.account.pk).balance_cents, 8000)
            self.assertEqual(BankTransaction.objects.count(), 1)
            raise RuntimeError("Injected failure after debit")

        with patch("transactions.services._debit_own_account", side_effect=debit_then_fail):
            with self.assertRaisesRegex(RuntimeError, "Injected failure after debit"):
                self.withdraw()
        self.assert_balances()
        self.assertFalse(BankTransaction.objects.exists())

    def test_pending_or_rejected_withdrawals_are_not_executed(self):
        for status in (BankTransaction.Status.PENDING_APPROVAL, BankTransaction.Status.REJECTED):
            key = uuid.uuid4()
            existing = BankTransaction.objects.create(
                requester=self.actor, transaction_type=BankTransaction.Type.ACCOUNT_WITHDRAWAL,
                source_account=self.account, destination_account=None,
                amount_cents=2000, idempotency_key=key, status=status,
            )
            if status == BankTransaction.Status.PENDING_APPROVAL:
                with self.assertRaises(services.TransferNotExecutable):
                    self.withdraw(idempotency_key=key)
            else:
                self.assertEqual(self.withdraw(idempotency_key=key).pk, existing.pk)
            existing.refresh_from_db()
            self.assertEqual(existing.status, status)
            self.assertIsNone(existing.executed_at)
        self.assert_balances()
        self.assertEqual(BankTransaction.objects.count(), 2)

    def test_unique_collision_is_resolved_only_after_rollback(self):
        completed = self.withdraw()
        original_first = QuerySet.first
        for amount in (2000, 2001):
            hidden = False

            def miss_existing_once(queryset):
                nonlocal hidden
                if queryset.model is BankTransaction and not hidden:
                    hidden = True
                    return None
                return original_first(queryset)

            # Miss the lookup, then let SQLite reject a real duplicate INSERT.
            with self.subTest(amount=amount), patch.object(QuerySet, "first", miss_existing_once):
                if amount == 2000:
                    self.assertEqual(self.withdraw().pk, completed.pk)
                else:
                    with self.assertRaises(services.IdempotencyConflict):
                        self.withdraw(amount_cents=amount)
            self.assertTrue(hidden)
            self.assert_balances(8000)
            self.assertEqual(BankTransaction.objects.count(), 1)

    def test_unexpected_database_errors_after_debit_are_propagated(self):
        debit = services._debit_own_account
        for error in (IntegrityError("Unexpected constraint"), OperationalError("Unexpected failure")):
            def fail(*args, **kwargs):
                debit(*args, **kwargs)
                raise error

            with self.subTest(error_type=type(error).__name__):
                with patch("transactions.services._debit_own_account", side_effect=fail):
                    with self.assertRaises(type(error)):
                        self.withdraw()
                self.assert_balances()
                self.assertFalse(BankTransaction.objects.exists())

    def test_recognized_locks_after_debit_roll_back_and_allow_original_key_retry(self):
        debit = services._debit_own_account
        for code in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED, sqlite3.SQLITE_BUSY_SNAPSHOT):
            cause = sqlite3.OperationalError("database is locked")
            cause.sqlite_errorcode = code
            error = OperationalError("database is locked")
            error.__cause__ = cause

            def debit_then_lock(*args, **kwargs):
                debit(*args, **kwargs)
                raise error

            with self.subTest(code=code):
                with patch("transactions.services._debit_own_account", side_effect=debit_then_lock):
                    with self.assertRaises(services.TransferRetryableError):
                        self.withdraw()
                self.assert_balances()
                self.assertFalse(BankTransaction.objects.exists())
        self.withdraw()
        self.assert_balances(8000)
        self.assertEqual(BankTransaction.objects.count(), 1)

    def test_changed_source_conflicts_even_for_same_requester(self):
        completed = self.withdraw()
        new_owner = get_user_model().objects.create_user(username="new_owner")
        BankAccount.objects.filter(pk=self.account.pk).update(user=new_owner)
        replacement = BankAccount.objects.create(user=self.actor)
        with self.assertRaises(services.IdempotencyConflict):
            self.withdraw()
        replacement.refresh_from_db()
        self.assertEqual(replacement.balance_cents, 0)
        self.assert_balances(8000)
        self.assertEqual(BankTransaction.objects.get().pk, completed.pk)

    def test_debit_rechecks_ownership_and_eligibility_after_initial_lookup(self):
        new_owner = get_user_model().objects.create_user(username="new_owner")
        UserProfile.objects.create(user=new_owner)
        debit = services._debit_own_account
        for change in ("owner", "account_active", "user_active", "role", "profile"):
            def change_then_debit(*args, **kwargs):
                if change == "owner":
                    BankAccount.objects.filter(pk=self.account.pk).update(user=new_owner)
                elif change == "account_active":
                    BankAccount.objects.filter(pk=self.account.pk).update(is_active=False)
                elif change == "user_active":
                    get_user_model().objects.filter(pk=self.actor.pk).update(is_active=False)
                elif change == "role":
                    UserProfile.objects.filter(user=self.actor).update(role=UserProfile.Role.ADMIN)
                else:
                    UserProfile.objects.filter(user=self.actor).delete()
                return debit(*args, **kwargs)

            with self.subTest(change=change):
                with patch("transactions.services._debit_own_account", side_effect=change_then_debit):
                    with self.assertRaises(services.InvalidTransfer):
                        self.withdraw()
                self.assert_balances()
                self.assertEqual(self.account.user_id, self.actor.pk)
                self.assertTrue(self.account.is_active)
                self.assertTrue(get_user_model().objects.get(pk=self.actor.pk).is_active)
                self.assertEqual(UserProfile.objects.get(user=self.actor).role, UserProfile.Role.CUSTOMER)
                self.assertFalse(BankTransaction.objects.exists())

    def test_debit_uses_current_balance_instead_of_initial_snapshot(self):
        debit = services._debit_own_account

        def spend_before_debit(*args, **kwargs):
            BankAccount.objects.filter(pk=self.account.pk).update(balance_cents=1000)
            return debit(*args, **kwargs)

        with patch("transactions.services._debit_own_account", side_effect=spend_before_debit):
            result = self.withdraw()
        self.assert_balances()
        self.assertEqual(result.status, BankTransaction.Status.REJECTED)
        self.assertEqual(result.rejection_code, "insufficient_funds")
        self.assertEqual(BankTransaction.objects.count(), 1)

    def test_same_key_is_independent_for_different_requesters(self):
        first = self.withdraw()
        second = self.withdraw(actor=self.other)
        self.assertNotEqual(first.pk, second.pk)
        self.assertEqual(second.source_account_id, self.other_account.pk)
        self.assert_balances(8000, 1000)
        self.assertEqual(BankTransaction.objects.count(), 2)


class SimulatedWithdrawalCommitTests(TransactionTestCase):
    def setUp(self):
        self.actor = get_user_model().objects.create_user(username="withdrawal_commit")
        UserProfile.objects.create(user=self.actor)
        self.account = BankAccount.objects.create(user=self.actor, balance_cents=10000)
        self.key = uuid.uuid4()

    def withdraw(self):
        return services.withdraw_from_own_account(
            actor=self.actor, amount_cents=2000, idempotency_key=self.key,
        )

    def test_standalone_service_returns_after_commit(self):
        committed = []
        debit = services._debit_own_account

        def debit_and_observe_commit(*args, **kwargs):
            debit(*args, **kwargs)
            transaction.on_commit(lambda: committed.append(connection.in_atomic_block))

        with patch("transactions.services._debit_own_account", side_effect=debit_and_observe_commit):
            result = self.withdraw()
        self.assertEqual(committed, [False])
        self.account.refresh_from_db()
        self.assertEqual(self.account.balance_cents, 8000)
        self.assertEqual(BankTransaction.objects.get().pk, result.pk)

    def test_commit_time_lock_rolls_back_and_can_retry_original_key(self):
        cause = sqlite3.OperationalError("database is locked")
        cause.sqlite_errorcode = sqlite3.SQLITE_BUSY
        error = OperationalError("database is locked")
        error.__cause__ = cause
        with patch.object(connection, "commit", side_effect=error):
            with self.assertRaises(services.TransferRetryableError):
                self.withdraw()
        self.account.refresh_from_db()
        self.assertEqual(self.account.balance_cents, 10000)
        self.assertFalse(BankTransaction.objects.exists())
        self.withdraw()
        self.account.refresh_from_db()
        self.assertEqual(self.account.balance_cents, 8000)
        self.assertEqual(BankTransaction.objects.count(), 1)
