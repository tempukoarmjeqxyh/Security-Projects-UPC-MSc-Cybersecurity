
import uuid
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.db import connection, connections
from django.test import TransactionTestCase

from accounts.models import UserProfile
from banking.models import BankAccount

from .. import services
from ..models import BankTransaction


class SQLiteWithdrawalConcurrencyTests(TransactionTestCase):
    def setUp(self):
        if connection.vendor != "sqlite" or connection.is_in_memory_db():
            self.skipTest("Requires a separate file-backed SQLite TEST database.")
        self.actor = get_user_model().objects.create_user(username="withdrawal_race")
        recipient = get_user_model().objects.create_user(username="recipient_race")
        for user in (self.actor, recipient):
            UserProfile.objects.create(user=user)
        self.account = BankAccount.objects.create(user=self.actor, balance_cents=10000)
        self.recipient_account = BankAccount.objects.create(user=recipient, balance_cents=3000)

    def perform(self, actor, kind, key, amount):
        if kind == "withdrawal":
            return services.withdraw_from_own_account(
                actor=actor, amount_cents=amount, idempotency_key=key,
            )
        return services.transfer_between_customers(
            actor=actor, recipient_account_id=self.recipient_account.pk,
            amount_cents=amount, idempotency_key=key,
        )

    def race(self, requests):
        barrier = Barrier(2)
        execute_withdrawal = services._execute_new_withdrawal
        execute_transfer = services._execute_new_transfer

        def synchronized_withdrawal(*args):
            # Both connections read their snapshots before either starts writing.
            barrier.wait(timeout=10)
            return execute_withdrawal(*args)

        def synchronized_transfer(*args):
            barrier.wait(timeout=10)
            return execute_transfer(*args)

        def worker(kind, key, amount):
            try:
                actor = get_user_model().objects.get(pk=self.actor.pk)
                raw_connection = connection.connection
                try:
                    result = self.perform(actor, kind, key, amount)
                except services.TransferRetryableError as error:
                    result = error
                return raw_connection, result
            finally:
                connections.close_all()

        # Only synchronize entry; all SQL, locking, commits and rollbacks are real.
        with (
            patch("transactions.services._execute_new_withdrawal", side_effect=synchronized_withdrawal),
            patch("transactions.services._execute_new_transfer", side_effect=synchronized_transfer),
            ThreadPoolExecutor(max_workers=2) as pool,
        ):
            futures = [pool.submit(worker, *request) for request in requests]
            results = [future.result(timeout=20) for future in futures]
        self.assertIsNotNone(results[0][0])
        self.assertIsNot(results[0][0], results[1][0])
        self.assertIsNot(results[0][0], connection.connection)
        self.assertIsNot(results[1][0], connection.connection)
        self.assertTrue(any(isinstance(result, BankTransaction) for _, result in results))

        resolved = []
        for (kind, key, amount), (_, result) in zip(requests, results):
            if isinstance(result, services.TransferRetryableError):
                result = self.retry_with_original_key(kind, key, amount)
            resolved.append(result)
        return resolved

    def retry_with_original_key(self, kind, key, amount):
        # Test-only bounded retries, after the competing connections have closed.
        for attempt in range(3):
            try:
                return self.perform(self.actor, kind, key, amount)
            except services.TransferRetryableError:
                if attempt == 2:
                    raise

    def test_two_seventy_euro_withdrawals_cannot_overdraw(self):
        results = self.race([
            ("withdrawal", uuid.uuid4(), 7000),
            ("withdrawal", uuid.uuid4(), 7000),
        ])
        self.assertEqual(sum(result.status == BankTransaction.Status.COMPLETED for result in results), 1)
        self.assertEqual(sum(result.status == BankTransaction.Status.REJECTED for result in results), 1)
        self.account.refresh_from_db()
        self.recipient_account.refresh_from_db()
        self.assertEqual(self.account.balance_cents, 3000)
        self.assertEqual(self.recipient_account.balance_cents, 3000)
        self.assertEqual(BankTransaction.objects.count(), 2)
        rejected = BankTransaction.objects.get(status=BankTransaction.Status.REJECTED)
        self.assertEqual(rejected.rejection_code, "insufficient_funds")
        self.assertIsNone(rejected.executed_at)
        operation = BankTransaction.objects.get(status=BankTransaction.Status.COMPLETED)
        self.assertEqual(operation.transaction_type, BankTransaction.Type.ACCOUNT_WITHDRAWAL)
        self.assertEqual(operation.amount_cents, 7000)

    def test_same_key_debits_once_after_controlled_retry(self):
        key = uuid.uuid4()
        results = self.race([("withdrawal", key, 2000), ("withdrawal", key, 2000)])
        self.assertTrue(all(isinstance(result, BankTransaction) for result in results))
        self.assertEqual(results[0].pk, results[1].pk)
        self.account.refresh_from_db()
        self.recipient_account.refresh_from_db()
        self.assertEqual(self.account.balance_cents, 8000)
        self.assertEqual(self.recipient_account.balance_cents, 3000)
        self.assertEqual(BankTransaction.objects.count(), 1)

    def test_withdrawal_and_transfer_cannot_spend_the_same_funds(self):
        results = self.race([
            ("withdrawal", uuid.uuid4(), 7000),
            ("transfer", uuid.uuid4(), 7000),
        ])
        self.assertEqual(sum(result.status == BankTransaction.Status.COMPLETED for result in results), 1)
        self.assertEqual(sum(result.status == BankTransaction.Status.REJECTED for result in results), 1)
        self.account.refresh_from_db()
        self.recipient_account.refresh_from_db()
        self.assertEqual(BankTransaction.objects.count(), 2)
        rejected = BankTransaction.objects.get(status=BankTransaction.Status.REJECTED)
        self.assertEqual(rejected.rejection_code, "insufficient_funds")
        self.assertIsNone(rejected.executed_at)
        operation = BankTransaction.objects.get(status=BankTransaction.Status.COMPLETED)
        self.assertEqual(self.account.balance_cents, 3000)
        self.assertEqual(operation.amount_cents, 7000)
        if operation.transaction_type == BankTransaction.Type.WIRE_TRANSFER:
            self.assertEqual(self.recipient_account.balance_cents, 10000)
            self.assertEqual(operation.destination_account_id, self.recipient_account.pk)
        else:
            self.assertEqual(operation.transaction_type, BankTransaction.Type.ACCOUNT_WITHDRAWAL)
            self.assertEqual(self.recipient_account.balance_cents, 3000)
            self.assertIsNone(operation.destination_account_id)
