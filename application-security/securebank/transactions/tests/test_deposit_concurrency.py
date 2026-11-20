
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


class SQLiteDepositConcurrencyTests(TransactionTestCase):
    def setUp(self):
        if connection.vendor != "sqlite" or connection.is_in_memory_db():
            self.skipTest("Requires a separate file-backed SQLite TEST database.")
        self.actor = get_user_model().objects.create_user(username="deposit_race")
        UserProfile.objects.create(user=self.actor)
        self.account = BankAccount.objects.create(user=self.actor, balance_cents=10000)

    def race(self, requests):
        barrier = Barrier(2)
        execute = services._execute_new_deposit

        def synchronize_writers(*args):
            # Each connection has read its own snapshot before either writes.
            barrier.wait(timeout=10)
            return execute(*args)

        def worker(key, amount):
            try:
                actor = get_user_model().objects.get(pk=self.actor.pk)
                raw_connection = connection.connection
                try:
                    result = services.deposit_to_own_account(
                        actor=actor, amount_cents=amount, idempotency_key=key,
                    )
                except services.TransferRetryableError as error:
                    result = error
                return raw_connection, result
            finally:
                connections.close_all()

        with patch("transactions.services._execute_new_deposit", side_effect=synchronize_writers):
            with ThreadPoolExecutor(max_workers=2) as pool:
                futures = [pool.submit(worker, key, amount) for key, amount in requests]
                results = [future.result(timeout=20) for future in futures]
        self.assertIsNot(results[0][0], results[1][0])
        self.assertEqual(sum(isinstance(result, BankTransaction) for _, result in results), 1)
        self.assertEqual(sum(isinstance(result, services.TransferRetryableError) for _, result in results), 1)
        return results

    def retry_with_original_key(self, key, amount):
        for attempt in range(3):
            try:
                return services.deposit_to_own_account(
                    actor=self.actor, amount_cents=amount, idempotency_key=key,
                )
            except services.TransferRetryableError:
                if attempt == 2:
                    raise

    def test_distinct_deposits_keep_both_increments_after_controlled_retry(self):
        requests = [(uuid.uuid4(), 2000), (uuid.uuid4(), 3000)]
        results = self.race(requests)
        for (key, amount), (_, result) in zip(requests, results):
            if isinstance(result, services.TransferRetryableError):
                self.retry_with_original_key(key, amount)
        self.account.refresh_from_db()
        self.assertEqual(self.account.balance_cents, 15000)
        self.assertEqual(BankTransaction.objects.count(), 2)
        self.assertEqual(set(BankTransaction.objects.values_list("idempotency_key", flat=True)), {key for key, _ in requests})

    def test_same_key_credits_once_after_controlled_retry(self):
        key = uuid.uuid4()
        results = self.race([(key, 2000), (key, 2000)])
        completed = next(result for _, result in results if isinstance(result, BankTransaction))
        replay = self.retry_with_original_key(key, 2000)
        self.assertEqual(replay.pk, completed.pk)
        self.account.refresh_from_db()
        self.assertEqual(self.account.balance_cents, 12000)
        self.assertEqual(BankTransaction.objects.count(), 1)
