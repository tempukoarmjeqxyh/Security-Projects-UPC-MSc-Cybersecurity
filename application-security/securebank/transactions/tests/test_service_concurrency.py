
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


class SQLiteTransferConcurrencyTests(TransactionTestCase):
    #creates a base SQLite, sender w 100 EUR and destination w 30 EUR
    def setUp(self):
        if connection.vendor != "sqlite" or connection.is_in_memory_db():
            self.skipTest("Requires SQLite with a separate file-backed TEST database.")
        self.actor = get_user_model().objects.create_user(username="race_sender")
        recipient = get_user_model().objects.create_user(username="race_recipient")
        for user in (self.actor, recipient):
            UserProfile.objects.create(user=user)
        self.source = BankAccount.objects.create(user=self.actor, balance_cents=10000)
        self.destination = BankAccount.objects.create(user=recipient, balance_cents=3000)
    #tests a race condition where two requests try to spend the same money at the same time
    def race(self, keys, amount):
        barrier = Barrier(2)
        execute = services._execute_new_transfer
        #stops both threads before writing
        def synchronize_writers(*args):

            barrier.wait(timeout=10)
            return execute(*args)
        #executes a transfer in a thread
        def worker(key):
            try:
                actor = get_user_model().objects.get(pk=self.actor.pk)
                raw_connection = connection.connection
                try:
                    result = services.transfer_between_customers(
                        actor=actor, recipient_account_id=self.destination.pk,
                        amount_cents=amount, idempotency_key=key,
                    )
                except services.TransferRetryableError as error:
                    result = error
                return raw_connection, result
            finally:
                connections.close_all()

        with patch("transactions.services._execute_new_transfer", side_effect=synchronize_writers):
            #runs two threads that try to execute a transfer at the same time
            with ThreadPoolExecutor(max_workers=2) as pool:
                futures = [pool.submit(worker, key) for key in keys]
                results = [future.result(timeout=20) for future in futures]
        self.assertIsNot(results[0][0], results[1][0])
        successes = [result for _, result in results if isinstance(result, BankTransaction)]
        blocked = [result for _, result in results if isinstance(result, services.TransferRetryableError)]
        self.assertEqual(len(successes), 1)
        self.assertEqual(len(blocked), 1)
        return results, successes[0]
    #tests that two simultaneous requests cannot overdraw the account
    def test_simultaneous_spending_cannot_overdraw(self):
        keys = [uuid.uuid4(), uuid.uuid4()]
        results, _ = self.race(keys, 7000)
        self.source.refresh_from_db()
        self.destination.refresh_from_db()
        self.assertEqual(self.source.balance_cents, 3000)
        self.assertEqual(self.destination.balance_cents, 10000)
        self.assertEqual(BankTransaction.objects.count(), 1)
        losing_key = next(key for key, (_, result) in zip(keys, results)
                          if isinstance(result, services.TransferRetryableError))
        rejected = services.transfer_between_customers(
            actor=self.actor, recipient_account_id=self.destination.pk,
            amount_cents=7000, idempotency_key=losing_key,
        )
        self.assertEqual(rejected.status, BankTransaction.Status.REJECTED)
        self.assertEqual(rejected.rejection_code, "insufficient_funds")
        self.assertEqual(BankTransaction.objects.count(), 2)
    #tests that two simultaneous requests with the same idempotency key only move money once
    def test_simultaneous_same_key_moves_money_once(self):
        key = uuid.uuid4()
        _, completed = self.race([key, key], 2000)
        replay = services.transfer_between_customers(
            actor=self.actor, recipient_account_id=self.destination.pk,
            amount_cents=2000, idempotency_key=key,
        )
        self.assertEqual(replay.pk, completed.pk)
        self.source.refresh_from_db()
        self.destination.refresh_from_db()
        self.assertEqual(self.source.balance_cents, 8000)
        self.assertEqual(self.destination.balance_cents, 5000)
        self.assertEqual(BankTransaction.objects.count(), 1)
