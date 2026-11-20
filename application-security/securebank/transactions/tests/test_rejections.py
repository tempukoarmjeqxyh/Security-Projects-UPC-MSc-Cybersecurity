
import sqlite3
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from threading import Barrier
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.contrib.messages import SUCCESS, get_messages
from django.db import IntegrityError, OperationalError, connection, connections, transaction
from django.db.models.query import QuerySet
from django.test import TestCase, TransactionTestCase, override_settings
from django.urls import reverse

from accounts.models import UserProfile
from banking.models import BankAccount
from .. import services, views
from ..models import BankTransaction
from .test_views import EndpointFixtures


class RejectionFixtures:
    cases = (
        ("transfer", "insufficient_funds"),
        ("transfer", "balance_limit_exceeded"),
        ("deposit", "balance_limit_exceeded"),
        ("withdrawal", "insufficient_funds"),
    )

    def setUp(self):
        self.actor = get_user_model().objects.create_user(username="rejection_actor")
        self.recipient = get_user_model().objects.create_user(username="rejection_recipient")
        for user in (self.actor, self.recipient):
            UserProfile.objects.create(user=user)
        self.source = BankAccount.objects.create(user=self.actor)
        self.destination = BankAccount.objects.create(user=self.recipient)

    def configure(self, kind, code):
        balance = 1000 if code == "insufficient_funds" else 10000
        if kind == "deposit":
            balance = services.MAX_BALANCE_CENTS
        BankAccount.objects.filter(pk=self.source.pk).update(balance_cents=balance)
        BankAccount.objects.filter(pk=self.destination.pk).update(
            balance_cents=services.MAX_BALANCE_CENTS if code == "balance_limit_exceeded" else 3000,
        )

    def perform(self, kind, key, amount=2000, **overrides):
        args = dict(actor=self.actor, amount_cents=amount, idempotency_key=key)
        if kind == "transfer":
            args["recipient_account_id"] = self.destination.pk
        args.update(overrides)
        return {
            "transfer": services.transfer_between_customers,
            "deposit": services.deposit_to_own_account,
            "withdrawal": services.withdraw_from_own_account,
        }[kind](**args)

    def balances(self):
        return list(BankAccount.objects.order_by("pk").values_list("balance_cents", flat=True))

    def assert_rejected(self, result, key, code):
        result.refresh_from_db()
        self.assertEqual(result.status, BankTransaction.Status.REJECTED)
        self.assertEqual(result.rejection_code, code)
        self.assertIsNone(result.executed_at)
        self.assertEqual(BankTransaction.objects.filter(requester=self.actor, idempotency_key=key).count(), 1)


class PersistedRejectionTests(RejectionFixtures, TestCase):
    def test_terminal_replay_after_balance_change_and_new_intention(self):
        for kind, code in self.cases:
            with self.subTest(kind=kind, code=code):
                self.configure(kind, code)
                before = self.balances()
                key = uuid.uuid4()
                rejected = self.perform(kind, key)
                self.assert_rejected(rejected, key, code)
                self.assertEqual(self.balances(), before)
                original = BankTransaction.objects.values().get(pk=rejected.pk)
                BankAccount.objects.filter(pk=self.source.pk).update(balance_cents=10000)
                BankAccount.objects.filter(pk=self.destination.pk).update(balance_cents=3000)
                before_replay = self.balances()
                self.assertEqual(self.perform(kind, str(key)).pk, rejected.pk)
                self.assertEqual(self.balances(), before_replay)
                self.assertEqual(BankTransaction.objects.values().get(pk=rejected.pk), original)
                fresh = self.perform(kind, uuid.uuid4())
                self.assertEqual(fresh.status, BankTransaction.Status.COMPLETED)
                self.assertIsNone(fresh.rejection_code)
                self.assertNotEqual(fresh.pk, rejected.pk)
                self.assertNotEqual(self.balances(), before_replay)

    def test_rejected_keys_conflict_on_amount_recipient_and_every_other_type(self):
        for kind, code in self.cases:
            with self.subTest(kind=kind, code=code):
                self.configure(kind, code)
                key = uuid.uuid4()
                rejected = self.perform(kind, key)
                before = self.balances()
                with self.assertRaises(services.IdempotencyConflict):
                    self.perform(kind, key, amount=2001)
                for other in {"transfer", "deposit", "withdrawal"} - {kind}:
                    with self.assertRaises(services.IdempotencyConflict):
                        self.perform(other, key)
                if kind == "transfer":
                    user = get_user_model().objects.create_user(username="another_" + key.hex)
                    UserProfile.objects.create(user=user)
                    account = BankAccount.objects.create(user=user)
                    with self.assertRaises(services.IdempotencyConflict):
                        self.perform(kind, key, recipient_account_id=account.pk)
                    account.delete()
                self.assertEqual(self.balances(), before)
                self.assert_rejected(rejected, key, code)

    def test_replay_keeps_current_permissions_and_account_eligibility(self):
        for kind, code in self.cases:
            self.configure(kind, code)
            key = uuid.uuid4()
            rejected = self.perform(kind, key)
            before = self.balances()
            for change in ("inactive_user", "role", "account", "recipient"):
                if change == "recipient" and kind != "transfer":
                    continue
                with self.subTest(kind=kind, change=change):
                    if change == "inactive_user":
                        get_user_model().objects.filter(pk=self.actor.pk).update(is_active=False)
                    elif change == "role":
                        UserProfile.objects.filter(user=self.actor).update(role=UserProfile.Role.ADMIN)
                    else:
                        account = self.destination if change == "recipient" else self.source
                        BankAccount.objects.filter(pk=account.pk).update(is_active=False)
                    with self.assertRaises((services.UnauthorizedTransfer, services.InvalidTransfer)):
                        self.perform(kind, key)
                    get_user_model().objects.filter(pk=self.actor.pk).update(is_active=True)
                    UserProfile.objects.filter(user=self.actor).update(role=UserProfile.Role.CUSTOMER)
                    BankAccount.objects.update(is_active=True)
                    self.assertEqual(self.balances(), before)
                    self.assert_rejected(rejected, key, code)

    def test_transfer_credit_limit_rolls_back_actual_partial_debit(self):
        self.configure("transfer", "balance_limit_exceeded")
        before = self.balances()
        credit = services._credit_destination
        observed = []

        def observe(*args, **kwargs):
            observed.append(BankAccount.objects.get(pk=self.source.pk).balance_cents)
            return credit(*args, **kwargs)

        key = uuid.uuid4()
        with patch("transactions.services._credit_destination", side_effect=observe):
            rejected = self.perform("transfer", key)
        self.assertEqual(observed, [8000])
        self.assertEqual(self.balances(), before)
        self.assert_rejected(rejected, key, "balance_limit_exceeded")

    def test_failure_while_saving_rejection_rolls_back_and_original_key_can_retry(self):
        create = BankTransaction.objects.create
        for kind, code in self.cases:
            for error in (RuntimeError("save failed"), IntegrityError("unexpected constraint"), None):
                with self.subTest(kind=kind, error=type(error).__name__):
                    self.configure(kind, code)
                    before = self.balances()
                    key = uuid.uuid4()

                    def fail(**values):
                        if values["status"] == BankTransaction.Status.REJECTED:
                            self.assertEqual(self.balances(), before)
                            self.assertFalse(connection.needs_rollback)
                            if error is None:
                                # A real SQL failure marks the outer transaction broken.
                                return create(**{**values, "amount_cents": 0})
                            create(**values)
                            raise error
                        return create(**values)

                    with patch.object(BankTransaction.objects, "create", side_effect=fail):
                        with self.assertRaises(IntegrityError if error is None else type(error)):
                            self.perform(kind, key)
                    self.assertEqual(self.balances(), before)
                    self.assertFalse(BankTransaction.objects.filter(idempotency_key=key).exists())
                    self.assert_rejected(self.perform(kind, key), key, code)

    def test_actual_unique_collision_on_attempt_and_rejection_insert(self):
        original_first = QuerySet.first
        for kind, code in self.cases:
            self.configure(kind, code)
            key = uuid.uuid4()
            rejected = self.perform(kind, key)
            before = self.balances()
            for reject_before_insert in (False, True):
                hidden = False

                def miss_once(queryset):
                    nonlocal hidden
                    if queryset.model is BankTransaction and not hidden:
                        hidden = True
                        return None
                    return original_first(queryset)

                executor = "transactions.services._execute_new_" + kind
                error = services.InsufficientFunds() if code == "insufficient_funds" else services.BalanceLimitExceeded()
                with patch.object(QuerySet, "first", miss_once):
                    if reject_before_insert:
                        # Make the rejection INSERT itself hit the real unique constraint.
                        with patch(executor, side_effect=error):
                            replay = self.perform(kind, key)
                    else:
                        replay = self.perform(kind, key)
                self.assertEqual(replay.pk, rejected.pk)
                self.assertEqual(self.balances(), before)
                self.assert_rejected(replay, key, code)

    def test_business_errors_not_allowed_for_the_operation_are_not_persisted(self):
        for kind, helper, error in (
            ("deposit", "_credit_destination", services.InsufficientFunds()),
            ("withdrawal", "_debit_own_account", services.BalanceLimitExceeded()),
        ):
            self.configure(kind, "insufficient_funds")
            key = uuid.uuid4()
            before = self.balances()
            with patch("transactions.services." + helper, side_effect=error):
                with self.assertRaises(type(error)):
                    self.perform(kind, key)
            self.assertEqual(self.balances(), before)
            self.assertFalse(BankTransaction.objects.filter(idempotency_key=key).exists())

    def test_database_rejection_code_constraints_and_legacy_null(self):
        for status in BankTransaction.Status:
            for code in (None, "insufficient_funds", "balance_limit_exceeded", "unknown", ""):
                values = dict(
                    requester=self.actor, transaction_type=BankTransaction.Type.ACCOUNT_WITHDRAWAL,
                    source_account=self.source, amount_cents=2000, idempotency_key=uuid.uuid4(),
                    status=status, rejection_code=code,
                    executed_at=services.timezone.now() if status == BankTransaction.Status.COMPLETED else None,
                )
                valid = code is None or (status == BankTransaction.Status.REJECTED and code in BankTransaction.RejectionCode.values)
                with self.subTest(status=status, code=code):
                    if valid:
                        BankTransaction.objects.create(**values)
                    else:
                        with self.assertRaises(IntegrityError), transaction.atomic():
                            BankTransaction.objects.create(**values)


class RejectionServiceCommitTests(RejectionFixtures, TransactionTestCase):
    def test_standalone_rejection_returns_after_commit(self):
        create = BankTransaction.objects.create
        for kind, code in self.cases:
            self.configure(kind, code)
            committed = []
            key = uuid.uuid4()

            def observe(**values):
                result = create(**values)
                if result.status == BankTransaction.Status.REJECTED:
                    transaction.on_commit(lambda: committed.append(connection.in_atomic_block))
                return result

            with patch.object(BankTransaction.objects, "create", side_effect=observe):
                rejected = self.perform(kind, key)
            self.assertEqual(committed, [False])
            self.assert_rejected(rejected, key, code)

    def test_standalone_rejection_commit_failures_roll_back_and_allow_original_key(self):
        cause = sqlite3.OperationalError("database is locked")
        cause.sqlite_errorcode = sqlite3.SQLITE_BUSY
        locked = OperationalError("database is locked")
        locked.__cause__ = cause
        for kind, code in self.cases:
            for error, expected in (
                (locked, services.TransferRetryableError),
                (OperationalError("unexpected commit failure"), OperationalError),
            ):
                self.configure(kind, code)
                key = uuid.uuid4()
                before = self.balances()
                with patch.object(connection, "commit", side_effect=error):
                    with self.assertRaises(expected):
                        self.perform(kind, key)
                self.assertEqual(self.balances(), before)
                self.assertFalse(BankTransaction.objects.filter(idempotency_key=key).exists())
                self.assert_rejected(self.perform(kind, key), key, code)


@override_settings(PASSWORD_HASHERS=["django.contrib.auth.hashers.MD5PasswordHasher"])
class RejectionHTTPCommitTests(EndpointFixtures, TransactionTestCase):
    def setUp(self):
        self.create_fixtures()
        self.set_up_client()

    def configure(self, kind):
        BankAccount.objects.filter(pk=self.source.pk).update(
            balance_cents=services.MAX_BALANCE_CENTS if kind == "deposit" else 1000,
        )
        self.url = reverse("transactions:" + kind)
        data = {"amount": "20.00", "idempotency_key": str(uuid.uuid4())}
        if kind == "transfer":
            data["recipient_email"] = "Recipient@example.com"
        return data

    def test_rejection_is_presented_after_commit_with_and_without_atomic_requests(self):
        builder = views._operation_rejected
        for kind in ("transfer", "deposit", "withdrawal"):
            for atomic_requests in (False, True):
                with self.subTest(kind=kind, atomic_requests=atomic_requests):
                    data = self.configure(kind)
                    committed = []
                    create = BankTransaction.objects.create

                    def observe_create(**values):
                        result = create(**values)
                        if result.status == BankTransaction.Status.REJECTED:
                            transaction.on_commit(lambda: committed.append(result.pk))
                        return result

                    def observe_response(request, form, title, result):
                        self.assertFalse(connection.in_atomic_block)
                        self.assertEqual(committed, [result.pk])
                        self.assertTrue(BankTransaction.objects.filter(pk=result.pk).exists())
                        return builder(request, form, title, result)

                    with (
                        patch.dict(connection.settings_dict, {"ATOMIC_REQUESTS": atomic_requests}),
                        patch.object(BankTransaction.objects, "create", side_effect=observe_create),
                        patch("transactions.views._operation_rejected", side_effect=observe_response) as response_builder,
                        patch("transactions.views._operation_success") as success,
                    ):
                        response = self.post_form(data)
                    response_builder.assert_called_once()
                    success.assert_not_called()
                    self.assertEqual(response.status_code, 409)
                    for field, value in data.items():
                        self.assertEqual(str(response.context["form"][field].value()), value)
                    self.assertFalse(any(message.level == SUCCESS for message in get_messages(response.wsgi_request)))
                    self.assertContains(response, "New operation", status_code=409)
                    replay = self.post_form(data)
                    self.assertEqual(replay.status_code, 409)
                    self.assertEqual(BankTransaction.objects.filter(idempotency_key=data["idempotency_key"]).count(), 1)

    def test_commit_failure_does_not_present_confirmed_rejection(self):
        cause = sqlite3.OperationalError("database is locked")
        cause.sqlite_errorcode = sqlite3.SQLITE_BUSY
        locked = OperationalError("database is locked")
        locked.__cause__ = cause
        for kind in ("transfer", "deposit", "withdrawal"):
            for error, status in ((locked, 503), (OperationalError("unexpected commit failure"), 500)):
                with self.subTest(kind=kind, status=status):
                    data = self.configure(kind)
                    before = list(BankAccount.objects.order_by("pk").values_list("balance_cents", flat=True))
                    with (
                        patch.object(connection, "commit", side_effect=error),
                        patch("transactions.views._operation_rejected") as builder,
                    ):
                        if status == 500:
                            with self.assertLogs("transactions.views", level="ERROR"):
                                response = self.post_form(data)
                        else:
                            response = self.post_form(data)
                    builder.assert_not_called()
                    self.assertEqual(response.status_code, status)
                    self.assertEqual(str(response.context["form"]["idempotency_key"].value()), data["idempotency_key"])
                    self.assertFalse(BankTransaction.objects.filter(idempotency_key=data["idempotency_key"]).exists())
                    self.assertEqual(list(BankAccount.objects.order_by("pk").values_list("balance_cents", flat=True)), before)
                    self.assertEqual(self.post_form(data).status_code, 409)

    def test_legacy_and_unknown_reasons_are_generic_without_modifying_history(self):
        for kind in ("transfer", "deposit", "withdrawal"):
            data = self.configure(kind)
            result = BankTransaction.objects.create(
                requester=self.sender,
                transaction_type={"transfer": "WIRE_TRANSFER", "deposit": "ACCOUNT_DEPOSIT", "withdrawal": "ACCOUNT_WITHDRAWAL"}[kind],
                source_account=None if kind == "deposit" else self.source,
                destination_account=self.source if kind == "deposit" else (self.destination if kind == "transfer" else None),
                amount_cents=2000, idempotency_key=data["idempotency_key"], status="REJECTED",
            )
            before = BankTransaction.objects.values().get(pk=result.pk)
            response = self.post_form(data)
            self.assertContains(response, "This operation was rejected.", status_code=409)
            self.assertEqual(response.context["error"]["code"], "operation_rejected")
            self.assertEqual(BankTransaction.objects.values().get(pk=result.pk), before)
            # A future/unknown reason is handled defensively at presentation time.
            result.rejection_code = "future_code"
            with patch("transactions.views.services." + {
                "transfer": "transfer_between_customers", "deposit": "deposit_to_own_account",
                "withdrawal": "withdraw_from_own_account",
            }[kind], return_value=result):
                self.assertContains(self.post_form(data), "This operation was rejected.", status_code=409)


class RejectionConcurrencyTests(RejectionFixtures, TransactionTestCase):
    def setUp(self):
        if connection.vendor != "sqlite" or connection.is_in_memory_db():
            self.skipTest("Requires independent connections to a file-backed SQLite TEST database.")
        super().setUp()

    def race(self, requests):
        barrier = Barrier(2)
        originals = {kind: getattr(services, "_execute_new_" + kind) for kind, _, _ in requests}

        def synchronized(kind):
            def execute(*args):
                barrier.wait(timeout=10)
                return originals[kind](*args)
            return execute

        def worker(kind, key, amount):
            try:
                actor = get_user_model().objects.get(pk=self.actor.pk)
                raw = connection.connection
                try:
                    result = self.perform(kind, key, amount, actor=actor)
                except (services.TransferRetryableError, services.IdempotencyConflict) as error:
                    result = error
                return raw, result
            finally:
                connections.close_all()

        patches = [patch("transactions.services._execute_new_" + kind, side_effect=synchronized(kind)) for kind in originals]
        with ExitStack() as stack:
            for mocked in patches:
                stack.enter_context(mocked)
            with ThreadPoolExecutor(max_workers=2) as pool:
                futures = [pool.submit(worker, *request) for request in requests]
                results = [future.result(timeout=20) for future in futures]
        self.assertIsNot(results[0][0], results[1][0])
        return [result for _, result in results]

    def test_same_key_rejections_converge_without_movements(self):
        for kind, code in self.cases:
            with self.subTest(kind=kind, code=code):
                self.configure(kind, code)
                before = self.balances()
                key = uuid.uuid4()
                results = self.race([(kind, key, 2000), (kind, key, 2000)])
                self.assertTrue(any(isinstance(result, BankTransaction) for result in results))
                resolved = [self.perform(kind, key) if isinstance(result, services.TransferRetryableError) else result for result in results]
                self.assertTrue(all(isinstance(result, BankTransaction) for result in resolved))
                self.assertEqual(resolved[0].pk, resolved[1].pk)
                self.assert_rejected(resolved[0], key, code)
                self.assertEqual(self.balances(), before)

    def test_concurrent_rejected_key_with_different_data_or_type_conflicts(self):
        for kinds, amounts in ((["withdrawal", "withdrawal"], [2000, 2001]), (["transfer", "deposit"], [2000, 2000])):
            with self.subTest(kinds=kinds):
                self.configure(kinds[0], "insufficient_funds" if kinds[0] == "withdrawal" else "balance_limit_exceeded")
                if "deposit" in kinds:
                    BankAccount.objects.filter(pk=self.source.pk).update(balance_cents=services.MAX_BALANCE_CENTS)
                before = self.balances()
                key = uuid.uuid4()
                requests = [(kind, key, amount) for kind, amount in zip(kinds, amounts)]
                results = self.race(requests)
                for request, result in zip(requests, results):
                    if isinstance(result, (services.TransferRetryableError, services.IdempotencyConflict)):
                        with self.assertRaises(services.IdempotencyConflict):
                            self.perform(*request)
                operation = BankTransaction.objects.get(idempotency_key=key)
                self.assertEqual(operation.status, BankTransaction.Status.REJECTED)
                self.assertEqual(self.balances(), before)

    def test_concurrent_credits_near_limit_record_one_completion_and_one_rejection(self):
        for kind, target in (("deposit", self.source), ("transfer", self.destination)):
            with self.subTest(kind=kind):
                BankAccount.objects.filter(pk=self.source.pk).update(balance_cents=10000)
                BankAccount.objects.filter(pk=target.pk).update(balance_cents=services.MAX_BALANCE_CENTS - 2000)
                keys = [uuid.uuid4(), uuid.uuid4()]
                results = self.race([(kind, key, 2000) for key in keys])
                for key, result in zip(keys, results):
                    if isinstance(result, services.TransferRetryableError):
                        self.perform(kind, key)
                self.assertEqual(BankAccount.objects.get(pk=target.pk).balance_cents, services.MAX_BALANCE_CENTS)
                if kind == "transfer":
                    self.assertEqual(BankAccount.objects.get(pk=self.source.pk).balance_cents, 8000)
                operations = BankTransaction.objects.filter(idempotency_key__in=keys)
                self.assertEqual(list(operations.order_by("status").values_list("status", flat=True)), ["COMPLETED", "REJECTED"])
                rejected = operations.get(status="REJECTED")
                self.assertEqual(rejected.rejection_code, "balance_limit_exceeded")
                self.assertIsNone(rejected.executed_at)
