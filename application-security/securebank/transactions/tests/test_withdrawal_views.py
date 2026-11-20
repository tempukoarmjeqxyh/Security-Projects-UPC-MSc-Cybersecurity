
import sqlite3
import uuid
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.db import OperationalError, connection, transaction
from django.test import Client, TestCase, TransactionTestCase, override_settings
from django.urls import reverse

from accounts.models import UserProfile
from banking.models import BankAccount

from .. import services, views
from ..models import BankTransaction
from .test_views import EndpointFixtures


class WithdrawalEndpointFixtures(EndpointFixtures):
    def set_up_withdrawal_client(self):
        self.set_up_client()
        self.url = reverse("transactions:withdrawal")
        self.payload = {
            "amount": "20.00",
            "idempotency_key": str(uuid.uuid4()),
        }


@override_settings(PASSWORD_HASHERS=["django.contrib.auth.hashers.MD5PasswordHasher"])
class WithdrawalEndpointTests(WithdrawalEndpointFixtures, TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.create_fixtures()

    def setUp(self):
        self.set_up_withdrawal_client()

    def test_twenty_euro_withdrawal_debits_own_account_and_records_server_values(self):
        self.assertEqual(self.url, "/transactions/withdrawals/")
        response = self.post_form()
        self.assertRedirects(response, reverse("dashboard"), fetch_redirect_response=False)
        operation = BankTransaction.objects.get()
        self.assertEqual(operation.requester_id, self.sender.pk)
        self.assertEqual(operation.transaction_type, BankTransaction.Type.ACCOUNT_WITHDRAWAL)
        self.assertEqual(operation.source_account_id, self.source.pk)
        self.assertIsNone(operation.destination_account_id)
        self.assertEqual(operation.status, BankTransaction.Status.COMPLETED)
        self.assertEqual(operation.amount_cents, 2000)
        self.assertEqual(operation.currency, "EUR")
        self.assertEqual(operation.idempotency_key, uuid.UUID(self.payload["idempotency_key"]))
        self.assertIsNotNone(operation.executed_at)
        self.source.refresh_from_db()
        self.destination.refresh_from_db()
        self.other_account.refresh_from_db()
        self.assertEqual(
            (self.source.balance_cents, self.destination.balance_cents, self.other_account.balance_cents),
            (8000, 3000, 0),
        )
        self.assertIn("no-store", response["Cache-Control"])

    def test_exact_balance_can_be_withdrawn_and_identical_retry_succeeds_at_zero(self):
        payload = {**self.payload, "amount": "100.00"}
        first = self.post_form(payload)
        replay = self.post_form(payload)
        self.assertEqual(first.status_code, 302)
        self.assertEqual(replay.status_code, 302)
        self.assertEqual(first.url, replay.url)
        self.source.refresh_from_db()
        self.destination.refresh_from_db()
        self.assertEqual((self.source.balance_cents, self.destination.balance_cents), (0, 3000))
        self.assertEqual(BankTransaction.objects.count(), 1)

    def test_insufficient_funds_return_conflict_and_preserve_rejection(self):
        response = self.post_form({**self.payload, "amount": "100.01"})
        self.assertEqual(response.status_code, 409)
        self.assertEqual(response.context["error"]["code"], "insufficient_funds")
        self.assertIn("no-store", response["Cache-Control"])
        self.source.refresh_from_db()
        self.destination.refresh_from_db()
        self.assertEqual((self.source.balance_cents, self.destination.balance_cents), (10000, 3000))
        operation = BankTransaction.objects.get()
        self.assertEqual(operation.status, BankTransaction.Status.REJECTED)
        self.assertEqual(operation.rejection_code, "insufficient_funds")
        self.assertIsNone(operation.executed_at)

    def test_identical_retry_returns_same_result_and_debits_once(self):
        first = self.post_form()
        replay = self.post_form()
        self.assertEqual(first.status_code, 302)
        self.assertEqual(replay.status_code, 302)
        self.assertEqual(first.url, replay.url)
        self.assertEqual(BankTransaction.objects.count(), 1)
        self.source.refresh_from_db()
        self.assertEqual(self.source.balance_cents, 8000)

    def test_key_with_different_amount_is_a_conflict(self):
        self.assertEqual(self.post_form().status_code, 302)
        response = self.post_form({**self.payload, "amount": "20.01"})
        self.assertEqual(response.status_code, 409)
        self.assertEqual(response.context["error"]["code"], "idempotency_conflict")
        self.assertEqual(BankTransaction.objects.count(), 1)
        self.source.refresh_from_db()
        self.assertEqual(self.source.balance_cents, 8000)

    def test_key_conflicts_between_withdrawal_and_other_endpoints_in_both_directions(self):
        for first, second in (
            ("withdrawal", "deposit"), ("deposit", "withdrawal"),
            ("withdrawal", "transfer"), ("transfer", "withdrawal"),
        ):
            with self.subTest(first=first, second=second):
                savepoint = transaction.savepoint()
                try:
                    responses = []
                    for endpoint in (first, second):
                        payload = dict(self.payload)
                        if endpoint == "transfer":
                            payload["recipient_email"] = "Recipient@example.com"
                        responses.append(self.client.post(
                            reverse("transactions:" + endpoint), payload,
                            HTTP_X_CSRFTOKEN=self.client.cookies["csrftoken"].value,
                        ))
                        if len(responses) == 1:
                            balances = list(BankAccount.objects.order_by("pk").values_list("balance_cents", flat=True))
                    self.assertEqual(responses[0].status_code, 302)
                    self.assertEqual(responses[1].status_code, 409)
                    self.assertEqual(responses[1].context["error"]["code"], "idempotency_conflict")
                    self.assertEqual(BankTransaction.objects.count(), 1)
                    self.assertEqual(
                        list(BankAccount.objects.order_by("pk").values_list("balance_cents", flat=True)),
                        balances,
                    )
                finally:
                    transaction.savepoint_rollback(savepoint)

    def test_account_identity_type_balance_and_state_cannot_be_supplied(self):
        for field in (
            "recipient_email", "email", "user", "user_id", "actor", "requester", "requester_id",
            "account", "account_id", "source_account", "source_account_id",
            "destination_account", "destination_account_id", "balance_cents",
            "currency", "status", "transaction_type", "type",
        ):
            with self.subTest(field=field):
                response = self.post_form({**self.payload, field: "injected"})
                self.assertEqual(response.status_code, 400)
                self.assertEqual(response.context["error"]["code"], "invalid_request")
        self.assert_unchanged()

    def test_missing_and_expired_sessions_are_rejected(self):
        client = Client(enforce_csrf_checks=True)
        client.get(reverse("login"))
        self.assertEqual(self.post_form(client=client).status_code, 401)
        session = self.client.session
        session.set_expiry(-1)
        session.save()
        self.assertEqual(self.post_form().status_code, 401)
        self.assert_unchanged()

    def test_inactive_user_is_rejected(self):
        get_user_model().objects.filter(pk=self.sender.pk).update(is_active=False)
        self.assertEqual(self.post_form().status_code, 401)
        self.assert_unchanged()

    def test_wrong_role_and_missing_profile_are_rejected(self):
        UserProfile.objects.filter(user=self.sender).update(role=UserProfile.Role.ADMIN)
        self.assertEqual(self.post_form().status_code, 403)
        UserProfile.objects.filter(user=self.sender).delete()
        self.assertEqual(self.post_form().status_code, 403)
        self.assert_unchanged()

    def test_inactive_or_missing_own_account_is_rejected(self):
        BankAccount.objects.filter(pk=self.source.pk).update(is_active=False)
        self.assertEqual(self.post_form().status_code, 403)
        BankAccount.objects.filter(pk=self.source.pk).delete()
        self.assertEqual(self.post_form().status_code, 403)
        self.assertFalse(BankTransaction.objects.exists())
        self.destination.refresh_from_db()
        self.assertEqual(self.destination.balance_cents, 3000)

    def test_real_login_without_mfa_is_not_sufficient(self):
        client = Client(enforce_csrf_checks=True)
        self.authenticate(client, self.sender, verify_mfa=False)
        response = self.post_form(client=client)
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.context["error"]["code"], "mfa_required")
        self.assert_unchanged()

    def test_mfa_requires_enabled_profile_and_exact_true_boolean(self):
        for value in (False, None, 1, "true"):
            session = self.client.session
            session["mfa_verified"] = value
            session.save()
            self.assertEqual(self.post_form().status_code, 403)
        session = self.client.session
        session["mfa_verified"] = True
        session.save()
        UserProfile.objects.filter(user=self.sender).update(mfa_enabled=False)
        self.assertEqual(self.post_form().status_code, 403)
        self.assert_unchanged()

    def test_missing_or_invalid_csrf_is_rejected_by_middleware(self):
        self.assertEqual(self.post_form(token=False).status_code, 403)
        response = self.client.post(
            self.url, self.payload,             HTTP_X_CSRFTOKEN="invalid",
        )
        self.assertEqual(response.status_code, 403)
        self.assert_unchanged()

    def test_only_get_and_post_are_allowed(self):
        for method in ("HEAD", "OPTIONS", "PUT", "PATCH", "DELETE"):
            response = self.client.generic(method, self.url, HTTP_X_CSRFTOKEN=self.client.cookies["csrftoken"].value)
            self.assertEqual(response.status_code, 405)
            self.assertEqual(response["Allow"], "GET, POST")
            self.assertIn("no-store", response["Cache-Control"])
        self.assert_unchanged()

    def test_repeated_fields_and_empty_form_are_rejected(self):
        for field in self.payload:
            payload = {**self.payload, field: [self.payload[field], self.payload[field]]}
            self.assertEqual(self.post_form(payload).status_code, 400)
        self.assertEqual(self.post_form({}).status_code, 400)
        self.assert_unchanged()

    def test_missing_fields_invalid_types_amounts_and_uuid_are_rejected(self):
        for field in self.payload:
            incomplete = dict(self.payload)
            del incomplete[field]
            self.assertEqual(self.post_form(incomplete).status_code, 400)
        for amount in ("True", "False", "NaN", "Infinity", "", "0", "-1", "10000.01", "0.001", "20.001"):
            self.assertEqual(self.post_form({**self.payload, "amount": amount}).status_code, 400)
        for key in ("None", "True", "1", "[]", "{}", "invalid", ""):
            self.assertEqual(self.post_form({**self.payload, "idempotency_key": key}).status_code, 400)
        self.assert_unchanged()

    def test_inclusive_immediate_amount_limits(self):
        BankAccount.objects.filter(pk=self.source.pk).update(balance_cents=1000001)
        self.assertEqual(self.post_form({**self.payload, "amount": "0.01"}).status_code, 302)
        response = self.post_form({"amount": "10000.00", "idempotency_key": str(uuid.uuid4())})
        self.assertEqual(response.status_code, 302)
        self.source.refresh_from_db()
        self.assertEqual(self.source.balance_cents, 0)
        self.assertEqual(BankTransaction.objects.count(), 2)

    def test_json_and_other_non_form_content_types_are_rejected(self):
        for content_type in ("application/json", "text/plain", "application/json; charset=iso-8859-1"):
            response = self.client.post(self.url, data='{}', content_type=content_type,
                HTTP_X_CSRFTOKEN=self.client.cookies["csrftoken"].value)
            self.assertEqual(response.status_code, 415)
        self.assert_unchanged()

    def test_urlencoded_form_is_supported(self):
        from urllib.parse import urlencode
        response = self.client.post(self.url, urlencode(self.payload),
            content_type="application/x-www-form-urlencoded",
            HTTP_X_CSRFTOKEN=self.client.cookies["csrftoken"].value)
        self.assertRedirects(response, reverse("dashboard"), fetch_redirect_response=False)
        self.source.refresh_from_db()
        self.assertEqual(self.source.balance_cents, 8000)

    def test_pending_and_rejected_withdrawals_are_not_executed(self):
        for status in (BankTransaction.Status.PENDING_APPROVAL, BankTransaction.Status.REJECTED):
            key = uuid.uuid4()
            operation = BankTransaction.objects.create(
                requester=self.sender, transaction_type=BankTransaction.Type.ACCOUNT_WITHDRAWAL,
                source_account=self.source, amount_cents=2000,
                idempotency_key=key, status=status,
            )
            response = self.post_form({**self.payload, "idempotency_key": str(key)})
            self.assertEqual(response.status_code, 409)
            self.assertEqual(response.context["error"]["code"],
                             "operation_rejected" if status == BankTransaction.Status.REJECTED
                             else "transfer_not_executable")
            operation.refresh_from_db()
            self.assertEqual(operation.status, status)
            self.assertIsNone(operation.executed_at)
        self.source.refresh_from_db()
        self.assertEqual(self.source.balance_cents, 10000)
        self.assertEqual(BankTransaction.objects.count(), 2)

    def test_lock_after_debit_returns_retryable_error_and_rolls_back(self):
        cause = sqlite3.OperationalError("database is locked")
        cause.sqlite_errorcode = sqlite3.SQLITE_BUSY
        error = OperationalError("database is locked")
        error.__cause__ = cause
        debit = services._debit_own_account

        def debit_then_lock(*args, **kwargs):
            debit(*args, **kwargs)
            self.assertEqual(BankAccount.objects.get(pk=self.source.pk).balance_cents, 8000)
            self.assertEqual(BankTransaction.objects.count(), 1)
            raise error

        with patch("transactions.services._debit_own_account", side_effect=debit_then_lock):
            response = self.post_form()
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.context["error"]["code"], "temporarily_unavailable")
        self.assertIn("no-store", response["Cache-Control"])
        self.assert_unchanged()
        self.assertEqual(self.post_form().status_code, 302)
        self.source.refresh_from_db()
        self.assertEqual(self.source.balance_cents, 8000)

    def test_unexpected_failure_after_debit_is_generic_and_rolled_back(self):
        debit = services._debit_own_account

        def debit_then_fail(*args, **kwargs):
            debit(*args, **kwargs)
            self.assertEqual(BankAccount.objects.get(pk=self.source.pk).balance_cents, 8000)
            self.assertEqual(BankTransaction.objects.count(), 1)
            raise RuntimeError("Injected internal detail")

        with patch("transactions.services._debit_own_account", side_effect=debit_then_fail):
            with self.assertLogs("transactions.views", level="ERROR"):
                response = self.post_form()
        self.assertEqual(response.status_code, 500)
        self.assertEqual(response.context["error"]["code"], "internal_error")
        self.assertNotIn("Injected internal detail", response.content.decode())
        self.assertIn("no-store", response["Cache-Control"])
        self.assert_unchanged()


@override_settings(PASSWORD_HASHERS=["django.contrib.auth.hashers.MD5PasswordHasher"])
class WithdrawalEndpointCommitTests(WithdrawalEndpointFixtures, TransactionTestCase):
    def setUp(self):
        self.create_fixtures()
        self.set_up_withdrawal_client()

    def test_success_response_is_built_after_commit_even_with_atomic_requests(self):
        original_service = services.withdraw_from_own_account
        original_response = views._operation_success
        committed = []

        def observe_service(**arguments):
            self.assertEqual(len(connection.atomic_blocks), 1)
            transaction.on_commit(lambda: committed.append(True))
            return original_service(**arguments)

        def observe_response(request, result):
            self.assertEqual(committed, [True])
            self.assertFalse(connection.in_atomic_block)
            return original_response(request, result)

        with (
            patch.dict(connection.settings_dict, {"ATOMIC_REQUESTS": True}),
            patch("transactions.views.services.withdraw_from_own_account", side_effect=observe_service),
            patch("transactions.views._operation_success", side_effect=observe_response) as response_builder,
        ):
            response = self.post_form()
        self.assertEqual(response.status_code, 302)
        response_builder.assert_called_once()
        self.assertEqual(committed, [True])
        self.assertEqual(BankTransaction.objects.count(), 1)

    def test_commit_time_lock_returns_503_rolls_back_and_allows_same_key_retry(self):
        cause = sqlite3.OperationalError("database is locked")
        cause.sqlite_errorcode = sqlite3.SQLITE_BUSY
        error = OperationalError("database is locked")
        error.__cause__ = cause
        with patch.object(connection, "commit", side_effect=error):
            response = self.post_form()
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.context["error"]["code"], "temporarily_unavailable")
        self.assertIn("no-store", response["Cache-Control"])
        self.assert_unchanged()
        self.assertEqual(self.post_form().status_code, 302)
        self.source.refresh_from_db()
        self.assertEqual(self.source.balance_cents, 8000)
        self.assertEqual(BankTransaction.objects.count(), 1)

    def test_unexpected_commit_error_is_generic_and_rolled_back(self):
        with patch.object(connection, "commit", side_effect=OperationalError("Injected commit detail")):
            with self.assertLogs("transactions.views", level="ERROR"):
                response = self.post_form()
        self.assertEqual(response.status_code, 500)
        self.assertEqual(response.context["error"]["code"], "internal_error")
        self.assertNotIn("Injected commit detail", response.content.decode())
        self.assert_unchanged()
