import sqlite3
import uuid
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.db import OperationalError, connection, transaction
from django.test import Client, TestCase, TransactionTestCase, override_settings
from django.urls import reverse

from accounts.models import UserProfile
from banking.models import BankAccount

from .. import services
from ..models import BankTransaction
from .test_views import EndpointFixtures


class DepositEndpointFixtures(EndpointFixtures):
    def set_up_deposit_client(self):
        self.set_up_client()
        self.url = reverse("transactions:deposit")
        self.payload = {
            "amount": "20.00",
            "idempotency_key": str(uuid.uuid4()),
        }


@override_settings(PASSWORD_HASHERS=["django.contrib.auth.hashers.MD5PasswordHasher"])
class DepositEndpointTests(DepositEndpointFixtures, TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.create_fixtures()

    def setUp(self):
        self.set_up_deposit_client()

    def test_simulated_deposit_credits_own_account_and_records_server_values(self):
        response = self.post_form()
        self.assertRedirects(response, reverse("dashboard"), fetch_redirect_response=False)
        operation = BankTransaction.objects.get()
        self.assertEqual(operation.requester_id, self.sender.pk)
        self.assertEqual(operation.transaction_type, BankTransaction.Type.ACCOUNT_DEPOSIT)
        self.assertIsNone(operation.source_account_id)
        self.assertEqual(operation.destination_account_id, self.source.pk)
        self.assertEqual(operation.status, BankTransaction.Status.COMPLETED)
        self.assertEqual(operation.amount_cents, 2000)
        self.assertEqual(operation.currency, "EUR")
        self.assertIsNotNone(operation.executed_at)
        self.source.refresh_from_db()
        self.destination.refresh_from_db()
        self.assertEqual((self.source.balance_cents, self.destination.balance_cents), (12000, 3000))
        self.assertIn("no-store", response["Cache-Control"])

    def test_identical_retry_returns_same_result_and_credits_once(self):
        first = self.post_form()
        replay = self.post_form()
        self.assertEqual(first.status_code, 302)
        self.assertEqual(replay.status_code, 302)
        self.assertEqual(first.url, replay.url)
        self.assertEqual(BankTransaction.objects.count(), 1)
        self.source.refresh_from_db()
        self.assertEqual(self.source.balance_cents, 12000)

    def test_key_with_different_amount_is_a_conflict(self):
        self.assertEqual(self.post_form().status_code, 302)
        response = self.post_form({**self.payload, "amount": "20.01"})
        self.assertEqual(response.status_code, 409)
        self.assertEqual(response.context["error"]["code"], "idempotency_conflict")
        self.assertEqual(BankTransaction.objects.count(), 1)
        self.source.refresh_from_db()
        self.assertEqual(self.source.balance_cents, 12000)

    def test_transfer_key_cannot_be_used_by_deposit_endpoint(self):
        services.transfer_between_customers(
            actor=self.sender, recipient_account_id=self.destination.pk,
            amount_cents=2000, idempotency_key=self.payload["idempotency_key"],
        )
        response = self.post_form()
        self.assertEqual(response.status_code, 409)
        self.assertEqual(response.context["error"]["code"], "idempotency_conflict")
        self.source.refresh_from_db()
        self.destination.refresh_from_db()
        self.assertEqual((self.source.balance_cents, self.destination.balance_cents), (8000, 5000))
        self.assertEqual(BankTransaction.objects.count(), 1)

    def test_deposit_key_cannot_be_used_by_transfer_endpoint(self):
        self.assertEqual(self.post_form().status_code, 302)
        response = self.client.post(
            reverse("transactions:transfer"),
            {**self.payload, "recipient_email": "Recipient@example.com"},
            HTTP_X_CSRFTOKEN=self.client.cookies["csrftoken"].value,
        )
        self.assertEqual(response.status_code, 409)
        self.assertEqual(response.context["error"]["code"], "idempotency_conflict")
        self.source.refresh_from_db()
        self.destination.refresh_from_db()
        self.assertEqual((self.source.balance_cents, self.destination.balance_cents), (12000, 3000))
        self.assertEqual(BankTransaction.objects.count(), 1)

    def test_destination_identity_type_and_state_cannot_be_supplied(self):
        for field in (
            "recipient_email", "email", "user", "actor", "requester", "requester_id",
            "account", "destination_account", "destination_account_id",
            "source_account_id", "balance_cents", "status", "transaction_type",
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

    def test_inactive_sender_is_rejected(self):
        get_user_model().objects.filter(pk=self.sender.pk).update(is_active=False)
        self.assertEqual(self.post_form().status_code, 401)
        self.assert_unchanged()

    def test_wrong_role_and_missing_profile_are_rejected(self):
        UserProfile.objects.filter(user=self.sender).update(role="ADMIN")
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

    def test_login_without_mfa_is_not_sufficient(self):
        client = Client(enforce_csrf_checks=True)
        self.authenticate(client, self.sender, verify_mfa=False)
        response = self.post_form(client=client)
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.context["error"]["code"], "mfa_required")
        self.assert_unchanged()

    def test_mfa_must_be_enabled_and_verified_with_true_boolean(self):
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

    def test_required_fields_amount_types_and_uuid_are_validated(self):
        for field in self.payload:
            incomplete = dict(self.payload)
            del incomplete[field]
            self.assertEqual(self.post_form(incomplete).status_code, 400)
        for amount in ("True", "False", "NaN", "Infinity", "", "0", "-1", "10000.01", "0.001", "20.001"):
            self.assertEqual(self.post_form({**self.payload, "amount": amount}).status_code, 400)
        for key in ("None", "True", "1", "invalid", ""):
            self.assertEqual(self.post_form({**self.payload, "idempotency_key": key}).status_code, 400)
        self.assert_unchanged()

    def test_inclusive_immediate_amount_limits(self):
        self.assertEqual(self.post_form({**self.payload, "amount": "0.01"}).status_code, 302)
        response = self.post_form({"amount": "10000.00", "idempotency_key": str(uuid.uuid4())})
        self.assertEqual(response.status_code, 302)
        self.source.refresh_from_db()
        self.assertEqual(self.source.balance_cents, 1010001)
        self.assertEqual(BankTransaction.objects.count(), 2)

    def test_json_and_other_non_form_content_types_are_rejected(self):
        for content_type in ("application/json", "text/plain", "application/json; charset=iso-8859-1"):
            response = self.client.post(self.url, data='{}', content_type=content_type,
                HTTP_X_CSRFTOKEN=self.client.cookies["csrftoken"].value)
            self.assertEqual(response.status_code, 415)
        self.assert_unchanged()

    def test_balance_overflow_preserves_rejected_record(self):
        balance = services.MAX_BALANCE_CENTS - 1999
        BankAccount.objects.filter(pk=self.source.pk).update(balance_cents=balance)
        response = self.post_form()
        self.assertEqual(response.status_code, 409)
        self.assertEqual(response.context["error"]["code"], "balance_limit_exceeded")
        self.source.refresh_from_db()
        self.assertEqual(self.source.balance_cents, balance)
        operation = BankTransaction.objects.get()
        self.assertEqual(operation.status, BankTransaction.Status.REJECTED)
        self.assertEqual(operation.rejection_code, "balance_limit_exceeded")
        self.assertIsNone(operation.executed_at)

    def test_pending_and_rejected_deposits_are_not_executed(self):
        for status in (BankTransaction.Status.PENDING_APPROVAL, BankTransaction.Status.REJECTED):
            key = uuid.uuid4()
            operation = BankTransaction.objects.create(
                requester=self.sender, transaction_type=BankTransaction.Type.ACCOUNT_DEPOSIT,
                destination_account=self.source, amount_cents=2000,
                idempotency_key=key, status=status,
            )
            response = self.post_form({**self.payload, "idempotency_key": str(key)})
            self.assertEqual(response.status_code, 409)
            self.assertEqual(response.context["error"]["code"],
                             "operation_rejected" if status == BankTransaction.Status.REJECTED
                             else "transfer_not_executable")
            operation.refresh_from_db()
            self.assertEqual(operation.status, status)
        self.source.refresh_from_db()
        self.assertEqual(self.source.balance_cents, 10000)

    def test_lock_after_credit_returns_retryable_error_and_rolls_back(self):
        cause = sqlite3.OperationalError("database is locked")
        cause.sqlite_errorcode = sqlite3.SQLITE_BUSY
        error = OperationalError("database is locked")
        error.__cause__ = cause
        credit = services._credit_destination

        def credit_then_lock(*args, **kwargs):
            credit(*args, **kwargs)
            self.assertEqual(BankAccount.objects.get(pk=self.source.pk).balance_cents, 12000)
            raise error

        with patch("transactions.services._credit_destination", side_effect=credit_then_lock):
            response = self.post_form()
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.context["error"]["code"], "temporarily_unavailable")
        self.assertIn("no-store", response["Cache-Control"])
        self.assert_unchanged()
        self.assertEqual(self.post_form().status_code, 302)
        self.source.refresh_from_db()
        self.assertEqual(self.source.balance_cents, 12000)

    def test_unexpected_errors_are_generic_and_rolled_back(self):
        credit = services._credit_destination

        def credit_then_fail(*args, **kwargs):
            credit(*args, **kwargs)
            raise RuntimeError("Injected internal detail")

        with patch("transactions.services._credit_destination", side_effect=credit_then_fail):
            with self.assertLogs("transactions.views", level="ERROR"):
                response = self.post_form()
        self.assertEqual(response.status_code, 500)
        self.assertEqual(response.context["error"]["code"], "internal_error")
        self.assertNotIn("Injected internal detail", response.content.decode())
        self.assert_unchanged()


@override_settings(PASSWORD_HASHERS=["django.contrib.auth.hashers.MD5PasswordHasher"])
class DepositEndpointCommitTests(DepositEndpointFixtures, TransactionTestCase):
    def setUp(self):
        self.create_fixtures()
        self.set_up_deposit_client()

    def test_success_is_after_commit_even_with_atomic_requests_enabled(self):
        original = services.deposit_to_own_account
        committed = []

        def observe(**arguments):
            self.assertEqual(len(connection.atomic_blocks), 1)
            transaction.on_commit(lambda: committed.append(True))
            return original(**arguments)

        with patch.dict(connection.settings_dict, {"ATOMIC_REQUESTS": True}):
            with patch("transactions.views.services.deposit_to_own_account", side_effect=observe):
                response = self.post_form()
        self.assertEqual(response.status_code, 302)
        self.assertEqual(committed, [True])
        self.assertFalse(connection.in_atomic_block)
        self.assertEqual(BankTransaction.objects.count(), 1)

    def test_commit_time_lock_returns_503_and_rolls_back(self):
        cause = sqlite3.OperationalError("database is locked")
        cause.sqlite_errorcode = sqlite3.SQLITE_BUSY
        error = OperationalError("database is locked")
        error.__cause__ = cause
        with patch.object(connection, "commit", side_effect=error):
            response = self.post_form()
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.context["error"]["code"], "temporarily_unavailable")
        self.assert_unchanged()
