import sqlite3
import uuid
from unittest.mock import patch

import pyotp
from django.contrib.auth import get_user_model
from django.db import OperationalError, connection, transaction
from django.test import Client, TestCase, TransactionTestCase, override_settings
from django.urls import reverse

from accounts.models import UserProfile
from banking.models import BankAccount

from .. import services
from ..models import BankTransaction


class EndpointFixtures:
    @classmethod
    def create_fixtures(cls):
        cls.password = uuid.uuid4().hex
        User = get_user_model()
        cls.sender = User.objects.create_user(
            username="endpoint_sender", email="sender@example.com", password=cls.password
        )
        cls.recipient = User.objects.create_user(
            username="endpoint_recipient", email="Recipient@example.com", password=cls.password
        )
        cls.other = User.objects.create_user(
            username="endpoint_other", email="other@example.com", password=cls.password
        )
        for user in (cls.sender, cls.recipient, cls.other):
            UserProfile.objects.create(
                user=user, mfa_enabled=True, mfa_secret=pyotp.random_base32()
            )
        cls.source = BankAccount.objects.create(user=cls.sender, balance_cents=10000)
        cls.destination = BankAccount.objects.create(user=cls.recipient, balance_cents=3000)
        cls.other_account = BankAccount.objects.create(user=cls.other)

    def authenticate(self, client, user, *, verify_mfa=True):
        # Use the existing login and MFA routes, with CSRF enabled throughout.
        client.get(reverse("login"))
        response = client.post(reverse("login"), {
            "username": user.username,
            "password": self.password,
            "csrfmiddlewaretoken": client.cookies["csrftoken"].value,
        })
        self.assertEqual(response.status_code, 302)
        if verify_mfa:
            client.get(reverse("mfa_verify"))
            response = client.post(reverse("mfa_verify"), {
                "code": pyotp.TOTP(user.profile.mfa_secret).now(),
                "csrfmiddlewaretoken": client.cookies["csrftoken"].value,
            })
            self.assertRedirects(response, reverse("dashboard"), fetch_redirect_response=False)

    def set_up_client(self):
        self.client = Client(enforce_csrf_checks=True)
        self.authenticate(self.client, self.sender)
        self.url = reverse("transactions:transfer")
        self.payload = {
            "recipient_email": "Recipient@example.com",
            "amount": "20.00",
            "idempotency_key": str(uuid.uuid4()),
        }

    def post_form(self, payload=None, *, client=None, token=True):
        client = client or self.client
        data = dict(self.payload if payload is None else payload)
        if token:
            data["csrfmiddlewaretoken"] = client.cookies["csrftoken"].value
        return client.post(self.url, data=data)

    def assert_unchanged(self):
        self.source.refresh_from_db()
        self.destination.refresh_from_db()
        self.assertEqual((self.source.balance_cents, self.destination.balance_cents), (10000, 3000))
        self.assertFalse(BankTransaction.objects.exists())


@override_settings(PASSWORD_HASHERS=["django.contrib.auth.hashers.MD5PasswordHasher"])
class TransferEndpointTests(EndpointFixtures, TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.create_fixtures()

    def setUp(self):
        self.set_up_client()

    def test_success_by_email_redirects_after_transfer(self):
        response = self.post_form()
        self.assertRedirects(response, reverse("dashboard"), fetch_redirect_response=False)
        operation = BankTransaction.objects.get()
        self.assertEqual(operation.destination_account_id, self.destination.pk)
        self.assertEqual(operation.status, "COMPLETED")
        self.assertEqual(operation.amount_cents, 2000)
        self.assertEqual(operation.currency, "EUR")
        self.assertIsNotNone(operation.executed_at)
        self.source.refresh_from_db()
        self.destination.refresh_from_db()
        self.assertEqual((self.source.balance_cents, self.destination.balance_cents), (8000, 5000))
        self.assertIn("no-store", response["Cache-Control"])
        dashboard = self.client.get(response.url)
        self.assertContains(dashboard, "Operation completed successfully.")

    def test_email_domain_is_case_insensitive(self):
        self.payload["recipient_email"] = "Recipient@EXAMPLE.COM"
        self.assertEqual(self.post_form().status_code, 302)

    def test_unicode_domain_normalization_is_independent_of_sqlite_case_rules(self):
        get_user_model().objects.filter(pk=self.recipient.pk).update(email="Recipient@ÉXAMPLE.COM")
        self.payload["recipient_email"] = "Recipient@éxample.com"
        self.assertEqual(self.post_form().status_code, 302)

    def test_same_account_is_not_an_available_recipient(self):
        self.payload["recipient_email"] = "sender@example.com"
        response = self.post_form()
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.context["error"]["code"], "recipient_unavailable")
        self.assert_unchanged()

    def test_email_local_part_remains_case_sensitive(self):
        self.payload["recipient_email"] = "recipient@example.com"
        response = self.post_form()
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.context["error"]["code"], "recipient_unavailable")
        self.assert_unchanged()

    def test_case_distinct_local_parts_can_identify_different_users(self):
        get_user_model().objects.filter(pk=self.other.pk).update(email="recipient@example.com")
        self.payload["recipient_email"] = "recipient@example.com"
        response = self.post_form()
        self.assertEqual(response.status_code, 302)
        self.assertEqual(BankTransaction.objects.get().destination_account_id, self.other_account.pk)

    def test_ambiguous_email_is_rejected_even_if_one_match_is_inactive(self):
        get_user_model().objects.filter(pk=self.other.pk).update(email="Recipient@EXAMPLE.COM", is_active=False)
        response = self.post_form()
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.context["error"]["code"], "recipient_unavailable")
        self.assert_unchanged()

    def test_missing_and_unavailable_recipients_share_generic_error(self):
        missing = self.post_form({**self.payload, "recipient_email": "missing@example.com"})
        changes = ("inactive_user", "admin", "no_profile", "inactive_account", "no_account")
        for change in changes:
            with self.subTest(change=change):
                savepoint = transaction.savepoint()
                if change == "inactive_user":
                    get_user_model().objects.filter(pk=self.recipient.pk).update(is_active=False)
                elif change == "admin":
                    UserProfile.objects.filter(user=self.recipient).update(role="ADMIN")
                elif change == "no_profile":
                    UserProfile.objects.filter(user=self.recipient).delete()
                elif change == "inactive_account":
                    BankAccount.objects.filter(pk=self.destination.pk).update(is_active=False)
                else:
                    BankAccount.objects.filter(pk=self.destination.pk).delete()
                response = self.post_form()
                self.assertEqual(response.status_code, 400)
                self.assertEqual(response.context["error"], missing.context["error"])
                transaction.savepoint_rollback(savepoint)
        self.assert_unchanged()

    def test_invalid_email_format_length_and_type(self):
        for email in ("invalid", "", "a@", "a" * 255 + "@example.com", "None", "1", "True", "[]"):
            with self.subTest(kind=type(email).__name__):
                response = self.post_form({**self.payload, "recipient_email": email})
                self.assertEqual(response.status_code, 400)
                self.assertEqual(response.context["error"]["code"], "invalid_request")
        self.assert_unchanged()

    def test_identical_retry_returns_same_record_without_movement(self):
        first = self.post_form()
        repeated = self.post_form()
        self.assertEqual(first.status_code, 302)
        self.assertEqual(repeated.status_code, 302)
        self.assertEqual(first.url, repeated.url)
        self.assertEqual(BankTransaction.objects.count(), 1)
        self.source.refresh_from_db()
        self.destination.refresh_from_db()
        self.assertEqual((self.source.balance_cents, self.destination.balance_cents), (8000, 5000))

    def test_same_key_different_amount_or_email_conflicts(self):
        self.assertEqual(self.post_form().status_code, 302)
        for change in ({"amount": "20.01"}, {"recipient_email": "other@example.com"}):
            response = self.post_form({**self.payload, **change})
            self.assertEqual(response.status_code, 409)
            self.assertEqual(response.context["error"]["code"], "idempotency_conflict")
        self.assertEqual(BankTransaction.objects.count(), 1)
        self.source.refresh_from_db()
        self.assertEqual(self.source.balance_cents, 8000)

    def test_no_session_and_expired_session_return_401(self):
        anonymous = Client(enforce_csrf_checks=True)
        anonymous.get(reverse("login"))
        self.assertEqual(self.post_form(client=anonymous).status_code, 401)
        session = self.client.session
        session.set_expiry(-1)
        session.save()
        self.assertEqual(self.post_form().status_code, 401)
        self.assert_unchanged()

    def test_inactive_sender_session_is_not_accepted(self):
        get_user_model().objects.filter(pk=self.sender.pk).update(is_active=False)
        self.assertEqual(self.post_form().status_code, 401)
        self.assert_unchanged()

    def test_mfa_requires_enabled_and_exact_boolean_verification(self):
        for value in (False, None, 1, "true"):
            session = self.client.session
            session["mfa_verified"] = value
            session.save()
            response = self.post_form()
            self.assertEqual(response.status_code, 403)
            self.assertEqual(response.context["error"]["code"], "mfa_required")
        session = self.client.session
        session["mfa_verified"] = True
        session.save()
        UserProfile.objects.filter(user=self.sender).update(mfa_enabled=False)
        self.assertEqual(self.post_form().status_code, 403)
        self.assert_unchanged()

    def test_real_login_without_mfa_completion_is_rejected(self):
        client = Client(enforce_csrf_checks=True)
        self.authenticate(client, self.sender, verify_mfa=False)
        self.assertEqual(self.post_form(client=client).status_code, 403)
        self.assert_unchanged()

    def test_wrong_role_or_missing_profile_returns_403(self):
        UserProfile.objects.filter(user=self.sender).update(role="ADMIN")
        self.assertEqual(self.post_form().status_code, 403)
        UserProfile.objects.filter(user=self.sender).delete()
        self.assertEqual(self.post_form().status_code, 403)
        self.assert_unchanged()

    def test_csrf_missing_and_invalid_are_rejected_by_middleware(self):
        self.assertEqual(self.post_form(token=False).status_code, 403)
        response = self.client.post(self.url, self.payload, HTTP_X_CSRFTOKEN="invalid")
        self.assertEqual(response.status_code, 403)
        self.assert_unchanged()

    def test_other_methods_return_405_with_allow_header(self):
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

    def test_missing_unknown_and_privileged_fields_are_rejected(self):
        for field in self.payload:
            payload = dict(self.payload)
            del payload[field]
            self.assertEqual(self.post_form(payload).status_code, 400)
        for field in ("sender", "source_account_id", "balance_cents", "status", "requester", "requester_id", "transaction_type", "unexpected"):
            self.assertEqual(self.post_form({**self.payload, field: "injected"}).status_code, 400)
        self.assert_unchanged()

    def test_invalid_amounts_and_keys(self):
        for amount in ("True", "False", "NaN", "Infinity", "", "0", "-1", "10000.01", "0.001", "20.001"):
            self.assertEqual(self.post_form({**self.payload, "amount": amount}).status_code, 400)
        for key in ("None", "True", "123", "", "invalid"):
            self.assertEqual(self.post_form({**self.payload, "idempotency_key": key}).status_code, 400)
        self.assert_unchanged()

    def test_json_and_other_non_form_content_types_are_rejected(self):
        for content_type in ("application/json", "text/plain", "application/json; charset=iso-8859-1"):
            response = self.client.post(self.url, data='{}', content_type=content_type,
                HTTP_X_CSRFTOKEN=self.client.cookies["csrftoken"].value)
            self.assertEqual(response.status_code, 415)
        self.assert_unchanged()

    def test_insufficient_funds_returns_409_and_preserves_rejection(self):
        response = self.post_form({**self.payload, "amount": "100.01"})
        self.assertEqual(response.status_code, 409)
        self.assertEqual(response.context["error"]["code"], "insufficient_funds")
        self.source.refresh_from_db()
        self.destination.refresh_from_db()
        self.assertEqual((self.source.balance_cents, self.destination.balance_cents), (10000, 3000))
        operation = BankTransaction.objects.get()
        self.assertEqual(operation.status, BankTransaction.Status.REJECTED)
        self.assertEqual(operation.rejection_code, "insufficient_funds")
        self.assertIsNone(operation.executed_at)

    def test_pending_transfer_is_not_executed(self):
        BankTransaction.objects.create(requester=self.sender, transaction_type=BankTransaction.Type.WIRE_TRANSFER,
                                source_account=self.source, destination_account=self.destination,
                                amount_cents=2000, idempotency_key=self.payload["idempotency_key"])
        response = self.post_form()
        self.assertEqual(response.status_code, 409)
        self.assertEqual(response.context["error"]["code"], "transfer_not_executable")
        self.assertEqual(BankTransaction.objects.get().status, BankTransaction.Status.PENDING_APPROVAL)
        self.source.refresh_from_db()
        self.assertEqual(self.source.balance_cents, 10000)

    def test_service_errors_have_stable_codes(self):
        for error, status, code in (
            (services.BalanceLimitExceeded(), 409, "balance_limit_exceeded"),
            (services.TransferRetryableError(), 503, "temporarily_unavailable"),
            (services.UnauthorizedTransfer(), 403, "permission_denied"),
        ):
            with patch("transactions.views.services.transfer_between_customers", side_effect=error):
                response = self.post_form()
            self.assertEqual(response.status_code, status)
            self.assertEqual(response.context["error"]["code"], code)
            self.assertIn("no-store", response["Cache-Control"])
        self.assert_unchanged()

    def test_unexpected_error_does_not_expose_internal_details(self):
        with patch("transactions.views.services.transfer_between_customers", side_effect=RuntimeError("internal detail")):
            with self.assertLogs("transactions.views", level="ERROR"):
                response = self.post_form()
        self.assertEqual(response.status_code, 500)
        self.assertEqual(response.context["error"]["code"], "internal_error")
        self.assertNotIn("internal detail", response.content.decode())
        self.assert_unchanged()


@override_settings(PASSWORD_HASHERS=["django.contrib.auth.hashers.MD5PasswordHasher"])
class TransferEndpointCommitTests(EndpointFixtures, TransactionTestCase):
    def setUp(self):
        self.create_fixtures()
        self.set_up_client()

    def test_atomic_requests_does_not_wrap_view_and_success_follows_commit(self):
        original = services.transfer_between_customers
        committed = []

        def observe(**arguments):
            # The endpoint owns one block, the service has not entered its own yet.
            self.assertEqual(len(connection.atomic_blocks), 1)
            transaction.on_commit(lambda: committed.append(True))
            return original(**arguments)

        with patch.dict(connection.settings_dict, {"ATOMIC_REQUESTS": True}):
            with patch("transactions.views.services.transfer_between_customers", side_effect=observe):
                response = self.post_form()
        self.assertEqual(response.status_code, 302)
        self.assertEqual(committed, [True])
        self.assertFalse(connection.in_atomic_block)
        self.assertEqual(BankTransaction.objects.count(), 1)

    def test_commit_time_busy_error_is_503_and_rolls_back(self):
        cause = sqlite3.OperationalError("database is locked")
        cause.sqlite_errorcode = sqlite3.SQLITE_BUSY
        error = OperationalError("database is locked")
        error.__cause__ = cause
        with patch.object(connection, "commit", side_effect=error):
            response = self.post_form()
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.context["error"]["code"], "temporarily_unavailable")
        self.assert_unchanged()
