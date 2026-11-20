import uuid
from unittest.mock import patch

import pyotp
from django.contrib.auth import get_user_model
from django.contrib.messages import get_messages
from django.db import IntegrityError, transaction
from django.db.models.deletion import ProtectedError
from django.test import Client, TestCase, override_settings
from django.urls import reverse

from accounts.models import UserProfile
from transactions import services
from transactions.models import BankTransaction

from .models import BankAccount

class BankAccountTests(TestCase):
    #is called before each test method
    def setUp(self):
        self.user = get_user_model().objects.create_user(username="bank_client")

    #we test that when we create a new account, the default values are set correctly
    def test_new_account_defaults(self):
        account = BankAccount.objects.create(user=self.user)
        account.refresh_from_db()

        self.assertEqual(account.balance_cents, 0)
        self.assertEqual(account.currency, "EUR")
        self.assertTrue(account.is_active)
        self.assertIsNotNone(account.created_at)
        self.assertEqual(self.user.bank_account, account)

    #we test that a user cannot have two accounts, and that the database enforces this constraint
    def test_user_cannot_have_two_accounts(self):
        BankAccount.objects.create(user=self.user)
        #we expect an IntegrityError
        with self.assertRaises(IntegrityError):
            #creates a point for rollback in case of error, so that the database is not left in an inconsistent state
            with transaction.atomic():
                BankAccount.objects.create(user=self.user)

        self.assertEqual(BankAccount.objects.filter(user=self.user).count(), 1)

    def test_database_rejects_negative_balance(self):
        account = BankAccount.objects.create(user=self.user)

        with self.assertRaises(IntegrityError):
            with transaction.atomic():
                BankAccount.objects.filter(pk=account.pk).update(balance_cents=-1)

        account.refresh_from_db()
        self.assertEqual(account.balance_cents, 0)

    def test_deleting_account_owner_is_protected(self):
        account = BankAccount.objects.create(user=self.user)

        with self.assertRaises(ProtectedError):
            self.user.delete()

        self.assertTrue(get_user_model().objects.filter(pk=self.user.pk).exists())
        self.assertTrue(BankAccount.objects.filter(pk=account.pk).exists())

    def test_database_rejects_currency_other_than_eur(self):
        account = BankAccount.objects.create(user=self.user)

        with self.assertRaises(IntegrityError):
            with transaction.atomic():
                BankAccount.objects.filter(pk=account.pk).update(currency="USD")

        account.refresh_from_db()
        self.assertEqual(account.currency, "EUR")


@override_settings(PASSWORD_HASHERS=["django.contrib.auth.hashers.MD5PasswordHasher"])
class BankingOperationFeedbackTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.password = uuid.uuid4().hex
        cls.user = get_user_model().objects.create_user(
            username="feedback_customer", password=cls.password,
        )
        UserProfile.objects.create(
            user=cls.user, mfa_enabled=True, mfa_secret=pyotp.random_base32(),
        )
        cls.account = BankAccount.objects.create(user=cls.user, balance_cents=100)
        recipient = get_user_model().objects.create_user(
            username="feedback_recipient", email="recipient@example.com",
        )
        UserProfile.objects.create(user=recipient)
        cls.recipient_account = BankAccount.objects.create(user=recipient)

    def setUp(self):
        self.client = Client(enforce_csrf_checks=True)
        self.client.get(reverse("login"))
        response = self.client.post(reverse("login"), {
            "username": self.user.username,
            "password": self.password,
            "csrfmiddlewaretoken": self.client.cookies["csrftoken"].value,
        })
        self.assertEqual(response.status_code, 302)
        response = self.client.post(reverse("mfa_verify"), {
            "code": pyotp.TOTP(self.user.profile.mfa_secret).now(),
            "csrfmiddlewaretoken": self.client.cookies["csrftoken"].value,
        })
        self.assertEqual(response.status_code, 302)
        self.assertIs(self.client.session["mfa_verified"], True)
        dashboard = self.client.get(reverse("dashboard"))
        self.assertContains(dashboard, 'href="/banking/withdraw/"')

    def post_operation(self, operation, amount, key):
        data = {
            "amount": amount,
            "idempotency_key": str(key),
            "csrfmiddlewaretoken": self.client.cookies["csrftoken"].value,
        }
        if operation == "transfer":
            data.update(recipient_email="recipient@example.com", confirm="yes")
        return self.client.post(reverse("banking:" + operation), data)

    def test_rejected_withdrawal_shows_error_and_replays_without_success(self):
        key = uuid.uuid4()
        for _ in range(2):
            response = self.post_operation("withdrawal", "2.00", key)
            self.assertContains(response, "Your balance is too low for this amount.", status_code=400)
            self.assertNotContains(response, "Withdrew", status_code=400)
            self.assertEqual(list(get_messages(response.wsgi_request)), [])
            self.assertEqual(response.context["idempotency_key"], key)
            self.account.refresh_from_db()
            self.assertEqual(self.account.balance_cents, 100)
            operation = BankTransaction.objects.get()
            self.assertEqual(operation.status, BankTransaction.Status.REJECTED)
            self.assertEqual(operation.rejection_code, BankTransaction.RejectionCode.INSUFFICIENT_FUNDS)
            self.assertEqual(operation.amount_cents, 200)
            self.assertEqual(operation.idempotency_key, key)

    def test_completed_withdrawal_shows_success_and_replays_without_another_debit(self):
        key = uuid.uuid4()
        for _ in range(2):
            response = self.post_operation("withdrawal", "0.50", key)
            self.assertRedirects(response, reverse("dashboard"), fetch_redirect_response=False)
            self.assertEqual([str(message) for message in get_messages(response.wsgi_request)], ["Withdrew € 0.50."])
            self.assertContains(self.client.get(reverse("dashboard")), "Withdrew € 0.50.")
            self.account.refresh_from_db()
            self.assertEqual(self.account.balance_cents, 50)
            operation = BankTransaction.objects.get()
            self.assertEqual(operation.status, BankTransaction.Status.COMPLETED)
            self.assertEqual(operation.amount_cents, 50)
            self.assertEqual(operation.idempotency_key, key)

    def test_deposit_and_transfer_rejections_show_the_service_reason(self):
        cases = (
            ("deposit", services.MAX_BALANCE_CENTS, "1.00", "This amount would exceed the account balance limit."),
            ("transfer", 100, "2.00", "Your balance is too low for this amount."),
        )
        for operation, balance, amount, message in cases:
            with self.subTest(operation=operation):
                BankAccount.objects.filter(pk=self.account.pk).update(balance_cents=balance)
                key = uuid.uuid4()
                response = self.post_operation(operation, amount, key)
                self.assertContains(response, message, status_code=400)
                self.assertEqual(list(get_messages(response.wsgi_request)), [])
                self.assertEqual(BankTransaction.objects.get(idempotency_key=key).status, BankTransaction.Status.REJECTED)
                self.account.refresh_from_db()
                self.recipient_account.refresh_from_db()
                self.assertEqual(self.account.balance_cents, balance)
                self.assertEqual(self.recipient_account.balance_cents, 0)

    def test_unexpected_service_states_never_announce_success(self):
        for operation, service_name in (
            ("deposit", "deposit_to_own_account"),
            ("withdrawal", "withdraw_from_own_account"),
            ("transfer", "transfer_between_customers"),
        ):
            with self.subTest(operation=operation):
                result = BankTransaction(status=BankTransaction.Status.PENDING_APPROVAL)
                with patch("banking.views.services." + service_name, return_value=result):
                    response = self.post_operation(operation, "0.50", uuid.uuid4())
                self.assertContains(response, "This operation cannot be completed. Please start again.", status_code=400)
                self.assertEqual(list(get_messages(response.wsgi_request)), [])
        self.account.refresh_from_db()
        self.assertEqual(self.account.balance_cents, 100)
        self.assertFalse(BankTransaction.objects.exists())

    def test_rejection_without_a_known_reason_uses_an_operation_specific_message(self):
        for operation, service_name in (
            ("deposit", "deposit_to_own_account"),
            ("withdrawal", "withdraw_from_own_account"),
            ("transfer", "transfer_between_customers"),
        ):
            with self.subTest(operation=operation):
                result = BankTransaction(status=BankTransaction.Status.REJECTED)
                with patch("banking.views.services." + service_name, return_value=result):
                    response = self.post_operation(operation, "0.50", uuid.uuid4())
                self.assertContains(response, f"This {operation} was rejected.", status_code=400)
                self.assertEqual(list(get_messages(response.wsgi_request)), [])
