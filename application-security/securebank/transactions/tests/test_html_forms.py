
import uuid
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import Client, TestCase, override_settings
from django.urls import reverse

from accounts.models import UserProfile
from banking.models import BankAccount
from .. import forms, services
from ..models import BankTransaction
from .test_views import EndpointFixtures


@override_settings(PASSWORD_HASHERS=["django.contrib.auth.hashers.MD5PasswordHasher"])
class BankingHTMLTests(EndpointFixtures, TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.create_fixtures()

    def setUp(self):
        self.set_up_client()

    def endpoints(self):
        return (
            ("transfer", forms.TransferForm, "transfer_between_customers"),
            ("deposit", forms.DepositForm, "deposit_to_own_account"),
            ("withdrawal", forms.WithdrawalForm, "withdraw_from_own_account"),
        )

    def payload_for(self, endpoint, *, amount="0.29", key=None):
        data = {"amount": amount, "idempotency_key": key or str(uuid.uuid4())}
        if endpoint == "transfer":
            data["recipient_email"] = "Recipient@example.com"
        return data

    def post_to(self, endpoint, data):
        return self.client.post(reverse("transactions:" + endpoint), {
            **data, "csrfmiddlewaretoken": self.client.cookies["csrftoken"].value,
        })

    def assert_bound_data(self, response, data):
        self.assertTrue(response.context["form"].is_bound)
        for field, value in data.items():
            self.assertEqual(response.context["form"][field].value(), value)
        self.assertIn("no-store", response["Cache-Control"])

    def test_get_renders_form_csrf_and_explicit_new_operation(self):
        for endpoint, form_class, _ in self.endpoints():
            with self.subTest(endpoint=endpoint):
                url = reverse("transactions:" + endpoint)
                response = self.client.get(url)
                self.assertEqual(response.status_code, 200)
                self.assertTemplateUsed(response, "accounts/base.html")
                self.assertTemplateUsed(response, "transactions/operation_form.html")
                self.assertIsInstance(response.context["form"], form_class)
                self.assertContains(response, 'method="post"')
                self.assertContains(response, 'name="csrfmiddlewaretoken"')
                self.assertContains(response, 'type="hidden" name="idempotency_key"')
                self.assertContains(response, 'href="' + url + '" class="btn btn-outline-secondary mt-3">New operation')
                key = response.context["form"]["idempotency_key"].value()
                self.assertEqual(uuid.UUID(key).version, 4)
                fresh = self.client.get(url)
                self.assertNotEqual(key, fresh.context["form"]["idempotency_key"].value())
                self.assertIn("no-store", response["Cache-Control"])
        self.assert_unchanged()

    def test_rendered_key_can_be_submitted_and_refresh_is_safe(self):
        for endpoint, _, _ in self.endpoints():
            url = reverse("transactions:" + endpoint)
            page = self.client.get(url)
            data = self.payload_for(endpoint, key=str(page.context["form"]["idempotency_key"].value()))
            response = self.post_to(endpoint, data)
            self.assertRedirects(response, reverse("dashboard"), fetch_redirect_response=False)
            operation = BankTransaction.objects.get(idempotency_key=data["idempotency_key"])
            self.assertEqual(operation.amount_cents, 29)
            balances = list(BankAccount.objects.order_by("pk").values_list("balance_cents", flat=True))
            count = BankTransaction.objects.count()
            for _ in range(2):
                self.assertEqual(self.client.get(response.url).status_code, 200)
            self.assertEqual(BankTransaction.objects.count(), count)
            self.assertEqual(list(BankAccount.objects.order_by("pk").values_list("balance_cents", flat=True)), balances)

    def test_invalid_amounts_and_keys_keep_original_data_and_have_visible_errors(self):
        for endpoint, _, _ in self.endpoints():
            for amount in ("0", "-0.01", "0.001", "1.001", "10000.01", "NaN", "Infinity", "invalid", ""):
                with self.subTest(endpoint=endpoint, amount=amount):
                    data = self.payload_for(endpoint, amount=amount)
                    response = self.post_to(endpoint, data)
                    self.assertEqual(response.status_code, 400)
                    self.assert_bound_data(response, data)
                    self.assertTrue(response.context["form"].errors["amount"])
                    self.assertContains(response, 'role="alert"', status_code=400)
            data = self.payload_for(endpoint, key="invalid")
            response = self.post_to(endpoint, data)
            self.assertEqual(response.status_code, 400)
            self.assert_bound_data(response, data)
            self.assertContains(response, "Operation key:", status_code=400)
        self.assert_unchanged()

    def test_retryable_errors_keep_data_then_retry_executes_once(self):
        for endpoint, _, service_name in self.endpoints():
            data = self.payload_for(endpoint)
            with patch("transactions.views.services." + service_name, side_effect=services.TransferRetryableError()):
                response = self.post_to(endpoint, data)
            self.assertEqual(response.status_code, 503)
            self.assert_bound_data(response, data)
            count = BankTransaction.objects.count()
            self.assertEqual(self.post_to(endpoint, data).status_code, 302)
            self.assertEqual(self.post_to(endpoint, data).status_code, 302)
            self.assertEqual(BankTransaction.objects.count(), count + 1)

    def test_uncertain_response_after_commit_keeps_key_and_retry_does_not_duplicate(self):
        for endpoint, _, _ in self.endpoints():
            data = self.payload_for(endpoint)
            with patch("transactions.views._operation_success", side_effect=RuntimeError("internal detail")):
                with self.assertLogs("transactions.views", level="ERROR"):
                    response = self.post_to(endpoint, data)
            self.assertEqual(response.status_code, 500)
            self.assert_bound_data(response, data)
            self.assertNotContains(response, "internal detail", status_code=500)
            operation = BankTransaction.objects.get(idempotency_key=data["idempotency_key"])
            balances = list(BankAccount.objects.order_by("pk").values_list("balance_cents", flat=True))
            count = BankTransaction.objects.count()
            self.assertEqual(self.post_to(endpoint, data).status_code, 302)
            self.assertEqual(BankTransaction.objects.count(), count)
            self.assertEqual(BankTransaction.objects.get(idempotency_key=data["idempotency_key"]).pk, operation.pk)
            self.assertEqual(list(BankAccount.objects.order_by("pk").values_list("balance_cents", flat=True)), balances)

    def test_conflicts_retain_submitted_key_and_new_operation_can_execute(self):
        for endpoint, _, _ in self.endpoints():
            data = self.payload_for(endpoint)
            self.assertEqual(self.post_to(endpoint, data).status_code, 302)
            changed = {**data, "amount": "0.30"}
            response = self.post_to(endpoint, changed)
            self.assertEqual(response.status_code, 409)
            self.assert_bound_data(response, changed)
            count = BankTransaction.objects.count()
            fresh = self.client.get(reverse("transactions:" + endpoint))
            changed["idempotency_key"] = str(fresh.context["form"]["idempotency_key"].value())
            self.assertEqual(self.post_to(endpoint, changed).status_code, 302)
            self.assertEqual(BankTransaction.objects.count(), count + 1)

    def test_get_rejects_anonymous_expired_and_inactive_sessions(self):
        anonymous = Client(enforce_csrf_checks=True)
        for endpoint, _, _ in self.endpoints():
            response = anonymous.get(reverse("transactions:" + endpoint))
            self.assertEqual(response.status_code, 401)
            self.assertIsNone(response.context["form"])
            self.assertIn("no-store", response["Cache-Control"])
        session = self.client.session
        session.set_expiry(-1)
        session.save()
        for endpoint, _, _ in self.endpoints():
            self.assertEqual(self.client.get(reverse("transactions:" + endpoint)).status_code, 401)
        self.authenticate(self.client, self.sender)
        get_user_model().objects.filter(pk=self.sender.pk).update(is_active=False)
        for endpoint, _, _ in self.endpoints():
            self.assertEqual(self.client.get(reverse("transactions:" + endpoint)).status_code, 401)
        self.assert_unchanged()

    def test_get_requires_customer_profile_and_exact_mfa(self):
        for value in (False, None, 1, "true"):
            session = self.client.session
            session["mfa_verified"] = value
            session.save()
            for endpoint, _, _ in self.endpoints():
                response = self.client.get(reverse("transactions:" + endpoint))
                self.assertEqual(response.status_code, 403)
                self.assertIsNone(response.context["form"])
                self.assertIn("no-store", response["Cache-Control"])
        session = self.client.session
        session["mfa_verified"] = True
        session.save()
        for changes in ({"mfa_enabled": False}, {"mfa_enabled": True, "role": "ADMIN"}):
            UserProfile.objects.filter(user=self.sender).update(**changes)
            for endpoint, _, _ in self.endpoints():
                self.assertEqual(self.client.get(reverse("transactions:" + endpoint)).status_code, 403)
        UserProfile.objects.filter(user=self.sender).delete()
        for endpoint, _, _ in self.endpoints():
            self.assertEqual(self.client.get(reverse("transactions:" + endpoint)).status_code, 403)
        self.assert_unchanged()

    def test_dashboard_links_to_all_three_operations(self):
        response = self.client.get(reverse("dashboard"))
        for endpoint, _, _ in self.endpoints():
            self.assertContains(response, 'href="' + reverse("banking:" + endpoint) + '"')
