import uuid
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.db import IntegrityError
from django.test import Client, TestCase
from django.urls import reverse

from banking.models import BankAccount

from .models import UserProfile


class RegistrationTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.existing_user = get_user_model().objects.create_user(
            username="existing", email="existing@example.com"
        )
        UserProfile.objects.create(user=cls.existing_user)
        cls.existing_account = BankAccount.objects.create(
            user=cls.existing_user, balance_cents=12345
        )

    def setUp(self):
        self.client = Client(enforce_csrf_checks=True)
        self.url = reverse("register")
        self.client.get(self.url)
        self.password = "Dev!7a" + uuid.uuid4().hex
        self.payload = {
            "username": "newclient",
            "email": "newclient@example.com",
            "password": self.password,
            "password_confirm": self.password,
        }
        self.initial_counts = self.counts()

    def counts(self):
        return (
            get_user_model().objects.count(),
            UserProfile.objects.count(),
            BankAccount.objects.count(),
        )

    def register(self, payload=None, *, csrf=True):
        headers = {}
        if csrf:
            headers["HTTP_X_CSRFTOKEN"] = self.client.cookies["csrftoken"].value
        return self.client.post(
            self.url, self.payload if payload is None else payload, **headers
        )

    def assert_existing_account_unchanged(self):
        self.existing_account.refresh_from_db()
        self.assertEqual(self.existing_account.balance_cents, 12345)
        self.assertEqual(self.existing_account.currency, "EUR")
        self.assertTrue(self.existing_account.is_active)

    def test_valid_registration_creates_user_profile_and_account(self):
        response = self.register({**self.payload, "username": " NewClient "})
        self.assertRedirects(response, reverse("login"), fetch_redirect_response=False)
        user = get_user_model().objects.get(username="newclient")
        self.assertEqual(user.email, "newclient@example.com")
        self.assertNotEqual(user.password, self.password)
        self.assertTrue(user.check_password(self.password))
        self.assertEqual(user.profile.role, UserProfile.Role.CUSTOMER)
        self.assertFalse(user.profile.mfa_enabled)
        self.assertEqual(BankAccount.objects.filter(user=user).count(), 1)
        account = user.bank_account
        self.assertEqual(account.balance_cents, 0)
        self.assertEqual(account.currency, "EUR")
        self.assertTrue(account.is_active)
        self.assertEqual(self.counts(), tuple(count + 1 for count in self.initial_counts))
        self.assertNotIn("_auth_user_id", self.client.session)
        self.assert_existing_account_unchanged()

    def test_invalid_registration_creates_nothing(self):
        invalid_changes = [
            {"username": ""},
            {"password": ""},
            {"password_confirm": ""},
            {"username": "ab"},
            {"username": "a" * 11},
            {"username": "bad-name"},
            {"email": ""},
            {"email": "not-an-email"},
            {"email": "a@b@example.com"},
            {"email": "x" * 250 + "@example.com"},
            {"password_confirm": "different"},
            {"password": "weak", "password_confirm": "weak"},
        ]
        for changes in invalid_changes:
            with self.subTest(fields=tuple(changes)):
                response = self.register({**self.payload, **changes})
                self.assertEqual(response.status_code, 200)
                self.assertTrue(response.context["error"])
                self.assertEqual(self.counts(), self.initial_counts)
        self.assert_existing_account_unchanged()

    def test_duplicate_username_creates_nothing(self):
        response = self.register({**self.payload, "username": " EXISTING "})
        self.assertContains(response, "Username already exists.")
        self.assertEqual(self.counts(), self.initial_counts)
        self.assert_existing_account_unchanged()

    def test_email_domain_is_normalized(self):
        response = self.register({**self.payload, "email": "  NewClient@EXAMPLE.COM "})
        self.assertEqual(response.status_code, 302)
        user = get_user_model().objects.get(username="newclient")
        self.assertEqual(user.email, "NewClient@example.com")

    def test_duplicate_email_creates_nothing(self):
        response = self.register({**self.payload, "email": "EXISTING@Example.com"})
        self.assertContains(response, "This email address is already registered.")
        self.assertEqual(self.counts(), self.initial_counts)
        self.assert_existing_account_unchanged()

    def test_email_is_escaped_when_echoed_back(self):
        response = self.register({**self.payload, "email": '"><script>alert(1)</script>'})
        self.assertEqual(response.status_code, 200)
        self.assertNotContains(response, "<script>alert(1)</script>")
        self.assertEqual(self.counts(), self.initial_counts)

    def test_injected_privileges_and_account_values_are_ignored(self):
        response = self.register({
            **self.payload,
            "role": "ADMIN",
            "is_staff": "true",
            "is_superuser": "true",
            "is_active": "false",
            "user_permissions": "1",
            "groups": "1",
            "balance_cents": "999999",
            "currency": "USD",
            "mfa_enabled": "true",
        })
        self.assertEqual(response.status_code, 302)
        user = get_user_model().objects.get(username=self.payload["username"])
        self.assertTrue(user.is_active)
        self.assertFalse(user.is_staff)
        self.assertFalse(user.is_superuser)
        self.assertFalse(user.user_permissions.exists())
        self.assertFalse(user.groups.exists())
        self.assertEqual(user.profile.role, UserProfile.Role.CUSTOMER)
        self.assertFalse(user.profile.mfa_enabled)
        self.assertEqual(user.bank_account.balance_cents, 0)
        self.assertEqual(user.bank_account.currency, "EUR")
        self.assertTrue(user.bank_account.is_active)
        self.assertEqual(BankAccount.objects.filter(user=user).count(), 1)
        self.assert_existing_account_unchanged()

    def test_profile_creation_failure_rolls_back_user(self):
        def fail_profile(**kwargs):
            self.assertTrue(get_user_model().objects.filter(pk=kwargs["user"].pk).exists())
            raise IntegrityError("Injected profile creation failure")

        with patch("accounts.views.UserProfile.objects.create", side_effect=fail_profile):
            with self.assertRaises(IntegrityError):
                self.register()
        self.assertEqual(self.counts(), self.initial_counts)
        self.assertFalse(get_user_model().objects.filter(username=self.payload["username"]).exists())
        self.assert_existing_account_unchanged()

    def test_account_creation_failure_rolls_back_user_and_profile(self):
        create_account = BankAccount.objects.create

        def fail_account(**kwargs):
            user = kwargs["user"]
            self.assertTrue(get_user_model().objects.filter(pk=user.pk).exists())
            self.assertTrue(UserProfile.objects.filter(user=user).exists())
            # Trigger a real database constraint failure after user/profile creation.
            return create_account(**{**kwargs, "balance_cents": -1})

        with patch("accounts.views.BankAccount.objects.create", side_effect=fail_account):
            with self.assertRaises(IntegrityError):
                self.register()
        self.assertEqual(self.counts(), self.initial_counts)
        self.assertFalse(get_user_model().objects.filter(username=self.payload["username"]).exists())
        self.assert_existing_account_unchanged()

    def test_missing_or_invalid_csrf_creates_nothing(self):
        self.assertEqual(self.register(csrf=False).status_code, 403)
        response = self.client.post(self.url, self.payload, HTTP_X_CSRFTOKEN="invalid")
        self.assertEqual(response.status_code, 403)
        self.assertEqual(self.counts(), self.initial_counts)
        self.assert_existing_account_unchanged()

    def test_other_creation_paths_do_not_create_profiles_or_accounts(self):
        User = get_user_model()
        regular = User.objects.create_user(username="otheruser", password=self.password)
        admin = User.objects.create_superuser(
            username="devadmin", email="admin@example.com", password=self.password
        )
        for user in (regular, admin):
            self.assertFalse(UserProfile.objects.filter(user=user).exists())
            self.assertFalse(BankAccount.objects.filter(user=user).exists())
        self.assertEqual(UserProfile.objects.count(), self.initial_counts[1])
        self.assertEqual(BankAccount.objects.count(), self.initial_counts[2])

    def test_registration_does_not_backfill_existing_users(self):
        old_user = get_user_model().objects.create_user(username="oldclient")
        self.assertEqual(self.register().status_code, 302)
        self.assertFalse(BankAccount.objects.filter(user=old_user).exists())
        self.assert_existing_account_unchanged()
