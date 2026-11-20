import re
import pyotp
import qrcode
import base64

from io import BytesIO

from .models import UserProfile
from django.contrib.auth.models import User
from django.shortcuts import redirect, render
from django.http import HttpResponseForbidden
from django.core.exceptions import ValidationError
from django.core.validators import validate_email
from django.db import transaction
from banking.models import BankAccount
from transactions.models import BankTransaction
from django.db.models import Q
import pyotp
import base64
from io import BytesIO
import re
from decimal import Decimal
from django.contrib.auth.decorators import login_required
from django.contrib.auth import authenticate, login, logout
from django.contrib.auth.password_validation import validate_password


# for the dashboard buttons
DASHBOARD_QUICK_ACTIONS = [
    ("bi-plus-circle", "Deposit", "/banking/deposit/"),
    ("bi-dash-circle", "Withdraw", "/banking/withdraw/"),
    ("bi-send", "Transfer", "/banking/transfer/"),
]

RECENT_ACTIVITY_LIMIT = 10


def _mask_email(email):
    # j***@example.com
    local, _, domain = (email or "").partition("@")
    if not local or not domain:
        return "another customer"
    return local[0] + "***@" + domain


def _recent_activity(account):
    # Only transactions where the user's own account is the source or the destination
    if account is None:
        return []
    transactions = (
        BankTransaction.objects
        .filter(Q(source_account=account) | Q(destination_account=account))
        .select_related("source_account__user", "destination_account__user")
        .order_by("-created_at")[:RECENT_ACTIVITY_LIMIT]
    )

    activity = []
    for tx in transactions:
        incoming = tx.destination_account_id == account.pk
        if tx.transaction_type == BankTransaction.Type.ACCOUNT_DEPOSIT:
            description, icon = "Deposit", "bi-plus-circle"
        elif tx.transaction_type == BankTransaction.Type.ACCOUNT_WITHDRAWAL:
            description, icon = "Withdrawal", "bi-dash-circle"
        elif incoming:
            description = "Transfer from " + _mask_email(tx.source_account.user.email)
            icon = "bi-box-arrow-in-down-left"
        else:
            description = "Transfer to " + _mask_email(tx.destination_account.user.email)
            icon = "bi-send"
        activity.append({
            "description": description,
            "icon": icon,
            "incoming": incoming,
            "amount": Decimal(tx.amount_cents) / 100,
            "date": tx.executed_at or tx.created_at,
            "status": tx.status,
            "status_label": tx.get_status_display(),
            "completed": tx.status == BankTransaction.Status.COMPLETED,
        })
    return activity

EMAIL_MAX_LENGTH = User._meta.get_field("email").max_length


def _parse_email(text):
    if not 1 <= len(text) <= EMAIL_MAX_LENGTH:
        return None
    email = User.objects.normalize_email(text)
    try:
        validate_email(email)
    except ValidationError:
        return None
    return email


def register_view(request):
    if request.method == "POST":
        username = request.POST.get("username", "").strip().lower()
        email = request.POST.get("email", "").strip()
        password = request.POST.get("password", "")
        password_confirm = request.POST.get("password_confirm", "")
        form_values = {"username": username, "email": email[:EMAIL_MAX_LENGTH]}
        #validations

        if not username or not email or not password or not password_confirm:
            return render(
                request,
                "accounts/register.html",
                {"error": "All fields are required.", **form_values}
            )
        if len(username) < 3 or len(username) > 10:
            return render(
                request,
                "accounts/register.html",
                {"error": "Username must be between 3 and 10 characters.", **form_values}
            )

        if not re.fullmatch(r"[A-Za-z0-9_]+", username):
            return render(
                request,
                "accounts/register.html",
                {"error": "Username can only contain letters, numbers, and underscores.", **form_values}
            )

        email = _parse_email(email)
        if email is None:
            return render(
                request,
                "accounts/register.html",
                {"error": "Enter a valid email address.", **form_values}
            )
        form_values["email"] = email

        if password != password_confirm:
            return render(
                request,
                "accounts/register.html",
                {"error": "Passwords do not match.", **form_values}
            )

        try:
            temp_user = User(username=username, email=email)
            validate_password(password, user=temp_user)
        except ValidationError as e:
            return render(
                request,
                "accounts/register.html",
                {"error": " ".join(e.messages), **form_values}
            )

        if User.objects.filter(username=username).exists():
            return render(
                request,
                "accounts/register.html",
                {"error": "Username already exists.", "email": email}
            )

        if User.objects.filter(email__iexact=email).exists():
            return render(
                request,
                "accounts/register.html",
                {"error": "This email address is already registered.", "username": username}
            )
        #create the user, profile, and bank account together after validation.
        with transaction.atomic():
            user = User.objects.create_user(
                username=username,
                email=email,
                password=password,
            )
            UserProfile.objects.create(
                user=user,
                role=UserProfile.Role.CUSTOMER,
            )
            BankAccount.objects.create(
                user=user,
                balance_cents=0,
                currency="EUR",
                is_active=True,
            )

        return redirect("/accounts/login/")

    return render(request, "accounts/register.html")


def login_view(request):
    if request.method == "POST":
        username = request.POST.get("username")
        password = request.POST.get("password")

        user = authenticate(
            request,
            username=username,
            password=password
        )

        if user is not None:
            login(request, user)

            # Session expires after 10 minutes
            request.session.set_expiry(600)

            if not user.profile.mfa_enabled:
                request.session["mfa_verified"] = False
                return redirect("/accounts/mfa/setup/")

            request.session["mfa_verified"] = False
            return redirect("/accounts/mfa/verify/")

        return render(
            request,
            "accounts/login.html",
            {
                "error": "Invalid username or password.",
                "username": username,
            }
        )

    return render(request, "accounts/login.html")


def logout_view(request):
    logout(request)
    return redirect("/accounts/login/")

@login_required
def dashboard_view(request):
    profile = request.user.profile

    # MFA is mandatory
    if not request.session.get("mfa_verified"):
        if profile.mfa_enabled:
            return redirect("/accounts/mfa/verify/")
        return redirect("/accounts/mfa/setup/")

    account = getattr(request.user, "bank_account", None)
    balance = Decimal(account.balance_cents) / 100 if account else None

    return render(
        request,
        "accounts/dashboard.html",
        {
            "balance": balance,
            "quick_actions": DASHBOARD_QUICK_ACTIONS,
            "recent_activity": _recent_activity(account),
        }
    )

@login_required
def admin_only_view(request):
    try:
        if request.user.profile.role != UserProfile.Role.ADMIN:
            return HttpResponseForbidden("Access denied.")
    except UserProfile.DoesNotExist:
        return HttpResponseForbidden("Access denied.")

    return render(request, "accounts/admin_only.html")

@login_required
def mfa_setup_view(request):
    profile = request.user.profile

    if not profile.mfa_secret:
        profile.mfa_secret = pyotp.random_base32()
        profile.save()

    totp = pyotp.TOTP(profile.mfa_secret)

    provisioning_uri = totp.provisioning_uri(
        name=request.user.username,
        issuer_name="SecureBank"
    )

    qr = qrcode.make(provisioning_uri)

    buffer = BytesIO()
    qr.save(buffer, format="PNG")

    qr_code = base64.b64encode(
        buffer.getvalue()
    ).decode()

    error = None

    if request.method == "POST":
        code = request.POST.get("code")

        if totp.verify(code, valid_window=1):
            profile.mfa_enabled = True
            profile.save()

            request.session["mfa_verified"] = True

            return redirect("/accounts/dashboard/")

        error = "Invalid MFA code."

    return render(
        request,
        "accounts/mfa_setup.html",
        {
            "qr_code": qr_code,
            "error": error,
        }
    )
@login_required
def mfa_verify_view(request):
    profile = request.user.profile

    if request.method == "POST":
        code = request.POST.get("code")

        totp = pyotp.TOTP(profile.mfa_secret)

        if totp.verify(code, valid_window=1):
            request.session["mfa_verified"] = True
            return redirect("/accounts/dashboard/")

        return render(
            request,
            "accounts/mfa_verify.html",
            {"error": "Invalid MFA code."}
        )

    return render(request, "accounts/mfa_verify.html")     
