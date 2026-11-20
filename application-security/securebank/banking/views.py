import logging
import re
import uuid
from decimal import Decimal

from django.contrib import messages
from django.contrib.auth import get_user_model
from django.contrib.auth.decorators import login_required
from django.core.exceptions import ValidationError
from django.core.validators import validate_email
from django.db import OperationalError, transaction
from django.shortcuts import redirect, render
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_http_methods

from accounts.models import UserProfile
from transactions import services
from transactions.models import BankTransaction
from transactions.services import MAX_OPERATION_CENTS
from transactions.views import RecipientUnavailable, _recipient_account


logger = logging.getLogger(__name__)

# "12", "12.5" or "12,50": at most 7 whole digits and 2 decimals, parsed without floats
AMOUNT_RE = re.compile(r"^(\d{1,7})(?:[.,](\d{1,2}))?$")
MAX_AMOUNT_LENGTH = 12

OPERATIONS = {
    "deposit": {
        "title": "Deposit",
        "icon": "bi-plus-circle",
        "description": "Add money to your account.",
        "submit_label": "Deposit",
        "url_name": "banking:deposit",
    },
    "withdrawal": {
        "title": "Withdraw",
        "icon": "bi-dash-circle",
        "description": "Take money out of your account.",
        "submit_label": "Withdraw",
        "url_name": "banking:withdrawal",
    },
    "transfer": {
        "title": "Transfer",
        "icon": "bi-send",
        "description": "Send money to another SecureBank customer by email.",
        "submit_label": "Review transfer",
        "url_name": "banking:transfer",
    },
}

# Error messages shown to the user. They never reveal whether a recipient email exists.
INSUFFICIENT_FUNDS = "Your balance is too low for this amount."
ERRORS = {
    services.InvalidTransfer: "The operation could not be completed. Check the amount and recipient.",
    services.UnauthorizedTransfer: "You are not allowed to perform this operation.",
    services.InsufficientFunds: INSUFFICIENT_FUNDS,
    services.BalanceLimitExceeded: "This amount would exceed the account balance limit.",
    services.IdempotencyConflict: "This request clashed with an earlier one. Please submit it again.",
    services.TransferNotExecutable: "This operation cannot be completed. Please start again.",
    services.TransferRetryableError: "The bank is busy right now. Submit again; it will not be executed twice.",
}
RECIPIENT_UNAVAILABLE = "The money cannot be sent to this recipient. Check the email address."
GENERIC_ERROR = "The operation could not be completed. Please try again later."


def parse_amount_cents(text):
    text = (text or "").strip()
    if len(text) > MAX_AMOUNT_LENGTH:
        return None
    match = AMOUNT_RE.match(text)
    if not match:
        return None
    cents = int(match.group(1)) * 100 + int((match.group(2) or "0").ljust(2, "0"))
    return cents if 1 <= cents <= MAX_OPERATION_CENTS else None


def _parse_recipient_email(text):
    User = get_user_model()
    email = (text or "").strip()
    if not 1 <= len(email) <= User._meta.get_field("email").max_length:
        return None
    email = User._default_manager.normalize_email(email)
    try:
        validate_email(email)
    except ValidationError:
        return None
    return email


def _parse_key(text):
    try:
        return uuid.UUID(str(text))
    except (ValueError, TypeError):
        return uuid.uuid4()


def _format_euro(cents):
    return f"€ {Decimal(cents) / 100:,.2f}"


def _unavailable_reason(user, account):
    profile = getattr(user, "profile", None)
    if profile is None or profile.role != UserProfile.Role.CUSTOMER:
        return "Only customer accounts can make deposits, withdrawals and transfers."
    if not profile.mfa_enabled:
        return "Two-factor authentication must be enabled before you can move money."
    if account is None or not account.is_active:
        return "You do not have an active bank account."
    return None


def _execute(request, operation, amount_cents, key, email):
    try:
        with transaction.atomic(durable=True):
            if operation == "deposit":
                result = services.deposit_to_own_account(
                    actor=request.user, amount_cents=amount_cents, idempotency_key=key,
                )
            elif operation == "withdrawal":
                result = services.withdraw_from_own_account(
                    actor=request.user, amount_cents=amount_cents, idempotency_key=key,
                )
            else:
                recipient = _recipient_account(email, request.user.pk)
                result = services.transfer_between_customers(
                    actor=request.user, recipient_account_id=recipient.pk,
                    amount_cents=amount_cents, idempotency_key=key,
                )
        # Interpret terminal results only after the durable commit, preserving rejections.
        if result.status == BankTransaction.Status.REJECTED:
            messages_by_code = {
                BankTransaction.RejectionCode.INSUFFICIENT_FUNDS: INSUFFICIENT_FUNDS,
                BankTransaction.RejectionCode.BALANCE_LIMIT_EXCEEDED: ERRORS[services.BalanceLimitExceeded],
            }
            return messages_by_code.get(result.rejection_code, f"This {operation} was rejected.")
        if result.status != BankTransaction.Status.COMPLETED:
            raise services.TransferNotExecutable("The operation is not terminal.")
    except RecipientUnavailable:
        return RECIPIENT_UNAVAILABLE
    except services.TransferError as error:
        return ERRORS.get(type(error), GENERIC_ERROR)
    except OperationalError:
        logger.exception("Banking form database error")
        return ERRORS[services.TransferRetryableError]
    except Exception:
        logger.exception("Banking form unexpected error")
        return GENERIC_ERROR
    return None


def _operation_page(request, operation):
    # Logged in is not enough until the MFA code is verified
    if request.session.get("mfa_verified") is not True:
        return redirect("/accounts/mfa/verify/")

    config = OPERATIONS[operation]
    account = getattr(request.user, "bank_account", None)
    unavailable = _unavailable_reason(request.user, account)

    context = {
        **config,
        "operation": operation,
        "unavailable": unavailable,
        # Only the logged-in user's own balance is ever shown
        "balance": Decimal(account.balance_cents) / 100 if account else Decimal(0),
        "max_amount": Decimal(MAX_OPERATION_CENTS) / 100,
        # One key per filled-in form: a double submit or retry reuses it, so money moves at most once
        "idempotency_key": uuid.uuid4(),
        "amount": "",
        "recipient_email": "",
        "confirming": False,
        "error": None,
    }

    if request.method == "GET":
        return render(request, "banking/operation.html", context)

    if unavailable:
        return render(request, "banking/operation.html", context, status=403)

    amount_text = request.POST.get("amount", "")
    email_text = request.POST.get("recipient_email", "")
    key = _parse_key(request.POST.get("idempotency_key"))
    context.update(amount=amount_text.strip()[:MAX_AMOUNT_LENGTH], idempotency_key=key)

    email = None
    if operation == "transfer":
        email = _parse_recipient_email(email_text)
        context["recipient_email"] = email_text.strip()[:254]
        if email is None:
            context["error"] = "Enter a valid recipient email address."
            return render(request, "banking/operation.html", context, status=400)

    amount_cents = parse_amount_cents(amount_text)
    if amount_cents is None:
        context["error"] = (
            f"Enter an amount between € 0.01 and {_format_euro(MAX_OPERATION_CENTS)}, "
            "with at most two decimals."
        )
        return render(request, "banking/operation.html", context, status=400)

    # A transfer is shown for review first; only the second POST with confirm=yes moves money.
    # The balance is checked again atomically by the services layer when it executes.
    if operation == "transfer" and request.POST.get("confirm") != "yes":
        if amount_cents > account.balance_cents:
            context["error"] = INSUFFICIENT_FUNDS
            return render(request, "banking/operation.html", context, status=400)
        context.update(
            confirming=True,
            recipient_email=email,
            amount_display=_format_euro(amount_cents),
        )
        return render(request, "banking/operation.html", context)

    error = _execute(request, operation, amount_cents, key, email)
    if error:
        if error == ERRORS[services.IdempotencyConflict]:
            context["idempotency_key"] = uuid.uuid4()
        context["error"] = error
        return render(request, "banking/operation.html", context, status=400)

    done = {
        "deposit": f"Deposited {_format_euro(amount_cents)}.",
        "withdrawal": f"Withdrew {_format_euro(amount_cents)}.",
        "transfer": f"Sent {_format_euro(amount_cents)} to {email}.",
    }[operation]
    messages.success(request, done)
    # Post/Redirect/Get: refreshing the dashboard can never resubmit the form
    return redirect("/accounts/dashboard/")


@require_http_methods(["GET", "POST"])
@transaction.non_atomic_requests
@never_cache
@login_required
def deposit_page(request):
    return _operation_page(request, "deposit")


@require_http_methods(["GET", "POST"])
@transaction.non_atomic_requests
@never_cache
@login_required
def withdrawal_page(request):
    return _operation_page(request, "withdrawal")


@require_http_methods(["GET", "POST"])
@transaction.non_atomic_requests
@never_cache
@login_required
def transfer_page(request):
    return _operation_page(request, "transfer")
