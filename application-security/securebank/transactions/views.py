
import logging
import sqlite3
import uuid

from django.contrib import messages
from django.contrib.auth import get_user_model
from django.core.exceptions import RequestDataTooBig
from django.db import OperationalError, connection, transaction
from django.shortcuts import redirect, render
from django.views.decorators.cache import never_cache

from accounts.models import UserProfile
from banking.models import BankAccount

from . import forms, services
from .models import BankTransaction

logger = logging.getLogger(__name__)


class RecipientUnavailable(Exception):
    pass

#searches for recipient account by mail
def _recipient_account(email, actor_id):
    User = get_user_model()
    matches = []
    local_part = email.rsplit("@", 1)[0]
    candidates = User._default_manager.filter(email__startswith=local_part + "@")
    for user in candidates.only("pk", "email", "is_active").iterator():
        if User._default_manager.normalize_email(user.email) == email:
            matches.append(user)
            if len(matches) > 1:
                raise RecipientUnavailable
    if len(matches) != 1 or not matches[0].is_active or matches[0].pk == actor_id:
        raise RecipientUnavailable
    account = BankAccount.objects.filter(
        user_id=matches[0].pk,
        user__profile__role=UserProfile.Role.CUSTOMER,
        is_active=True,
        currency="EUR",
    ).first()
    if account is None:
        raise RecipientUnavailable
    return account

#returns one HTML form of the banking operatins, with a title and an error message if any
def _render(request, form, title, *, error=None, status=200):
    return render(request, "transactions/operation_form.html", {
        "form": form, "title": title, "error": error,
    }, status=status)

#returns an error message in the HTML form of the banking operations
def _error(request, form, title, code, message, status):
    if form is not None and form.is_bound:
        form.add_error(None, message)
    return _render(request, form, title,
                   error={"code": code, "message": message}, status=status)

# checks if the request has the necessary permissions to access the requested resource, if all ok returns none
def _check_request_access(request):
    if not request.user.is_authenticated or not request.user.is_active:
        return "authentication_required", "A valid session is required. Please log in again.", 401
    try:
        profile = request.user.profile
    except UserProfile.DoesNotExist:
        return "permission_denied", "You are not authorized to perform this operation.", 403
    if profile.role != UserProfile.Role.CUSTOMER:
        return "permission_denied", "You are not authorized to perform this operation.", 403
    if not profile.mfa_enabled or request.session.get("mfa_verified") is not True:
        return "mfa_required", "Complete MFA verification before continuing.", 403
    return None

#called after a succesful operation
def _operation_success(request, result):
    messages.success(request, "Operation completed successfully.")
    return redirect("dashboard")


def _operation_rejected(request, form, title, result):
    code = result.rejection_code
    messages_by_code = {
        BankTransaction.RejectionCode.INSUFFICIENT_FUNDS: "Insufficient funds.",
        BankTransaction.RejectionCode.BALANCE_LIMIT_EXCEEDED: "The operation exceeds the balance limit.",
    }
    message = messages_by_code.get(code)
    if message is None:
        code, message = "operation_rejected", "This operation was rejected."
    return _error(request, form, title, code, message, 409)


def _operation_view(request, *, form_class, title, service):
    #user verifications
    rejection = _check_request_access(request)
    if rejection is not None:
        return _error(request, None, title, *rejection)
    if request.method not in {"GET", "POST"}:
        response = _error(request, None, title, "method_not_allowed",
                          "Only GET and POST are allowed.", 405)
        response["Allow"] = "GET, POST"
        return response
    if request.method == "GET":
        return _render(request, form_class(initial={"idempotency_key": uuid.uuid4()}), title)
    if request.content_type not in {"application/x-www-form-urlencoded", "multipart/form-data"}:
        return _error(request, None, title, "unsupported_media_type",
                      "Submit the HTML form to perform this operation.", 415)
    try:
        form = form_class(request.POST)
        if not form.is_valid():
            return _render(request, form, title, error={
                "code": "invalid_request", "message": "Please correct the form errors.",
            }, status=400)
    except RequestDataTooBig:
        return _error(request, None, title, "invalid_request", "The submitted form is too large.", 400)

    def fail(code, message, status):
        return _error(request, form, title, code, message, status)

    try:
        #execute the banking operation in a transaction, with the actor, amount and idempotency key as arguments
        with transaction.atomic(durable=True):
            arguments = {
                "actor": request.user,
                "amount_cents": form.cleaned_data["amount_cents"],
                "idempotency_key": form.cleaned_data["idempotency_key"],
            }
            if "recipient_email" in form.cleaned_data:
                account = _recipient_account(form.cleaned_data["recipient_email"], request.user.pk)
                arguments["recipient_account_id"] = account.pk
            result = service(**arguments)
        if result.status == BankTransaction.Status.REJECTED:
            return _operation_rejected(request, form, title, result)
        if result.status != BankTransaction.Status.COMPLETED:
            raise services.TransferNotExecutable("The operation is not terminal.")
        return _operation_success(request, result)
    except RecipientUnavailable:
        return fail("recipient_unavailable", "The recipient is unavailable.", 400)
    except services.InvalidTransfer:
        return fail("invalid_request", "The request is invalid or the account is unavailable.", 400)
    except services.UnauthorizedTransfer:
        return fail("permission_denied", "You are not authorized to perform this operation.", 403)
    except services.InsufficientFunds:
        return fail("insufficient_funds", "Insufficient funds.", 409)
    except services.IdempotencyConflict:
        return fail("idempotency_conflict", "This key already identifies different operation data. Retry the original data or explicitly start a new operation.", 409)
    except services.TransferNotExecutable:
        return fail("transfer_not_executable", "The existing operation cannot be executed here.", 409)
    except services.BalanceLimitExceeded:
        return fail("balance_limit_exceeded", "The operation exceeds the balance limit.", 409)
    except services.TransferRetryableError:
        return fail("temporarily_unavailable", "Temporarily unavailable. Retry with the same data and key.", 503)
    except OperationalError as error:
        code = getattr(error.__cause__, "sqlite_errorcode", None)
        if connection.vendor == "sqlite" and code is not None and (code & 0xFF) in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED):
            return fail("temporarily_unavailable", "Temporarily unavailable. Retry with the same data and key.", 503)
        logger.exception("Banking endpoint database error")
        return fail("internal_error", "The result could not be confirmed. Retry with the same data and key.", 500)
    except Exception:
        logger.exception("Banking endpoint unexpected error")
        return fail("internal_error", "The result could not be confirmed. Retry with the same data and key.", 500)


@transaction.non_atomic_requests
@never_cache
def transfer_view(request):
    return _operation_view(request, form_class=forms.TransferForm, title="Transfer",
                           service=services.transfer_between_customers)


@transaction.non_atomic_requests
@never_cache
def deposit_view(request):
    return _operation_view(request, form_class=forms.DepositForm, title="Deposit",
                           service=services.deposit_to_own_account)


@transaction.non_atomic_requests
@never_cache
def withdrawal_view(request):
    return _operation_view(request, form_class=forms.WithdrawalForm, title="Withdraw",
                           service=services.withdraw_from_own_account)
