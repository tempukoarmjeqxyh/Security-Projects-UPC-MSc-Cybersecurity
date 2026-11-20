#simultated transfers, deposits and withdraawals

#Session MFA belongs to the HTTP boundary and is not verified here.

import sqlite3
import uuid

from django.core.exceptions import ValidationError
from django.db import IntegrityError, OperationalError, connection, transaction
from django.db.models import F
from django.utils import timezone

from accounts.models import UserProfile
from banking.models import BankAccount

from .models import BankTransaction


MAX_OPERATION_CENTS = 1_000_000
MAX_TRANSFER_CENTS = MAX_OPERATION_CENTS
MAX_DEPOSIT_CENTS = MAX_OPERATION_CENTS
MAX_WITHDRAWAL_CENTS = MAX_OPERATION_CENTS
MAX_BALANCE_CENTS = (1 << 63) - 1


class TransferError(Exception):
    pass

#invalid data or account state
class InvalidTransfer(TransferError):
    pass

# the user cannot perform this transfer, e.g. not authenticated or not a customer
class UnauthorizedTransfer(TransferError):
    pass

# the source account has insufficient funds to complete the transfer
class InsufficientFunds(TransferError):
    pass


# the destination account has exceeded its balance limit
class BalanceLimitExceeded(TransferError):
    pass

# The idempotency key is already associated with a different operation.
class IdempotencyConflict(TransferError):
    pass

# the transfer cannot be executed because it is not in a valid state
class TransferNotExecutable(TransferError):
    pass

# the database is busy or locked; retry the entire request with the same idempotency key
class TransferRetryableError(TransferError):
    pass

# Return accounts eligible for banking operations.
def _eligible_accounts():
    return BankAccount.objects.filter(
        is_active=True,
        currency="EUR",
        user__is_active=True,
        user__profile__role=UserProfile.Role.CUSTOMER,
    )

# assures that the existing transaction is consistent with the requested operation, also, returns errors permitted (balance limit exceeded and insufficient funds)
def _resolve_existing(
    existing, source_id, recipient_id, amount_cents,
    *, transaction_type=BankTransaction.Type.WIRE_TRANSFER,
):
    if (    
        existing.transaction_type != transaction_type
        or existing.source_account_id != source_id
        or existing.destination_account_id != recipient_id
        or existing.amount_cents != amount_cents
        or existing.currency != "EUR"
    ):
        raise IdempotencyConflict("This key already identifies different transfer data.")
    if existing.status not in (BankTransaction.Status.COMPLETED, BankTransaction.Status.REJECTED):
        raise TransferNotExecutable(
            "An existing pending operation cannot be executed here."
        )
    return existing

#if owner= None --> transfer between customers, if owner = user_id --> deposit to own account
def _credit_destination(destination_id, amount_cents, *, owner_id=None):
    eligible = _eligible_accounts()
    if owner_id is not None:
        eligible = eligible.filter(user_id=owner_id)
    updated = eligible.filter(
        pk=destination_id,
        balance_cents__lte=MAX_BALANCE_CENTS - amount_cents,
    ).update(balance_cents=F("balance_cents") + amount_cents)
    if updated != 1:
        if not eligible.filter(pk=destination_id).exists():
            raise InvalidTransfer("The recipient account is no longer available.")
        raise BalanceLimitExceeded("The recipient balance would exceed its storage limit.")

#creates tranfer with the key, debits the source account and --> credit_destination
def _execute_new_transfer(source, destination, amount_cents, key, requester_id):

    result = BankTransaction.objects.create(
        requester_id=requester_id,
        transaction_type=BankTransaction.Type.WIRE_TRANSFER,
        source_account=source,
        destination_account=destination,
        amount_cents=amount_cents,
        currency="EUR",
        status=BankTransaction.Status.COMPLETED,
        executed_at=timezone.now(),
        idempotency_key=key,
    )
    updated = _eligible_accounts().filter(
        pk=source.pk, balance_cents__gte=amount_cents
    ).update(balance_cents=F("balance_cents") - amount_cents)
    if updated != 1: 
        if not _eligible_accounts().filter(pk=source.pk).exists():
            raise InvalidTransfer("The source account is no longer available.")
        raise InsufficientFunds("The source account has insufficient funds.")
    _credit_destination(destination.pk, amount_cents)
    return result

def _execute_or_reject(execute, *, rejection_errors, **operation):
  
    try:
        #creates a savepoint, if any of the operation fails, the savepoint is rolled back and the transaction is not commited
        with transaction.atomic():
            return execute()
    except rejection_errors as error:
        #inside the savepoint
        code = (
            BankTransaction.RejectionCode.INSUFFICIENT_FUNDS
            if isinstance(error, InsufficientFunds)
            else BankTransaction.RejectionCode.BALANCE_LIMIT_EXCEEDED
        )
        return BankTransaction.objects.create(
            **operation, status=BankTransaction.Status.REJECTED,
            rejection_code=code, executed_at=None,
        )


# verifies if the IntegrityError is due to a duplicate idempotency key (duplicate request)
def _is_idempotency_collision(error):
    cause = error.__cause__
    if connection.vendor == "sqlite":
        return (
            getattr(cause, "sqlite_errorcode", None) == sqlite3.SQLITE_CONSTRAINT_UNIQUE
            and str(cause) == (
                f"UNIQUE constraint failed: {BankTransaction._meta.db_table}.requester_id, "
                f"{BankTransaction._meta.db_table}.idempotency_key"
            )
        )
    return getattr(getattr(cause, "diag", None), "constraint_name", None) == (
        "bank_tx_requester_key_unique"
    )

#validations for input data, checks if the user is authenticated, if the amount is valid and if the idempotency key is a valid UUID 
def _validate_operation_input(actor, amount_cents, idempotency_key):
   
    if not getattr(actor, "is_authenticated", False) or actor.pk is None:
        raise UnauthorizedTransfer("An authenticated customer is required.")
    if isinstance(amount_cents, bool) or not isinstance(amount_cents, int):
        raise InvalidTransfer("The amount must be an integer number of cents.")
    if not 1 <= amount_cents <= MAX_OPERATION_CENTS:
        raise InvalidTransfer("The immediate operation limit is 1 to 1000000 cents.")
   
    if not isinstance(idempotency_key, (uuid.UUID, str)):
        raise InvalidTransfer("A valid UUID idempotency key is required.")
    try:
        key = uuid.UUID(str(idempotency_key))
    except ValueError as error:
        raise InvalidTransfer("A valid UUID idempotency key is required.") from error
    return key

def _is_sqlite_lock(error):
    code = getattr(error.__cause__, "sqlite_errorcode", None)
    return (
        connection.vendor == "sqlite"
        and code is not None
        and (code & 0xFF) in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED)
    )


def transfer_between_customers(
    *, actor, recipient_account_id, amount_cents, idempotency_key
):
    
    key = _validate_operation_input(actor, amount_cents, idempotency_key)

    try: 
        if isinstance(recipient_account_id, bool) or not isinstance(
            recipient_account_id, (int, str)
        ):
            raise ValueError
        recipient_id = BankAccount._meta.pk.to_python(recipient_account_id)
        if recipient_id is None or not 1 <= recipient_id <= MAX_BALANCE_CENTS:
            raise ValueError
    except (ValueError, TypeError, ValidationError) as error:
        raise InvalidTransfer("A valid recipient account identifier is required.") from error

    source_id = None
    try:
        try:
            # atomic() ensures that all database operations are executed in a single transaction, if any fails, the entire block fails
            with transaction.atomic():
                source = _eligible_accounts().filter(user_id=actor.pk).first()
                if source is None:
                    raise UnauthorizedTransfer("An active EUR customer account is required.")
                source_id = source.pk
                destination = _eligible_accounts().filter(pk=recipient_id).first()
                if destination is None or destination.pk == source.pk:
                    raise InvalidTransfer("A different active EUR customer recipient is required.")
                existing = BankTransaction.objects.filter(
                    requester_id=actor.pk, idempotency_key=key
                ).first()
                if existing is not None:
                    return _resolve_existing(existing, source_id, recipient_id, amount_cents)
                return _execute_or_reject(
                    lambda: _execute_new_transfer(source, destination, amount_cents, key, actor.pk),
                    rejection_errors=(InsufficientFunds, BalanceLimitExceeded),
                    requester_id=actor.pk,
                    transaction_type=BankTransaction.Type.WIRE_TRANSFER,
                    source_account_id=source_id, destination_account_id=recipient_id,
                    amount_cents=amount_cents, currency="EUR", idempotency_key=key,
                )
        except IntegrityError as error:
            if not _is_idempotency_collision(error):
                raise
            existing = BankTransaction.objects.filter(
                requester_id=actor.pk, idempotency_key=key
            ).first()
            if existing is None:
                raise
            return _resolve_existing(existing, source_id, recipient_id, amount_cents)
    except OperationalError as error:
        if _is_sqlite_lock(error):
            raise TransferRetryableError(
                "The database is busy. Retry the entire request with the same key."
            ) from error
        raise


def _execute_new_deposit(account, amount_cents, key, requester_id):
    # Reserve the global key scope before crediting any balance.
    result = BankTransaction.objects.create(
        requester_id=requester_id,
        transaction_type=BankTransaction.Type.ACCOUNT_DEPOSIT,
        source_account=None,
        destination_account=account,
        amount_cents=amount_cents,
        currency="EUR",
        status=BankTransaction.Status.COMPLETED,
        executed_at=timezone.now(),
        idempotency_key=key,
    )
    _credit_destination(account.pk, amount_cents, owner_id=requester_id)
    return result


def deposit_to_own_account(*, actor, amount_cents, idempotency_key):
  
    key = _validate_operation_input(actor, amount_cents, idempotency_key)
    account_id = None
    try:
        try:
            with transaction.atomic():
                account = _eligible_accounts().filter(user_id=actor.pk).first()
                if account is None:
                    raise UnauthorizedTransfer("An active EUR customer account is required.")
                account_id = account.pk
                #we look if there is another transaction with the same requester and idempotency key, if so we return the existing one, if not we execute a new deposit
                existing = BankTransaction.objects.filter(
                    requester_id=actor.pk, idempotency_key=key
                ).first()
                if existing is not None:
                    return _resolve_existing(
                        existing, None, account_id, amount_cents,
                        transaction_type=BankTransaction.Type.ACCOUNT_DEPOSIT,
                    )
                return _execute_or_reject(
                    lambda: _execute_new_deposit(account, amount_cents, key, actor.pk),
                    rejection_errors=(BalanceLimitExceeded,),
                    requester_id=actor.pk,
                    transaction_type=BankTransaction.Type.ACCOUNT_DEPOSIT,
                    source_account_id=None, destination_account_id=account_id,
                    amount_cents=amount_cents, currency="EUR", idempotency_key=key,
                )
        except IntegrityError as error:
            if not _is_idempotency_collision(error):
                raise
            existing = BankTransaction.objects.filter(
                requester_id=actor.pk, idempotency_key=key
            ).first()
            if existing is None:
                raise
            return _resolve_existing(
                existing, None, account_id, amount_cents,
                transaction_type=BankTransaction.Type.ACCOUNT_DEPOSIT,
            )
    except OperationalError as error:
        if _is_sqlite_lock(error):
            raise TransferRetryableError(
                "The database is busy. Retry the entire request with the same key."
            ) from error
        raise


def _debit_own_account(account_id, amount_cents, requester_id):
   #chooses the source account and checks if it has enough balance to debit the amount, if not raises an error
    eligible = _eligible_accounts().filter(pk=account_id, user_id=requester_id)
    updated = eligible.filter(balance_cents__gte=amount_cents).update(
        balance_cents=F("balance_cents") - amount_cents,
    )
    if updated != 1:
        if not eligible.exists():
            raise InvalidTransfer("The source account is no longer available.")
        raise InsufficientFunds("The source account has insufficient funds.")


def _execute_new_withdrawal(account, amount_cents, key, requester_id):
   
    result = BankTransaction.objects.create(
        requester_id=requester_id,
        transaction_type=BankTransaction.Type.ACCOUNT_WITHDRAWAL,
        source_account=account,
        destination_account=None,
        amount_cents=amount_cents,
        currency="EUR",
        status=BankTransaction.Status.COMPLETED,
        executed_at=timezone.now(),
        idempotency_key=key,
    )
    _debit_own_account(account.pk, amount_cents, requester_id)
    return result


def withdraw_from_own_account(*, actor, amount_cents, idempotency_key):
    
    key = _validate_operation_input(actor, amount_cents, idempotency_key)
    account_id = None
    try:
        try:
            
            with transaction.atomic():
                account = _eligible_accounts().filter(user_id=actor.pk).first()
                if account is None:
                    raise UnauthorizedTransfer("An active EUR customer account is required.")
                account_id = account.pk
                existing = BankTransaction.objects.filter(
                    requester_id=actor.pk, idempotency_key=key,
                ).first()
                if existing is not None:
                    return _resolve_existing(
                        existing, account_id, None, amount_cents,
                        transaction_type=BankTransaction.Type.ACCOUNT_WITHDRAWAL,
                    )
                return _execute_or_reject(
                    lambda: _execute_new_withdrawal(account, amount_cents, key, actor.pk),
                    rejection_errors=(InsufficientFunds,),
                    requester_id=actor.pk,
                    transaction_type=BankTransaction.Type.ACCOUNT_WITHDRAWAL,
                    source_account_id=account_id, destination_account_id=None,
                    amount_cents=amount_cents, currency="EUR", idempotency_key=key,
                )
        except IntegrityError as error:
            if not _is_idempotency_collision(error):
                raise
            existing = BankTransaction.objects.filter(
                requester_id=actor.pk, idempotency_key=key,
            ).first()
            if existing is None:
                raise
            return _resolve_existing(
                existing, account_id, None, amount_cents,
                transaction_type=BankTransaction.Type.ACCOUNT_WITHDRAWAL,
            )
    except OperationalError as error:
        if _is_sqlite_lock(error):
            raise TransferRetryableError(
                "The database is busy. Retry the entire request with the same key."
            ) from error
        raise
