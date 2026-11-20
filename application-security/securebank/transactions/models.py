import uuid

from django.conf import settings
from django.db import models


class BankTransaction(models.Model):
    class Type(models.TextChoices):
        #possibles transaction types
        WIRE_TRANSFER = "WIRE_TRANSFER", "Wire transfer"
        ACCOUNT_DEPOSIT = "ACCOUNT_DEPOSIT", "Account deposit"
        ACCOUNT_WITHDRAWAL = "ACCOUNT_WITHDRAWAL", "Account withdrawal"

    class Status(models.TextChoices):
        #possible statuses
        PENDING_APPROVAL = "PENDING_APPROVAL", "Pending approval"
        COMPLETED = "COMPLETED", "Completed"
        REJECTED = "REJECTED", "Rejected"
    # code for rejection reasons
    class RejectionCode(models.TextChoices):
        INSUFFICIENT_FUNDS = "insufficient_funds", "Insufficient funds"
        BALANCE_LIMIT_EXCEEDED = "balance_limit_exceeded", "Balance limit exceeded"

    rejection_code = models.CharField(
        max_length=32, choices=RejectionCode.choices, null=True, blank=True,
    )

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    
    transaction_type = models.CharField(max_length=18, choices=Type.choices)
    requester = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.PROTECT,
        related_name="bank_transactions",
    )

    #the accounts involved in the transaction
    source_account = models.ForeignKey(
        "banking.BankAccount",
        on_delete=models.PROTECT,
        related_name="outgoing_transactions",
        null=True,
        blank=True,
    )
    destination_account = models.ForeignKey(
        "banking.BankAccount",
        on_delete=models.PROTECT,
        related_name="incoming_transactions",
        null=True,
        blank=True,
    )
    amount_cents = models.BigIntegerField()
    currency = models.CharField(
        max_length=3,
        choices=[("EUR", "EUR")],
        default="EUR",
    )
    status = models.CharField(
        max_length=16,
        choices=Status.choices,
        default=Status.PENDING_APPROVAL,
    )
    created_at = models.DateTimeField(auto_now_add=True)
    executed_at = models.DateTimeField(null=True, blank=True)
    idempotency_key = models.UUIDField()

    class Meta:
        constraints = [
            models.CheckConstraint(
                condition=(
                    models.Q(rejection_code__isnull=True)
                    | models.Q(
                        status="REJECTED",
                        rejection_code__in=["insufficient_funds", "balance_limit_exceeded"],
                    )
                ),
                name="bank_tx_rejection_consistent",
            ),
            # amount > 0
            models.CheckConstraint(
                condition=models.Q(amount_cents__gt=0),
                name="bank_tx_amount_positive",
            ),
            models.CheckConstraint(
                condition=models.Q(transaction_type__in=[
                    "WIRE_TRANSFER", "ACCOUNT_DEPOSIT", "ACCOUNT_WITHDRAWAL",
                ]),
                name="bank_tx_type_valid",
            ),
            # the source and destination accounts must be set according to the transaction type
            models.CheckConstraint(
                condition=(
                    (
                        models.Q(
                            transaction_type="WIRE_TRANSFER",
                            source_account__isnull=False,
                            destination_account__isnull=False,
                        )
                        & ~models.Q(source_account=models.F("destination_account"))
                    )
                    | models.Q( #deposit must have dest acc
                        transaction_type="ACCOUNT_DEPOSIT",
                        source_account__isnull=True,
                        destination_account__isnull=False,
                    )
                    | models.Q( #withdrawal must have source acc
                        transaction_type="ACCOUNT_WITHDRAWAL",
                        source_account__isnull=False,
                        destination_account__isnull=True,
                    )
                ),
                name="bank_tx_accounts_for_type",
            ),
            models.CheckConstraint(
                condition=models.Q(currency="EUR"),
                name="bank_tx_currency_eur",
            ),
            models.CheckConstraint(
                condition=models.Q(
                    status__in=["PENDING_APPROVAL", "COMPLETED", "REJECTED"]
                ),
                name="bank_tx_status_valid",
            ),
            # idempotency keys cannot be reused across types.
            models.UniqueConstraint(
                fields=["requester", "idempotency_key"],
                name="bank_tx_requester_key_unique",
            ),
            #one transfer completed must have date of execution, and the other ones must not
            models.CheckConstraint(
                condition=(
                    models.Q(status="COMPLETED", executed_at__isnull=False)
                    | models.Q(
                        status__in=["PENDING_APPROVAL", "REJECTED"],
                        executed_at__isnull=True,
                    )
                ),
                name="bank_tx_execution_consistent",
            ),
        ]
