import json
import hmac
import hashlib
from django.db import models
from django.conf import settings
from django.utils import timezone

from transactions.models import BankTransaction

class TransactionLog(models.Model):
    class LogType(models.TextChoices):
        TRANSACTION_CREATED = "TRANSACTION_CREATED", "Transaction Created"
        TRANSACTION_UPDATED = "TRANSACTION_UPDATED", "Transaction Updated"


    timestamp = models.DateTimeField(default=timezone.now)
    
    transaction = models.ForeignKey(
        BankTransaction,
        on_delete=models.CASCADE,
        related_name="transaction_logs",
    )
    log_type = models.CharField(
        choices=LogType.choices, default=LogType.TRANSACTION_CREATED.label,
    )
    previous_hash = models.CharField(max_length=64)
    current_hash = models.CharField(max_length=64)

    def calculate_hash(self) -> str:
        tx = self.transaction

        payload_data = {
            "requester_id": str(tx.requester),
            "transaction_type": tx.transaction_type,
            "source_account": str(tx.source_account),
            "destination_account": str(tx.destination_account),
            "amount_cents": tx.amount_cents,
            "currency": tx.currency,
            "status": tx.status,
            "idempotency_key": str(tx.idempotency_key)
        }
        payload_str = json.dumps(payload_data, sort_keys=True)

        message = f"{self.timestamp.isoformat()}|{payload_str}|{self.log_type}{self.previous_hash}"

        key = settings.AUDIT_LOG_SK.encode("utf-8")
        return hmac.new(
            key, message.encode("utf-8"), hashlib.sha256
        ).hexdigest()

    def save(self, *args, **kwargs):
        if not self.pk:
            last_entry = TransactionLog.objects.order_by("-id").first()
            self.previous_hash = (
                last_entry.current_hash if last_entry else "0" * 64  # genesis hash
            )
            if not self.timestamp:
                from django.utils import timezone
                self.timestamp = timezone.now()
            self.current_hash = self.calculate_hash()
        super().save(*args, **kwargs)

    def __str__(self):
        tx = self.transaction
        return f"""
                    {tx.transaction_type} From {tx.source_account}
                    To {tx.destination_account}, Requested by {tx.requester}.
                    Status: {tx.status}. {self.log_type}
                """
