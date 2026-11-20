import logging

from django.dispatch import receiver
from django.db.models.signals import post_save

from transactions.models import BankTransaction
from transaction_log.models import TransactionLog
from transaction_log.utils import verify_transaction_log_integrity

logger = logging.getLogger(__name__)

@receiver(post_save, sender=BankTransaction)
def create_transaction_log(sender, instance, created, **kwargs):

    log_type = (TransactionLog.LogType.TRANSACTION_CREATED.label
                if created else TransactionLog.LogType.TRANSACTION_UPDATED.label)

    TransactionLog.objects.create(transaction=instance, log_type=log_type)

    is_valid, message = verify_transaction_log_integrity()
    
    if not is_valid:
        logger.critical(f"SECURITY ALERT: Transaction log verification failed! Details: {message}")
    else:
        logger.info("Transaction Log has not been tampered with.")