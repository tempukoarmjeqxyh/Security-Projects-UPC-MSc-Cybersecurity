from .models import TransactionLog

def verify_transaction_log_integrity() -> tuple[bool, str]:
    logs = TransactionLog.objects.order_by("id")
    expected_prev_hash = "0" * 64  # Start w/the genesis hash.

    for log in logs:
        # Check the previous hash to ensure consistency in hash chain.
        if log.previous_hash != expected_prev_hash:
            return (
                False,
                f"CHAIN BROKEN at Log ID {log.id}: Previous hash mismatch!",
            )

        # Check whether the contents in the db have been modified.
        computed_hash = log.calculate_hash()
        if log.current_hash != computed_hash:
            return (
                False,
                f"TAMPER DETECTED at Log ID {log.id}: Signature does not match content!",
            )

        expected_prev_hash = log.current_hash

    return True, "Transaction log integrity verified. No tampering detected."