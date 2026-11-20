from decimal import Decimal

from django.contrib.auth.decorators import login_required
from django.core.paginator import Paginator
from django.http import HttpResponseForbidden
from django.shortcuts import redirect, render
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_GET

from accounts.models import UserProfile

from .models import TransactionLog
from .utils import verify_transaction_log_integrity


BLOCKS_PER_PAGE = 20
GENESIS_HASH = "0" * 64


def _is_admin(user):
    profile = getattr(user, "profile", None)
    return profile is not None and profile.role == UserProfile.Role.ADMIN


def chain_blocks():
    
    logs = TransactionLog.objects.select_related(
        "transaction__requester",
        "transaction__source_account__user",
        "transaction__destination_account__user",
    ).order_by("id")

    blocks = []
    expected_prev_hash = GENESIS_HASH
    previous_id = None
    for log in logs:
        try:
            computed_hash = log.calculate_hash()
            hash_error = None
        except Exception:
            # e.g. AUDIT_LOG_SK missing: the block cannot be verified, so it is not shown as valid
            computed_hash = None
            hash_error = "The hash could not be recomputed (is AUDIT_LOG_SK configured?)."

        link_ok = log.previous_hash == expected_prev_hash
        hash_ok = computed_hash is not None and computed_hash == log.current_hash
        blocks.append({
            "log": log,
            "previous_id": previous_id,
            "expected_previous_hash": expected_prev_hash,
            "computed_hash": computed_hash,
            "hash_error": hash_error,
            "link_ok": link_ok,
            "hash_ok": hash_ok,
            "valid": link_ok and hash_ok,
            "amount": Decimal(log.transaction.amount_cents) / 100,
        })
        expected_prev_hash = log.current_hash
        previous_id = log.id
    return blocks


@require_GET
@never_cache
@login_required
def chain_view(request):
    # Logged in is not enough: the MFA step must be completed in this session
    if request.session.get("mfa_verified") is not True:
        return redirect("/accounts/mfa/verify/")
    # The chain contains every customer's transactions, so only admins may see it
    if not _is_admin(request.user):
        return HttpResponseForbidden("Access denied.")

    blocks = chain_blocks()
    broken = [block for block in blocks if not block["valid"]]

    # The overall verdict comes from the team's existing integrity check
    try:
        chain_valid, verdict_message = verify_transaction_log_integrity()
    except Exception:
        chain_valid, verdict_message = False, "The chain could not be verified (is AUDIT_LOG_SK configured?)."
    # Fail closed: if either check finds a problem, the chain is not shown as intact
    chain_valid = chain_valid and not broken

    summary = {
        "total": len(blocks),
        "broken": len(broken),
        "valid": chain_valid,
        "message": verdict_message,
        "first_broken_id": broken[0]["log"].id if broken else None,
        "head_hash": blocks[-1]["log"].current_hash if blocks else GENESIS_HASH,
    }

    # Newest block first; each block points down to the block it links to
    shown = list(reversed(blocks))
    only_broken = request.GET.get("filter") == "broken"
    if only_broken:
        shown = [block for block in shown if not block["valid"]]

    page = Paginator(shown, BLOCKS_PER_PAGE).get_page(request.GET.get("page"))

    return render(
        request,
        "transaction_log/chain.html",
        {
            "page": page,
            "summary": summary,
            "only_broken": only_broken,
            "genesis_hash": GENESIS_HASH,
        },
    )
