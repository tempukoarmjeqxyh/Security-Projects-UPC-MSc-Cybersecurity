from django.contrib import admin

from .models import BankTransaction


@admin.register(BankTransaction)
class BankTransactionAdmin(admin.ModelAdmin):
    list_display = (
        "id", "transaction_type", "requester", "source_account",
        "destination_account", "amount_cents", "currency", "status", "created_at",
    )
    list_filter = ("transaction_type", "status", "currency")
    list_select_related = ("requester", "source_account", "destination_account")

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False
