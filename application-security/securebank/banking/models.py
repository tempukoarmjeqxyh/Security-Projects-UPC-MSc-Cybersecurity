from django.conf import settings
from django.db import models


class BankAccount(models.Model):

    #each user maximum one account, if user is deleted, account is not deleted
    user = models.OneToOneField(
        settings.AUTH_USER_MODEL,
        on_delete=models.PROTECT,
        related_name="bank_account", 
    )

    balance_cents = models.BigIntegerField(default=0)
    currency = models.CharField(
        max_length=3,
        choices=[("EUR", "EUR")],
        default="EUR",
    )
    is_active = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)


    class Meta:
        #we declare conditions that the database should enforce
        constraints = [
            models.CheckConstraint(
                condition=models.Q(balance_cents__gte=0),
                name="banking_account_balance_nonnegative",
            ), 
            models.CheckConstraint(
                condition=models.Q(currency="EUR"),
                name="banking_account_currency_eur",
            ),
        ]

    def __str__(self):
        return f"{self.user}'s account"