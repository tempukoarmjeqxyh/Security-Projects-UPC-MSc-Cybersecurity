
from decimal import Decimal

from django import forms
from django.contrib.auth import get_user_model

from .services import MAX_OPERATION_CENTS


class OperationForm(forms.Form):
    #verifies the amount of EUR is between 0.01 and MAX_OPERATION_CENTS, and converts it to cents
    amount = forms.DecimalField(
        label="Amount (EUR)", min_value=Decimal("0.01"),
        max_value=Decimal(MAX_OPERATION_CENTS) / 100,
        max_digits=7, decimal_places=2,
        widget=forms.NumberInput(attrs={"class": "form-control", "step": "0.01"}),
    )
    #the idempotency key is hidden and is used to prevent double submission of the form
    idempotency_key = forms.UUIDField(widget=forms.HiddenInput)

    def clean(self):
        #gets the validated data from the parent class and checks for unexpected or repeated form fields
        cleaned = super().clean()
        allowed = set(self.fields) | {"csrfmiddlewaretoken"}
        repeated_fields = hasattr(self.data, "getlist") and any(
            len(self.data.getlist(key)) != 1 for key in self.data
        )
        if set(self.data) - allowed or repeated_fields:
            raise forms.ValidationError("Unexpected or repeated form fields.")
        if "amount" in cleaned:
            cleaned["amount_cents"] = int(cleaned["amount"] * 100)
        return cleaned


class TransferForm(OperationForm):
    recipient_email = forms.EmailField(
        label="Recipient email", max_length=get_user_model()._meta.get_field("email").max_length,
        widget=forms.EmailInput(attrs={"class": "form-control"}),
    )
    field_order = ["recipient_email", "amount", "idempotency_key"]

    def clean_recipient_email(self):
        return get_user_model()._default_manager.normalize_email(self.cleaned_data["recipient_email"])


class DepositForm(OperationForm):
    pass


class WithdrawalForm(OperationForm):
    pass
