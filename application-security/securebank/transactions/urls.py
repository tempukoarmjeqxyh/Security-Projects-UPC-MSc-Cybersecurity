from django.urls import path

from . import views


app_name = "transactions"

urlpatterns = [
    path("transfers/", views.transfer_view, name="transfer"),
    path("deposits/", views.deposit_view, name="deposit"),
    path("withdrawals/", views.withdrawal_view, name="withdrawal"),
]
