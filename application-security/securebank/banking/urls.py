from django.urls import path

from . import views


app_name = "banking"

urlpatterns = [
    path("deposit/", views.deposit_page, name="deposit"),
    path("withdraw/", views.withdrawal_page, name="withdrawal"),
    path("transfer/", views.transfer_page, name="transfer"),
]
