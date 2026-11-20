from django.urls import path

from . import views


app_name = "transaction_log"

urlpatterns = [
    path("chain/", views.chain_view, name="chain"),
]
