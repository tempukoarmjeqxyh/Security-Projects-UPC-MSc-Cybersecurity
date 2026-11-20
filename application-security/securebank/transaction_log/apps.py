from django.apps import AppConfig


class TransactionLogConfig(AppConfig):
    default_auto_field = 'django.db.models.BigAutoField'
    name = 'transaction_log'

    def ready(import_self):
        import transaction_log.signals  # noqa
