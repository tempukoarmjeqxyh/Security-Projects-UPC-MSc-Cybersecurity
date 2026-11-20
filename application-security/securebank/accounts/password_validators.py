import re
from django.core.exceptions import ValidationError


class ComplexPasswordValidator:
    def validate(self, password, user=None):

        # Prevent password reuse
        if user is not None and user.pk and user.check_password(password):
            raise ValidationError(
                "New password cannot be the same as the current password."
            )



        if not re.search(r"[A-Z]", password):
            raise ValidationError(
                "Password must contain at least one uppercase letter."
            )

        if not re.search(r"[a-z]", password):
            raise ValidationError(
                "Password must contain at least one lowercase letter."
            )

        if not re.search(r"[0-9]", password):
            raise ValidationError(
                "Password must contain at least one number."
            )

        if not re.search(r"[^A-Za-z0-9]", password):
            raise ValidationError(
                "Password must contain at least one special character."
            )

    def get_help_text(self):
        return (
            "Your password must contain at least one uppercase letter, "
            "one lowercase letter, one number, and one special character."
        )