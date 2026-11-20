from django.db import models

from django.contrib.auth.models import User
from django.db import models


class UserProfile(models.Model):
    class Role(models.TextChoices):
        CUSTOMER = "CUSTOMER", "Customer"
        ADMIN = "ADMIN", "Admin"

    user = models.OneToOneField(
        User,
        on_delete=models.CASCADE,
        related_name="profile"
    )

    role = models.CharField(
        max_length=20,
        choices=Role.choices,
        default=Role.CUSTOMER
    )

    mfa_secret = models.CharField(
        max_length=32,
        blank=True,
        
    )

    mfa_enabled = models.BooleanField(
        default=False
    ) 

    def __str__(self):
        return f"{self.user.username} - {self.role}"