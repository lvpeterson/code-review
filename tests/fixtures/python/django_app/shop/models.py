from django.db import models


class Account(models.Model):
    email = models.CharField(max_length=99)
    password_hash = models.CharField(max_length=99)
    is_admin = models.BooleanField()
