from rest_framework import viewsets

from shop.models import Account
from shop.serializers import AccountSerializer


class CustomerViewSet(viewsets.ModelViewSet):
    serializer_class = AccountSerializer
    queryset = Account.objects.all()
