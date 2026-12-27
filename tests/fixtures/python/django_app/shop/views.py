from django.http import HttpResponse, JsonResponse
from django.shortcuts import render
from rest_framework import generics
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import AllowAny

from shop import services
from shop.models import Account
from shop.serializers import AccountSerializer


class AccountDetail(generics.RetrieveUpdateAPIView):
    serializer_class = AccountSerializer
    queryset = Account.objects.all()


@api_view(["POST"])
@permission_classes([AllowAny])
def login_view(request):
    email = request.data["email"]
    password = request.data["password"]
    services.record_attempt(email, password)
    found = Account.objects.filter(email=email, password_hash=services.password_digest(password)).exists()
    return JsonResponse({"ok": found})


@api_view(["GET"])
def search(request):
    try:
        return JsonResponse({"rows": services.search_accounts(request.query_params["q"])})
    except Exception as exc:
        return JsonResponse({"error": str(exc)}, status=500)


@api_view(["GET"])
def logo(request):
    claims = services.current_claims(request.headers.get("Authorization", ""))
    services.notify(claims.get("email"))
    return HttpResponse(services.fetch_logo(request.query_params["url"]))


@api_view(["POST"])
def admin_delete(request, pk):
    Account.objects.get(pk=pk).delete()
    return HttpResponse("ok")


def profile(request):
    return render(request, "shop/profile.html", {"bio": request.GET.get("bio", "")})


@api_view(["POST"])
@permission_classes([AllowAny])
def reset(request):
    return JsonResponse({"reset_token": services.reset_token()})
