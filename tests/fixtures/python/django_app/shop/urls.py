from django.urls import include, path
from rest_framework.routers import DefaultRouter

from shop import api, views

router = DefaultRouter()
router.register("customers", api.CustomerViewSet)

urlpatterns = [
    path("", include(router.urls)),
    path("accounts/<int:pk>/", views.AccountDetail.as_view()),
    path("login/", views.login_view),
    path("search/", views.search),
    path("reset/", views.reset),
    path("logo/", views.logo),
    path("admin-api/accounts/<int:pk>/delete/", views.admin_delete),
    path("profile/", views.profile),
]
