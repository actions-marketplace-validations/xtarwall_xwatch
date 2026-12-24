from django.urls import path

from . import views

urlpatterns = [
    path("admin/role", views.set_role),
    path("api/ping", views.ping),
    path("api/preview", views.preview),
    path("api/users/<int:user_id>", views.get_user),
]
