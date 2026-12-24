import subprocess
from urllib.parse import urlparse

import requests
from django.contrib.auth.decorators import login_required, user_passes_test
from django.db import connection
from django.http import HttpResponse, HttpResponseBadRequest, JsonResponse, Http404
from django.views.decorators.http import require_GET, require_POST

PREVIEW_ALLOWED_HOSTS = {"api.example.com", "cdn.example.com"}


@require_POST
@login_required
@user_passes_test(lambda u: u.is_superuser)
def set_role(request):
    with connection.cursor() as cur:
        cur.execute("UPDATE users SET role = %s WHERE id = %s", [request.POST["role"], request.POST["user_id"]])
    return HttpResponse(status=204)


@require_GET
@login_required
def ping(request):
    host = request.GET.get("host", "")
    out = subprocess.run(["ping", "-c", "1", host], capture_output=True, check=False).stdout
    return HttpResponse(out)


@require_GET
@login_required
def preview(request):
    url = request.GET.get("url", "")
    if urlparse(url).hostname not in PREVIEW_ALLOWED_HOSTS:
        return HttpResponseBadRequest()
    return HttpResponse(requests.get(url, timeout=5).text)


@require_GET
@login_required
def get_user(request, user_id):
    with connection.cursor() as cur:
        cur.execute("SELECT id, email, role FROM users WHERE id = %s AND owner_id = %s", [user_id, request.user.id])
        row = cur.fetchone()
    if row is None:
        raise Http404()
    return JsonResponse({"id": row[0], "email": row[1], "role": row[2]})
