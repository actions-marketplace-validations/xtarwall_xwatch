import subprocess

import requests
from django.db import connection
from django.http import HttpResponse, JsonResponse
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_GET, require_POST


@csrf_exempt
@require_POST
def set_role(request):
    with connection.cursor() as cur:
        cur.execute("UPDATE users SET role = %s WHERE id = %s", [request.POST["role"], request.POST["user_id"]])
    return HttpResponse(status=204)


@require_GET
def ping(request):
    host = request.GET.get("host")
    out = subprocess.check_output("ping -c 1 " + host, shell=True)
    return HttpResponse(out)


@require_GET
def preview(request):
    url = request.GET.get("url")
    return HttpResponse(requests.get(url, timeout=5).text)


@require_GET
def get_user(request, user_id):
    with connection.cursor() as cur:
        cur.execute("SELECT id, email, role FROM users WHERE id = %s", [user_id])
        row = cur.fetchone()
    return JsonResponse({"id": row[0], "email": row[1], "role": row[2]})
