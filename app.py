"""Throwaway check of a host. No TomTom data, no secrets in any reply or log."""
import hashlib, json, math, os, random, secrets, threading, time, urllib.error, urllib.request
from array import array
from zoneinfo import ZoneInfo
from datetime import datetime
from django.conf import settings

settings.configure(
    SECRET_KEY=secrets.token_hex(32), ALLOWED_HOSTS=["*"], ROOT_URLCONF=__name__,
    REST_FRAMEWORK={"UNAUTHENTICATED_USER": None, "DEFAULT_AUTHENTICATION_CLASSES": [],
                    "DEFAULT_RENDERER_CLASSES": ["rest_framework.renderers.JSONRenderer"],
                    "DEFAULT_THROTTLE_RATES": {"visitor": "5/hour"}})
import django
django.setup()
from django.core.wsgi import get_wsgi_application
from django.urls import path
from rest_framework.decorators import api_view, throttle_classes
from rest_framework.response import Response
from rest_framework.settings import api_settings
from rest_framework.throttling import ScopedRateThrottle, SimpleRateThrottle

SALT, RUNS, LOCK = secrets.token_bytes(16), {}, threading.Lock()
DIRECT = "https://api.open-meteo.com/v1/forecast"
R = math.pi / 180

def limited(name, most=12):
    with LOCK:
        RUNS[name] = RUNS.get(name, 0) + 1
        return RUNS[name] > most

def code(ip): return hashlib.sha256(SALT + ip.strip().encode()).hexdigest()[:6]

def memory():
    out = {}
    try:
        for l in open("/proc/self/status"):
            if l.startswith(("VmHWM", "VmRSS")): out[l.split(":")[0]] = f"{int(l.split()[1]) / 1024:.0f} MB"
        for f in ("/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/cpu.max"):
            if os.path.exists(f): out[os.path.basename(f)] = open(f).read().strip()
    except OSError as e: out["error"] = type(e).__name__
    return out

@api_view(["GET"])
def health(r): return Response({"ok": True})

@api_view(["GET"])
def wait(r):
    if limited("wait"): return Response({"stopped": "too many runs"}, 429)
    time.sleep(min(int(r.GET.get("s", 60)), 90))
    return Response({"waited": True})

@api_view(["GET"])
def info(r):
    from tzfpy import get_tz
    z = {n: get_tz(x, y) for n, x, y in (("Denver", -104.99, 39.74), ("Phoenix", -112.07, 33.45), ("New York", -74.0, 40.71))}
    return Response({"zones": z, "July offsets": {n: str(datetime(2027, 7, 1, tzinfo=ZoneInfo(t)).utcoffset()) for n, t in z.items()}, **memory()})

class Visitor(SimpleRateThrottle):
    scope = "visitor"
    def get_cache_key(self, request, view): return "v" + self.get_ident(request)

@api_view(["GET"])
def visitor(r):
    """How long the X-Forwarded-For list is, and a short code for each address counted from the right. Never the address."""
    xs = [x for x in r.headers.get("x-forwarded-for", "").split(",") if x.strip()]
    return Response({"addresses": len(xs), "codes_from_right": [code(x) for x in reversed(xs)]})

@api_view(["GET"])
@throttle_classes([Visitor])
def limit(r): return Response({"allowed": True})

@api_view(["GET"])
def proxies(r):
    api_settings.NUM_PROXIES = max(0, min(int(r.GET["n"]), 9)); return Response({"NUM_PROXIES": api_settings.NUM_PROXIES})

def grid(n):
    # Every 0.4 degrees over the middle of the US, so nearby places never repeat
    return [(round(30 + .4 * (i // 60), 2), round(-118 + .4 * (i % 60), 2)) for i in range(n)]

@api_view(["GET"])
def weather(r):
    if limited("weather"): return Response({"stopped": "too many runs"}, 429)
    via, n = r.GET.get("via", "direct"), min(int(r.GET.get("n", 300)), 400)
    base, head = DIRECT, {"User-Agent": "api-probe/1.0"}
    if via == "worker":
        base = os.environ.get("WORKER_URL", "")
        if not base.startswith("https://") and not base.startswith("http://localhost"): return Response({"error": "WORKER_URL is not set"}, 500)
        head["X-Worker-Secret"] = os.environ.get("WORKER_SECRET", "")
    out, ok, t0 = [], 0, time.time()
    for i in range(0, n, 100):
        p = grid(n)[i:i + 100]
        q = "latitude=%s&longitude=%s&hourly=precipitation,showers,snow_depth,wind_speed_10m,wind_gusts_10m&forecast_days=16&timezone=UTC" % (",".join(str(a) for a, _ in p), ",".join(str(b) for _, b in p))
        t = time.time()
        try:
            with urllib.request.urlopen(urllib.request.Request(base + "?" + q, headers=head), timeout=60) as x:
                d = json.loads(x.read()); good = sum(len(y["hourly"]["wind_gusts_10m"]) == 384 for y in d); ok += good
                out.append({"status": x.status, "places": good, "seconds": round(time.time() - t, 1)})
        except urllib.error.HTTPError as e: out.append({"status": e.code, "says": e.read(200).decode("utf8", "replace")})
        except Exception as e: out.append({"failed": type(e).__name__})
    return Response({"via": via, "asked": n, "got": ok, "seconds": round(time.time() - t0, 1), "requests": out})

# ---- stand-in for our calculations: Los Angeles-New York size, 3 routes, all made up ----
def hav(p, q):
    h = math.sin((q[0] - p[0]) * R / 2) ** 2 + math.cos(p[0] * R) * math.cos(q[0] * R) * math.sin((q[1] - p[1]) * R / 2) ** 2
    return 7917.5 * math.asin(math.sqrt(h))

def simplify(p, e):
    keep, st = {0, len(p) - 1}, [(0, len(p) - 1)]
    while st:
        i, j = st.pop(); (y1, x1), (y2, x2) = p[i], p[j]; dx, dy = x2 - x1, y2 - y1; n = math.hypot(dx, dy) or 1; m = k = 0
        for q in range(i + 1, j):
            v = abs(dy * (p[q][1] - x1) - dx * (p[q][0] - y1)) / n
            if v > m: m, k = v, q
        if m > e: keep.add(k); st += [(i, k), (k, j)]
    return [p[i] for i in sorted(keep)]

def level(g, rain, snow, heavy=True):
    if g is None or rain is None or snow is None: return -1
    w = 4 if g > 60 or (heavy and g >= 45) else 3 if g >= 45 or (heavy and g >= 40) else 2 if g >= 35 else 1 if g >= 25 else 0
    return max(w, 4 if rain > 1 else 3 if rain > .5 else 2 if rain > .25 else 1 if rain >= .1 else 0, 4 if snow > 6 else 3 if snow > 3 else 2 if snow > 1 else 1 if snow > 0 else 0)

@api_view(["GET"])
def calc(r):
    if limited("calc"): return Response({"stopped": "too many runs"}, 429)
    rnd = random.Random(1)
    routes = json.dumps({"routes": [{"points": [{"latitude": round(34 + i * 1.8e-4 + k * .8 + math.sin(i / 900) * .6 + math.sin(i / 70) * .05 + rnd.random() * 3e-4, 5), "longitude": round(-118 + i * 1.15e-3, 5)} for i in range(38400)]} for k in range(3)]})
    one = json.dumps([{"hourly": {k: [round(rnd.random() * 60, 2) for _ in range(384)] for k in "abcde"}} for _ in range(100)])
    T, W = {}, {}
    def lap(name, t, w): T[name] = round(time.process_time() - t, 2); W[name] = round(time.time() - w, 2)
    t, w = time.process_time(), time.time()
    ps = [[(q["latitude"], q["longitude"]) for q in x["points"]] for x in json.loads(routes)["routes"]]; lap("read the routes", t, w)
    t, w = time.process_time(), time.time(); cps, lines = [], []
    for p in ps:
        run = 0; cut = 0
        for a, b in zip(p, p[1:]):
            run += hav(a, b)
            if run >= cut: cps.append(b); cut += 10
        lines.append(simplify(p, .0005))
    lap("distances, checkpoints, simpler lines", t, w)
    t, w = time.process_time(), time.time()
    for a in lines:
        for b in lines:
            if a is not b:
                cell = {}
                for q in b: cell.setdefault((int(q[0] * 20), int(q[1] * 20)), []).append(q)
                for q in a: min((hav(q, z) for i in (-1, 0, 1) for j in (-1, 0, 1) for z in cell.get((int(q[0] * 20) + i, int(q[1] * 20) + j), ())), default=9)
    lap("compare the routes", t, w)
    t, w = time.process_time(), time.time(); near = set()
    for p in lines:
        for q in p[::3]:
            for i in range(-1, 2):
                for j in range(-2, 3):
                    g = (round(q[0] / .4) + i, round(q[1] / .4) + j)
                    if g not in near and hav((g[0] * .4, g[1] * .4), q) <= 25: near.add(g)
    lap("heatmap places", t, w)
    n = len(cps) + len(near); t, w = time.process_time(), time.time(); keep = []
    for i in range(0, n, 100):
        for x in json.loads(one)[:n - i]: keep.append([array("f", v) for v in x["hourly"].values()])
    lap("read the forecasts", t, w)
    t, w = time.process_time(), time.time(); c = 0
    for f in keep[:len(cps)]: level(f[4][30], f[0][30] / 60, f[2][30] / 9)
    for f in keep[len(cps):]:
        for h in range(49):
            for m in range(3): level(f[4][h], f[0][h] / 60, f[2][h] / 9, m > 0); c += 1
    lap("risk levels", t, w)
    return Response({"checkpoints": len(cps), "heatmap places": len(near), "MB read": round((len(routes) + len(one) * n / 100) / 1e6), "processor seconds": T, "real seconds": W, "total real seconds": round(sum(W.values()), 1)})

STORE = []
@api_view(["GET"])
def fill(r):
    """Hold 10,000 saved forecasts, the most our cache allows, stored compactly."""
    if not STORE: STORE.extend(array("f", bytes(384 * 5 * 4)) for _ in range(10000))
    return Response({"saved": len(STORE), **memory()})

urlpatterns = [path(n, f) for n, f in {"health": health, "wait": wait, "info": info, "visitor": visitor, "limit": limit,
                                       "proxies": proxies, "weather": weather, "calc": calc, "fill": fill}.items()]
application = get_wsgi_application()
