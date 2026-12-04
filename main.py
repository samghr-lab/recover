"""VeloDesk IT - HTTP layer (Starlette, the engine FastAPI is built on).

Run:   uvicorn main:app --workers 1
Every route goes through api(): authentication, role check (RBAC), rate limit, body validation,
then the framework-free service function. The browser is never trusted to decide a role.
"""
import logging
import os
from contextlib import asynccontextmanager
from urllib.parse import urlparse

from pydantic import ValidationError
from starlette.applications import Starlette
from starlette.concurrency import run_in_threadpool
from starlette.middleware import Middleware
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import FileResponse, JSONResponse, Response
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles

from backend import database as db
from backend import schemas as sch
from backend import security as sec
from backend import services as svc
from backend.errors import ServiceError

log = logging.getLogger("velodesk")
STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
COOKIE = "vd_session"
MAX_BODY = 64 * 1024
LIMITER = sec.RateLimiter()
ROUTES = []
STAFF = ("technician", "lead")

CSP = ("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
       "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")


class Ctx(object):
    def __init__(self, request, user, token, ip):
        self.request, self.user, self.token, self.ip = request, user, token, ip
        self.params, self.query = request.path_params, request.query_params


def _fmt_errors(e):
    fields = sorted(set(".".join(str(x) for x in err["loc"]) or "body" for err in e.errors()))
    return "Invalid input: " + ", ".join(fields)


def api(path, methods, roles=None, model=None, public=False, limit=None):
    """limit=(name, max_requests, window_seconds); keyed by IP when public, by user otherwise."""
    def deco(fn):
        async def endpoint(request):
            ip = request.client.host if request.client else "unknown"
            try:
                user, token = None, request.cookies.get(COOKIE)
                if not public:
                    user = await run_in_threadpool(svc.user_from_token, token)
                    if user is None:
                        raise ServiceError(401, "Not authenticated")
                    if roles and user["role"] not in roles:
                        await run_in_threadpool(svc.audit_denied, user, request.url.path, ip)
                        raise ServiceError(403, "Forbidden")
                if limit:
                    name, mx, win = limit
                    if not LIMITER.hit("%s:%s" % (name, ip if user is None else user["id"]), mx, win):
                        raise ServiceError(429, "Too many requests. Please slow down.")
                body = None
                if model is not None:
                    raw = await request.body()
                    if len(raw) > MAX_BODY:
                        raise ServiceError(413, "Request too large")
                    try:
                        body = model.model_validate_json(raw)
                    except ValidationError as e:
                        raise ServiceError(422, _fmt_errors(e))
                result = await run_in_threadpool(fn, Ctx(request, user, token, ip), body)
                if isinstance(result, Response):
                    return result
                if isinstance(result, tuple):
                    return JSONResponse(result[0], status_code=result[1])
                return JSONResponse(result)
            except ServiceError as e:
                return JSONResponse({"detail": e.message}, status_code=e.status)
            except Exception:
                log.exception("Unhandled error on %s", request.url.path)
                return JSONResponse({"detail": "Internal server error"}, status_code=500)
        ROUTES.append(Route(path, endpoint, methods=methods))
        return fn
    return deco


def _int(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        raise ServiceError(404, "Not found")


# ---------------------------------------------------------------- auth
@api("/api/login", ["POST"], model=sch.LoginIn, public=True, limit=("login", int(os.environ.get("VELODESK_LOGIN_LIMIT", "10")), 60))
def login(ctx, body):
    token, user = svc.login(body.email, body.password, body.tenant or None, ctx.ip)
    resp = JSONResponse({"user": user, "demo": svc.is_demo()})
    secure = ctx.request.url.scheme == "https" or os.environ.get("VELODESK_COOKIE_SECURE") == "1"
    resp.set_cookie(COOKIE, token, max_age=svc.SESSION_HOURS * 3600, httponly=True,
                    samesite="strict", secure=secure, path="/")
    return resp


@api("/api/logout", ["POST"])
def logout(ctx, body):
    svc.logout(ctx.user, ctx.token)
    resp = JSONResponse({"ok": True})
    resp.delete_cookie(COOKIE, path="/")
    return resp


@api("/api/me", ["GET"])
def me(ctx, body):
    return {"user": ctx.user, "demo": svc.is_demo()}


@api("/api/health", ["GET"], public=True)
def health(ctx, body):
    return {"status": "ok"}


# ---------------------------------------------------------------- tickets
@api("/api/tickets", ["GET"])
def tickets_list(ctx, body):
    return {"tickets": svc.list_tickets(ctx.user)}


@api("/api/tickets", ["POST"], model=sch.TicketIn, limit=("ticket", 20, 60))
def tickets_create(ctx, body):
    t = svc.create_ticket(ctx.user, body.description, body.asset, body.category,
                          body.requester_name, body.requester_email, body.channel)
    return {"ticket": t}, 201


@api("/api/tickets/{tid}/priority", ["PATCH"], roles=STAFF, model=sch.PriorityIn)
def tickets_priority(ctx, body):
    return {"ticket": svc.set_priority(ctx.user, _int(ctx.params["tid"]), body.priority, body.reason)}


@api("/api/tickets/{tid}/warning-seen", ["POST"], roles=STAFF, model=sch.WarningSeenIn, limit=("attest", 30, 60))
def tickets_warning_seen(ctx, body):
    return svc.record_warning_seen(ctx.user, _int(ctx.params["tid"]), body.version)


@api("/api/tickets/{tid}/attestation", ["POST"], roles=STAFF, model=sch.AttestationIn, limit=("attest", 30, 60))
def tickets_attest(ctx, body):
    return {"attestation": svc.record_attestation(ctx.user, _int(ctx.params["tid"]), body.choice)}, 201


@api("/api/tickets/{tid}/attestation", ["GET"], roles=STAFF)
def tickets_attestation_get(ctx, body):
    return {"attestation": svc.get_attestation(ctx.user, _int(ctx.params["tid"]))}


@api("/api/tickets/{tid}/status", ["POST"], roles=STAFF, model=sch.StatusIn)
def tickets_status(ctx, body):
    return {"ticket": svc.set_status(ctx.user, _int(ctx.params["tid"]), body.status)}


@api("/api/suggest", ["GET"], limit=("suggest", 60, 60))
def suggest(ctx, body):
    return svc.suggest(ctx.user, ctx.query.get("text", "")[:2000])


# ---------------------------------------------------------------- missions
@api("/api/missions", ["GET"])
def missions_list(ctx, body):
    return {"missions": svc.list_missions(ctx.user)}


@api("/api/runs", ["POST"], model=sch.RunIn, limit=("run", 20, 60))
def runs_start(ctx, body):
    return {"run": svc.start_run(ctx.user, body.mission_id, body.params, body.ticket_id, body.demo_outcome)}, 201


@api("/api/diagnose", ["POST"], model=sch.RunIn, limit=("diagnose", 30, 60))
def diagnose(ctx, body):
    return svc.diagnose(ctx.user, body.mission_id, body.params, body.demo_outcome)


@api("/api/runs/{rid}", ["GET"])
def runs_get(ctx, body):
    return {"run": svc.get_run(ctx.user, _int(ctx.params["rid"]))}


@api("/api/runs/{rid}/approve", ["POST"], roles=STAFF, limit=("approve", 30, 60))
def runs_approve(ctx, body):
    return {"run": svc.approve_run(ctx.user, _int(ctx.params["rid"]))}


@api("/api/runs/{rid}/reject", ["POST"], roles=STAFF)
def runs_reject(ctx, body):
    return {"run": svc.reject_run(ctx.user, _int(ctx.params["rid"]))}


# ---------------------------------------------------------------- audit & reports
@api("/api/audit", ["GET"], roles=STAFF)
def audit_list(ctx, body):
    return {"entries": svc.audit_list(ctx.user, ctx.query.get("limit", 200))}


@api("/api/audit/verify", ["GET"], roles=STAFF)
def audit_verify(ctx, body):
    return svc.audit_verify(ctx.user)


@api("/api/reports/roi", ["GET"], roles=("lead",))
def roi(ctx, body):
    return svc.roi_report(ctx.user)


# ---------------------------------------------------------------- app shell
class Guard(BaseHTTPMiddleware):
    """CSRF defence for the JSON API + security headers on every response."""
    async def dispatch(self, request, call_next):
        path = request.url.path
        if path.startswith("/api/") and request.method not in ("GET", "HEAD", "OPTIONS"):
            origin = request.headers.get("origin")
            if request.headers.get("x-requested-with") != "VeloDesk" or \
                    (origin and urlparse(origin).netloc != request.headers.get("host", "")):
                return JSONResponse({"detail": "Cross-site request blocked"}, status_code=403)
        resp = await call_next(request)
        resp.headers["Content-Security-Policy"] = CSP
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Cache-Control"] = "no-store" if path.startswith("/api/") else "no-cache"
        return resp


async def index(request):
    return FileResponse(os.path.join(STATIC_DIR, "index.html"))


@asynccontextmanager
async def lifespan(app):
    db.check_config()
    db.init_db()
    creds = db.seed_if_empty()
    n = svc.recover_interrupted()
    if n:
        print("  Recovered %d interrupted run(s): check their targets manually." % n)
    if creds:
        print("\n  VeloDesk IT - first start. Demo accounts (shown ONCE, change them):")
        for email, role, pw in creds:
            print("    %-24s %-11s %s" % (email, role, pw))
        print("  Lost them?  python -m backend.database reset-password EMAIL\n")
    print("  Mode: %s" % ("DEMO (simulated actions)" if svc.is_demo() else "PRODUCTION (real execution: missions 2 and 18 only)"))
    if db.user_count() == 0:
        print('  No users yet. Create the first lead:  python -m backend.database create-user 1 EMAIL "Full Name" lead')
    yield


app = Starlette(
    routes=[Route("/", index)] + ROUTES + [Mount("/static", app=StaticFiles(directory=STATIC_DIR), name="static")],
    middleware=[Middleware(Guard)],
    lifespan=lifespan,
)
