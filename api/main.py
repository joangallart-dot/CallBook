import base64
import hashlib
import ipaddress
import hmac
import json
import math
import os
import re
import secrets
import tempfile
import threading
import time
import uuid
import xml.etree.ElementTree as ET
from pathlib import Path

import requests
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, PlainTextResponse

load_dotenv()

VERSION = "5.9.13"
QRZ_USER = os.getenv("QRZ_USER", "").strip()
QRZ_PASS = os.getenv("QRZ_PASS", "").strip()
USER_AGENT = os.getenv("USER_AGENT", "CallBook/5.9.13").strip() or "CallBook/5.9.13"
GEOCODER_URL = os.getenv(
    "GEOCODER_URL", "https://nominatim.openstreetmap.org/search"
).strip()
DATA_FILE = Path(os.getenv("DATA_FILE", "/data/contacts.json"))
DATA_DIR = DATA_FILE.parent
USERS_FILE = Path(os.getenv("USERS_FILE", str(DATA_DIR / "users.json")))
SESSIONS_FILE = Path(os.getenv("SESSIONS_FILE", str(DATA_DIR / "sessions.json")))
REGISTRATION_FILE = Path(
    os.getenv("REGISTRATION_FILE", str(DATA_DIR / "registration-requests.json"))
)
COOKIE_SECURE = os.getenv("COOKIE_SECURE", "false").strip().lower() in ("1", "true", "yes")
SESSION_COOKIE = "callbook_session"
SESSION_TTL_SECONDS = 30 * 24 * 60 * 60
SESSION_IDLE_TIMEOUT_SECONDS = 15 * 60
ADMIN_SESSION_IDLE_TIMEOUT_SECONDS = 12 * 60 * 60
PRESENCE_WINDOW_SECONDS = 120
PRESENCE_WRITE_INTERVAL_SECONDS = 20
ROLES = {"admin", "control", "collaborator", "user"}
PASSWORD_ITERATIONS = 600_000
REGISTRATION_TTL_SECONDS = 30 * 24 * 60 * 60
MAX_PENDING_REGISTRATIONS = 100

app = FastAPI(title="CallBook API", version=VERSION)

_lock = threading.RLock()
_qrz_lock = threading.Lock()
_qrz_session = None
_geocode_cache = {}
_login_attempts = {}
_registration_attempts = {}
_external_attempts = {}

CALLSIGN_RE = re.compile(r"^[A-Z0-9]{1,3}[0-9][A-Z0-9]{0,4}(/[A-Z0-9]{1,4})?$")
ACCOUNT_RE = re.compile(r"^[A-Z0-9]{2,10}(/[A-Z0-9]{1,4})?$")
LOCATOR_RE = re.compile(r"^$|^[A-R]{2}[0-9]{2}([A-X]{2}([0-9]{2})?)?$")
DATE_RE = re.compile(r"^$|^\d{4}-\d{2}-\d{2}$")
TIME_RE = re.compile(r"^$|^\d{2}:\d{2}(:\d{2})?$")
MAX_CONTACTS = 20000
MAX_PAYLOAD_BYTES = 10 * 1024 * 1024
CONTACT_STRING_LIMITS = {
    "qra": 120,
    "name": 120,
    "city": 120,
    "locator": 10,
    "mode": 20,
    "contactDate": 10,
    "timeOn": 8,
    "rstSent": 10,
    "rstReceived": 10,
    "notes": 2000,
    "band": 10,
    "display_name": 250,
}


# ---------------------------------------------------------------------------
# Fitxers de dades
# ---------------------------------------------------------------------------

def _read_json(path, default):
    if not path.exists():
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise HTTPException(status_code=500, detail="No se pudieron leer los datos del servidor") from exc


def _write_json(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=path.stem + "-", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as tmp:
            json.dump(data, tmp, ensure_ascii=False, indent=2)
            tmp.write("\n")
            tmp.flush()
            os.fsync(tmp.fileno())
        os.replace(tmp_name, path)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    finally:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)


def _read_contacts():
    data = _read_json(DATA_FILE, [])
    if not isinstance(data, list):
        raise HTTPException(status_code=500, detail="El libro de guardia tiene un formato no válido")
    return data


def _read_users():
    data = _read_json(USERS_FILE, [])
    return data if isinstance(data, list) else []


def _read_sessions():
    data = _read_json(SESSIONS_FILE, {})
    return data if isinstance(data, dict) else {}


def _read_registration_requests():
    data = _read_json(REGISTRATION_FILE, [])
    if not isinstance(data, list):
        return []
    now = int(time.time())
    return [
        item for item in data
        if isinstance(item, dict)
        and int(item.get("expiresAt", now + 1)) > now
    ]


def _public_registration_request(item):
    return {
        "callsign": item.get("callsign", ""),
        "displayName": item.get("displayName", ""),
        "locator": item.get("locator", ""),
        "message": item.get("message", ""),
        "status": item.get("status", "pending"),
        "requestedAt": item.get("requestedAt"),
        "expiresAt": item.get("expiresAt"),
    }


async def _json_body(request, allow_list=False):
    body = await request.body()
    if len(body) > MAX_PAYLOAD_BYTES:
        raise HTTPException(status_code=413, detail="La petición es demasiado grande")
    try:
        data = json.loads(body or b"{}")
    except json.JSONDecodeError as exc:
        raise HTTPException(status_code=422, detail="JSON no válido") from exc
    if not isinstance(data, dict) and not (allow_list and isinstance(data, list)):
        raise HTTPException(status_code=422, detail="Se esperaba un objeto JSON")
    return data


# ---------------------------------------------------------------------------
# Usuaris, contrasenyes i sessions
# ---------------------------------------------------------------------------

def _normalise_account(value):
    return str(value or "").strip().upper()


def _validate_account(callsign):
    if not ACCOUNT_RE.match(callsign):
        raise HTTPException(status_code=422, detail="Indicativo de usuario no válido")
    return callsign


def _validate_password(password):
    if not isinstance(password, str) or len(password) < 10:
        raise HTTPException(status_code=422, detail="La contraseña debe tener al menos 10 caracteres")
    if len(password) > 200:
        raise HTTPException(status_code=422, detail="La contraseña es demasiado larga")
    return password


def _hash_password(password):
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, PASSWORD_ITERATIONS
    )
    return {
        "passwordIterations": PASSWORD_ITERATIONS,
        "passwordSalt": base64.b64encode(salt).decode("ascii"),
        "passwordHash": base64.b64encode(digest).decode("ascii"),
    }


def _check_password(user, password):
    try:
        salt = base64.b64decode(user["passwordSalt"])
        expected = base64.b64decode(user["passwordHash"])
        iterations = int(user.get("passwordIterations", PASSWORD_ITERATIONS))
    except Exception:
        return False
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return hmac.compare_digest(digest, expected)


def _public_user(user):
    return {
        "callsign": user.get("callsign", ""),
        "displayName": user.get("displayName", ""),
        "locator": user.get("locator", ""),
        "role": user.get("role") if user.get("role") in ROLES else "user",
        "active": bool(user.get("active", True)),
        "createdAt": user.get("createdAt"),
    }


def _find_user(users, callsign):
    return next((u for u in users if u.get("callsign") == callsign), None)


def _session_hash(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _request_is_https(request):
    forwarded_proto = request.headers.get("x-forwarded-proto", "")
    first_proto = forwarded_proto.split(",", 1)[0].strip().lower()
    return COOKIE_SECURE or request.url.scheme == "https" or first_proto == "https"


def _client_ip(request):
    # nginx només passa X-Forwarded-For quan la petició ve de Tailscale
    # Funnel. Funnel afegeix la IP real del visitant al final de la llista,
    # així que cal fer servir l'última entrada: la primera la podria haver
    # inventat el mateix visitant per esquivar el límit d'intents.
    forwarded_for = request.headers.get("x-forwarded-for", "")
    last_ip = forwarded_for.rsplit(",", 1)[-1].strip()
    try:
        return str(ipaddress.ip_address(last_ip))
    except ValueError:
        return request.client.host if request.client else "unknown"


def _create_session(response, callsign, request):
    token = secrets.token_urlsafe(32)
    now = int(time.time())
    with _lock:
        sessions = _read_sessions()
        sessions = {
            key: value
            for key, value in sessions.items()
            if isinstance(value, dict) and int(value.get("expiresAt", 0)) > now
        }
        # Cada equip/navegador té la seva sessió: entrar des d'un altre
        # equip no tanca ni bloqueja la sessió anterior.
        sessions[_session_hash(token)] = {
            "callsign": callsign,
            "createdAt": now,
            "lastSeenAt": now,
            "expiresAt": now + SESSION_TTL_SECONDS,
        }
        _write_json(SESSIONS_FILE, sessions)
    response.set_cookie(
        SESSION_COOKIE,
        token,
        max_age=SESSION_TTL_SECONDS,
        httponly=True,
        secure=_request_is_https(request),
        samesite="lax",
        path="/",
    )


def _current_user(request, required=True):
    token = request.cookies.get(SESSION_COOKIE, "")
    if not token:
        if required:
            raise HTTPException(status_code=401, detail="Inicia sesión para continuar")
        return None
    now = int(time.time())
    with _lock:
        sessions = _read_sessions()
        session = sessions.get(_session_hash(token))
        if not session or int(session.get("expiresAt", 0)) <= now:
            if required:
                raise HTTPException(status_code=401, detail="La sesión ha caducado")
            return None
        user = _find_user(_read_users(), session.get("callsign", ""))
        last_seen = int(session.get("lastSeenAt", session.get("createdAt", 0)) or 0)
        # L'administrador té 12 hores d'inactivitat perquè pugui deixar
        # la pàgina oberta esperant sol·licituds d'accés; la resta de
        # rols es tanquen als 15 minuts, com sempre.
        idle_timeout = (
            ADMIN_SESSION_IDLE_TIMEOUT_SECONDS
            if user and user.get("role") == "admin"
            else SESSION_IDLE_TIMEOUT_SECONDS
        )
        if now - last_seen > idle_timeout:
            sessions.pop(_session_hash(token), None)
            _write_json(SESSIONS_FILE, sessions)
            if required:
                raise HTTPException(
                    status_code=401,
                    detail="Sesión cerrada por inactividad; inicia sesión de nuevo",
                )
            return None
        if user and user.get("active", True):
            # El batec automàtic de presència (/api/health sense capçalera
            # d'activitat) no allarga la sessió: només ho fa l'activitat
            # real de l'usuari a la pàgina o qualsevol altra acció. El
            # batec sí que actualitza la presència (connectat ara).
            is_activity = (
                request.headers.get("x-callbook-activity") == "1"
                or request.url.path != "/api/health"
            )
            presence_at = int(session.get("presenceAt", 0) or 0)
            changed = False
            if is_activity and now - last_seen >= PRESENCE_WRITE_INTERVAL_SECONDS:
                session["lastSeenAt"] = now
                changed = True
            if now - presence_at >= PRESENCE_WRITE_INTERVAL_SECONDS:
                session["presenceAt"] = now
                changed = True
            if changed:
                sessions[_session_hash(token)] = session
                _write_json(SESSIONS_FILE, sessions)
    if not user or not user.get("active", True):
        if required:
            raise HTTPException(status_code=401, detail="Usuario no activo")
        return None
    return user


def _presence_stats(users, sessions, now=None):
    """Usuaris registrats i connectats ara (activitat en els últims 2 min)."""
    now = int(time.time()) if now is None else int(now)
    active_callsigns = {
        user.get("callsign")
        for user in users
        if user.get("active", True) and user.get("callsign")
    }
    connected = sorted(
        {
            session.get("callsign")
            for session in sessions.values()
            if isinstance(session, dict)
            and session.get("callsign") in active_callsigns
            and int(session.get("expiresAt", 0)) > now
            and now
            - max(
                int(session.get("lastSeenAt", session.get("createdAt", 0)) or 0),
                int(session.get("presenceAt", 0) or 0),
            )
            <= PRESENCE_WINDOW_SECONDS
        }
    )
    return {
        "registeredUsers": len(users),
        "activeUsers": len(active_callsigns),
        "connectedUsers": len(connected),
        "connectedCallsigns": connected,
    }


def _role(user):
    return user.get("role") if user.get("role") in ROLES else "user"


def _require_admin(request):
    user = _current_user(request)
    if _role(user) != "admin":
        raise HTTPException(status_code=403, detail="Solo el administrador puede hacer esto")
    return user


def _require_control_or_admin(request):
    """Control i Administrador: veure usuaris/connectats i aprovar accessos."""
    user = _current_user(request)
    if _role(user) not in {"admin", "control"}:
        raise HTTPException(status_code=403, detail="No tienes permiso para hacer esto")
    return user


def _can_modify_all(user):
    return _role(user) in {"admin", "collaborator"}


def _login_rate_key(request, callsign):
    return (_client_ip(request), callsign)


def _check_login_rate(request, callsign):
    # Només compten els intents fallits. Abans també comptaven les entrades
    # correctes, i entrar/tancar diverses vegades (o canviar d'equip des de
    # la mateixa IP) podia bloquejar l'accés durant 15 minuts.
    now = time.time()
    key = _login_rate_key(request, callsign)
    attempts = [stamp for stamp in _login_attempts.get(key, []) if now - stamp < 15 * 60]
    _login_attempts[key] = attempts
    account_attempts = [
        stamp
        for (ip, account), stamps in list(_login_attempts.items())
        if account == callsign
        for stamp in stamps
        if now - stamp < 15 * 60
    ]
    if len(attempts) >= 10 or len(account_attempts) >= 30:
        raise HTTPException(status_code=429, detail="Demasiados intentos; espera unos minutos")


def _record_login_failure(request, callsign):
    key = _login_rate_key(request, callsign)
    _login_attempts.setdefault(key, []).append(time.time())


def _clear_login_failures(request, callsign):
    _login_attempts.pop(_login_rate_key(request, callsign), None)


def _check_registration_rate(request):
    now = time.time()
    client = _client_ip(request)
    attempts = [
        stamp for stamp in _registration_attempts.get(client, [])
        if now - stamp < 60 * 60
    ]
    if len(attempts) >= 20:
        raise HTTPException(
            status_code=429,
            detail="Demasiadas solicitudes; espera una hora o contacta con el administrador",
        )
    attempts.append(now)
    _registration_attempts[client] = attempts


def _check_external_rate(callsign, kind, limit=30):
    now = time.time()
    key = (kind, callsign)
    attempts = [stamp for stamp in _external_attempts.get(key, []) if now - stamp < 60]
    if len(attempts) >= limit:
        raise HTTPException(status_code=429, detail="Demasiadas consultas; espera un minuto")
    attempts.append(now)
    _external_attempts[key] = attempts


def _make_user(payload, role="user"):
    callsign = _validate_account(_normalise_account(payload.get("callsign")))
    password = _validate_password(payload.get("password", ""))
    locator = str(payload.get("locator", "")).strip().upper()
    if not LOCATOR_RE.match(locator):
        raise HTTPException(status_code=422, detail="Locator no válido")
    user = {
        "callsign": callsign,
        "displayName": str(payload.get("displayName", "")).strip()[:120],
        "locator": locator,
        "role": role if role in ROLES else "user",
        "active": True,
        "createdAt": int(time.time()),
    }
    user.update(_hash_password(password))
    return user


@app.get("/api/health")
def health(request: Request):
    with _lock:
        users = _read_users()
        contacts = _read_contacts()
    user = _current_user(request, required=False)
    result = {
        "ok": True,
        "version": VERSION,
        "setupRequired": len(users) == 0,
        "authenticated": bool(user),
    }
    if user:
        result.update(
            {
                "contacts": len(contacts),
                "qrzConfigured": bool(QRZ_USER and QRZ_PASS),
                "user": _public_user(user),
            }
        )
        if _role(user) in {"admin", "control"}:
            with _lock:
                result["pendingRegistrations"] = sum(
                    1 for item in _read_registration_requests()
                    if item.get("status") == "pending"
                )
                result.update(_presence_stats(_read_users(), _read_sessions()))
    return result


@app.post("/api/setup")
async def setup(request: Request):
    payload = await _json_body(request)
    with _lock:
        users = _read_users()
        if users:
            raise HTTPException(status_code=409, detail="El administrador ya está creado")
        user = _make_user(payload, role="admin")
        _write_json(USERS_FILE, [user])
    response = JSONResponse({"ok": True, "user": _public_user(user)})
    _create_session(response, user["callsign"], request)
    return response


@app.post("/api/login")
async def login(request: Request):
    payload = await _json_body(request)
    callsign = _normalise_account(payload.get("callsign"))
    password = str(payload.get("password", ""))
    _check_login_rate(request, callsign)
    with _lock:
        user = _find_user(_read_users(), callsign)
        registration = next(
            (
                item for item in _read_registration_requests()
                if item.get("callsign") == callsign
            ),
            None,
        )
    if not user and registration:
        if registration.get("status") == "pending" and _check_password(registration, password):
            raise HTTPException(
                status_code=403,
                detail="Tu solicitud está pendiente de aprobación por el administrador",
            )
        if registration.get("status") == "rejected" and _check_password(registration, password):
            raise HTTPException(
                status_code=403,
                detail="Tu solicitud fue rechazada; contacta con el administrador",
            )
    if not user or not user.get("active", True) or not _check_password(user, password):
        _record_login_failure(request, callsign)
        raise HTTPException(status_code=401, detail="Indicativo o contraseña incorrectos")
    _clear_login_failures(request, callsign)
    response = JSONResponse({"ok": True, "user": _public_user(user)})
    _create_session(response, callsign, request)
    return response


@app.post("/api/register")
async def register(request: Request):
    """Sol·licitud pública de compte; no dona accés fins que l'admin aprova."""
    payload = await _json_body(request)
    _check_registration_rate(request)
    callsign = _validate_account(_normalise_account(payload.get("callsign")))
    password = _validate_password(payload.get("password", ""))
    locator = str(payload.get("locator", "")).strip().upper()
    if not LOCATOR_RE.match(locator):
        raise HTTPException(status_code=422, detail="Locator no válido")
    now = int(time.time())
    registration = {
        "callsign": callsign,
        "displayName": str(payload.get("displayName", "")).strip()[:120],
        "locator": locator,
        "message": str(payload.get("message", "")).strip()[:500],
        "status": "pending",
        "requestedAt": now,
        "expiresAt": now + REGISTRATION_TTL_SECONDS,
    }
    registration.update(_hash_password(password))
    with _lock:
        users = _read_users()
        if not users:
            raise HTTPException(
                status_code=409,
                detail="Primero debe crearse la cuenta de administrador",
            )
        requests_list = _read_registration_requests()
        existing = next(
            (item for item in requests_list if item.get("callsign") == callsign),
            None,
        )
        if _find_user(users, callsign) or (
            existing and existing.get("status") == "pending"
        ):
            # Resposta genèrica: no revelar si l'indicatiu ja té compte
            # o una sol·licitud pendent.
            return {
                "ok": True,
                "status": "pending",
                "message": "Solicitud enviada. Podrás entrar cuando el administrador la apruebe.",
            }
        pending = [item for item in requests_list if item.get("status") == "pending"]
        if len(pending) >= MAX_PENDING_REGISTRATIONS:
            raise HTTPException(
                status_code=429,
                detail="Hay demasiadas solicitudes pendientes; contacta con el administrador",
            )
        # Una sol·licitud rebutjada anterior se substitueix per la nova.
        requests_list = [
            item for item in requests_list if item.get("callsign") != callsign
        ]
        requests_list.append(registration)
        _write_json(REGISTRATION_FILE, requests_list)
    return {
        "ok": True,
        "status": "pending",
        "message": "Solicitud enviada. Podrás entrar cuando el administrador la apruebe.",
    }


@app.get("/api/admin/registration-requests")
def admin_registration_requests(request: Request):
    _require_control_or_admin(request)
    with _lock:
        requests_list = [
            _public_registration_request(item)
            for item in _read_registration_requests()
            if item.get("status") == "pending"
        ]
    requests_list.sort(key=lambda item: item.get("requestedAt") or 0)
    return {"requests": requests_list}


@app.post("/api/admin/registration-requests/{callsign}/approve")
def admin_approve_registration(callsign: str, request: Request):
    _require_control_or_admin(request)
    callsign = _normalise_account(callsign)
    with _lock:
        users = _read_users()
        if _find_user(users, callsign):
            raise HTTPException(status_code=409, detail="Ese indicativo ya tiene usuario")
        requests_list = _read_registration_requests()
        registration = next(
            (
                item for item in requests_list
                if item.get("callsign") == callsign
                and item.get("status") == "pending"
            ),
            None,
        )
        if not registration:
            raise HTTPException(status_code=404, detail="Solicitud no encontrada")
        user = {
            "callsign": callsign,
            "displayName": registration.get("displayName", ""),
            "locator": registration.get("locator", ""),
            "role": "user",
            "active": True,
            "createdAt": int(time.time()),
            "passwordIterations": registration.get("passwordIterations"),
            "passwordSalt": registration.get("passwordSalt"),
            "passwordHash": registration.get("passwordHash"),
        }
        users.append(user)
        requests_list = [
            item for item in requests_list if item.get("callsign") != callsign
        ]
        _write_json(USERS_FILE, users)
        _write_json(REGISTRATION_FILE, requests_list)
    return {"ok": True, "user": _public_user(user)}


@app.post("/api/admin/registration-requests/{callsign}/reject")
def admin_reject_registration(callsign: str, request: Request):
    _require_control_or_admin(request)
    callsign = _normalise_account(callsign)
    now = int(time.time())
    with _lock:
        requests_list = _read_registration_requests()
        registration = next(
            (
                item for item in requests_list
                if item.get("callsign") == callsign
                and item.get("status") == "pending"
            ),
            None,
        )
        if not registration:
            raise HTTPException(status_code=404, detail="Solicitud no encontrada")
        # Es conserva l'estat uns dies perquè la persona ho sàpiga en
        # intentar entrar amb la seva contrasenya; el hash es conserva
        # només per poder verificar-la sense revelar res a tercers.
        registration = {
            "callsign": callsign,
            "displayName": registration.get("displayName", ""),
            "locator": registration.get("locator", ""),
            "message": registration.get("message", ""),
            "status": "rejected",
            "requestedAt": registration.get("requestedAt"),
            "rejectedAt": now,
            "expiresAt": now + REGISTRATION_TTL_SECONDS,
            "passwordIterations": registration.get("passwordIterations"),
            "passwordSalt": registration.get("passwordSalt"),
            "passwordHash": registration.get("passwordHash"),
        }
        requests_list = [
            item for item in requests_list if item.get("callsign") != callsign
        ]
        requests_list.append(registration)
        _write_json(REGISTRATION_FILE, requests_list)
    return {"ok": True, "status": "rejected"}


@app.post("/api/logout")
def logout(request: Request):
    token = request.cookies.get(SESSION_COOKIE, "")
    if token:
        with _lock:
            sessions = _read_sessions()
            sessions.pop(_session_hash(token), None)
            _write_json(SESSIONS_FILE, sessions)
    response = JSONResponse({"ok": True})
    response.delete_cookie(SESSION_COOKIE, path="/", httponly=True, secure=_request_is_https(request), samesite="lax")
    return response


@app.get("/api/me")
def me(request: Request):
    return {"user": _public_user(_current_user(request))}


@app.put("/api/me")
async def update_me(request: Request):
    current = _current_user(request)
    payload = await _json_body(request)
    locator = str(payload.get("locator", current.get("locator", ""))).strip().upper()
    if not LOCATOR_RE.match(locator):
        raise HTTPException(status_code=422, detail="Locator no válido")
    with _lock:
        users = _read_users()
        user = _find_user(users, current["callsign"])
        user["displayName"] = str(payload.get("displayName", user.get("displayName", ""))).strip()[:120]
        user["locator"] = locator
        _write_json(USERS_FILE, users)
    return {"ok": True, "user": _public_user(user)}


@app.post("/api/change-password")
async def change_password(request: Request):
    current = _current_user(request)
    payload = await _json_body(request)
    _check_login_rate(request, current["callsign"])
    if not _check_password(current, str(payload.get("currentPassword", ""))):
        _record_login_failure(request, current["callsign"])
        raise HTTPException(status_code=401, detail="La contraseña actual no es correcta")
    new_password = _validate_password(payload.get("newPassword", ""))
    current_token_hash = _session_hash(request.cookies.get(SESSION_COOKIE, ""))
    with _lock:
        users = _read_users()
        user = _find_user(users, current["callsign"])
        user.update(_hash_password(new_password))
        _write_json(USERS_FILE, users)
        sessions = _read_sessions()
        sessions = {
            key: value
            for key, value in sessions.items()
            if value.get("callsign") != current["callsign"] or key == current_token_hash
        }
        _write_json(SESSIONS_FILE, sessions)
    return {"ok": True}


@app.get("/api/admin/users")
def admin_users(request: Request):
    _require_control_or_admin(request)
    with _lock:
        return {"users": [_public_user(user) for user in _read_users()]}


@app.post("/api/admin/users")
async def admin_create_user(request: Request):
    _require_admin(request)
    payload = await _json_body(request)
    role = payload.get("role") if payload.get("role") in ROLES else "user"
    user = _make_user(payload, role=role)
    with _lock:
        users = _read_users()
        if _find_user(users, user["callsign"]):
            raise HTTPException(status_code=409, detail="Ese indicativo ya tiene usuario")
        users.append(user)
        _write_json(USERS_FILE, users)
        requests_list = [
            item for item in _read_registration_requests()
            if item.get("callsign") != user["callsign"]
        ]
        _write_json(REGISTRATION_FILE, requests_list)
    return {"ok": True, "user": _public_user(user)}


@app.post("/api/admin/users/{callsign}/reset-password")
async def admin_reset_password(callsign: str, request: Request):
    _require_admin(request)
    payload = await _json_body(request)
    password = _validate_password(payload.get("password", ""))
    callsign = _normalise_account(callsign)
    with _lock:
        users = _read_users()
        user = _find_user(users, callsign)
        if not user:
            raise HTTPException(status_code=404, detail="Usuario no encontrado")
        user.update(_hash_password(password))
        _write_json(USERS_FILE, users)
        sessions = {
            key: value
            for key, value in _read_sessions().items()
            if value.get("callsign") != callsign
        }
        _write_json(SESSIONS_FILE, sessions)
    return {"ok": True}


@app.post("/api/admin/users/{callsign}/active")
async def admin_set_active(callsign: str, request: Request):
    admin = _require_admin(request)
    payload = await _json_body(request)
    active = bool(payload.get("active"))
    callsign = _normalise_account(callsign)
    if callsign == admin["callsign"] and not active:
        raise HTTPException(status_code=422, detail="No puedes desactivarte a ti mismo")
    with _lock:
        users = _read_users()
        user = _find_user(users, callsign)
        if not user:
            raise HTTPException(status_code=404, detail="Usuario no encontrado")
        if not active and user.get("role") == "admin":
            active_admins = [
                item for item in users
                if item.get("role") == "admin" and item.get("active", True)
            ]
            if len(active_admins) <= 1:
                raise HTTPException(status_code=422, detail="Debe quedar al menos un administrador activo")
        user["active"] = active
        _write_json(USERS_FILE, users)
        if not active:
            sessions = {
                key: value
                for key, value in _read_sessions().items()
                if value.get("callsign") != callsign
            }
            _write_json(SESSIONS_FILE, sessions)
    return {"ok": True, "user": _public_user(user)}


@app.post("/api/admin/users/{callsign}/role")
async def admin_set_role(callsign: str, request: Request):
    admin = _require_admin(request)
    payload = await _json_body(request)
    role = payload.get("role")
    if role not in ROLES:
        raise HTTPException(status_code=422, detail="Rol no válido")
    callsign = _normalise_account(callsign)
    if callsign == admin["callsign"] and role != "admin":
        raise HTTPException(status_code=422, detail="No puedes quitarte el rol de administrador")
    with _lock:
        users = _read_users()
        user = _find_user(users, callsign)
        if not user:
            raise HTTPException(status_code=404, detail="Usuario no encontrado")
        if _role(user) == "admin" and role != "admin":
            active_admins = [
                item for item in users
                if _role(item) == "admin" and item.get("active", True)
            ]
            if len(active_admins) <= 1:
                raise HTTPException(status_code=422, detail="Debe quedar al menos un administrador activo")
        user["role"] = role
        _write_json(USERS_FILE, users)
    return {"ok": True, "user": _public_user(user)}


@app.post("/api/admin/users/{callsign}/profile")
async def admin_update_profile(callsign: str, request: Request):
    """L'administrador pot corregir el nom i el locator d'un usuari."""
    _require_admin(request)
    payload = await _json_body(request)
    callsign = _normalise_account(callsign)
    display_name = str(payload.get("displayName", "")).strip()[:120]
    locator = str(payload.get("locator", "")).strip().upper()
    if locator and not LOCATOR_RE.match(locator):
        raise HTTPException(status_code=422, detail="Locator no válido")
    with _lock:
        users = _read_users()
        user = _find_user(users, callsign)
        if not user:
            raise HTTPException(status_code=404, detail="Usuario no encontrado")
        user["displayName"] = display_name
        user["locator"] = locator
        _write_json(USERS_FILE, users)
    return {"ok": True, "user": _public_user(user)}


# ---------------------------------------------------------------------------
# Contactes compartits, propietat individual
# ---------------------------------------------------------------------------

def _as_float(value):
    if value in (None, ""):
        return None
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    # Sense això, "nan"/"inf" es desarien al fitxer i el deixarien
    # il·legible per al navegador per a tots els usuaris.
    return number if math.isfinite(number) else None


def _bounded_float(value, low, high):
    number = _as_float(value)
    if number is None:
        return None
    return number if low <= number <= high else None


def _owner_of(contact):
    return _normalise_account(contact.get("ownerCallsign") or contact.get("operator"))


def _normalise_contact(raw, owner, existing=None):
    if not isinstance(raw, dict):
        raise HTTPException(status_code=422, detail="Cada contacto debe ser un objeto JSON")
    callsign = str(raw.get("callsign", "")).strip().upper()
    if not CALLSIGN_RE.match(callsign):
        raise HTTPException(status_code=422, detail="Hay un contacto sin indicativo válido")

    contact = {}
    for field, limit in CONTACT_STRING_LIMITS.items():
        value = raw.get(field, "")
        contact[field] = str(value or "").strip()[:limit]
    contact["locator"] = contact["locator"].upper()
    contact["mode"] = contact["mode"].upper()
    contact["timeOn"] = contact["timeOn"][:5]
    if contact["locator"] and not LOCATOR_RE.match(contact["locator"]):
        raise HTTPException(status_code=422, detail="Locator no válido")
    if not DATE_RE.match(contact["contactDate"]):
        raise HTTPException(status_code=422, detail="Fecha no válida")
    if not TIME_RE.match(contact["timeOn"]):
        raise HTTPException(status_code=422, detail="Hora no válida")

    contact.update(
        {
            "id": str((existing or {}).get("id") or raw.get("id") or uuid.uuid4())[:64],
            "callsign": callsign,
            "frequency": _bounded_float(raw.get("frequency"), 0, 100000),
            "lat": _bounded_float(raw.get("lat"), -90, 90),
            "lon": _bounded_float(raw.get("lon"), -180, 180),
            "operator": owner,
            "ownerCallsign": owner,
            "cached": bool(raw.get("cached", True)),
            "lastAccess": int(time.time() * 1000),
            "createdAt": (existing or {}).get("createdAt") or int(time.time()),
            "updatedAt": int(time.time()),
        }
    )
    return contact


def _visible_contact(contact, current_callsign, current_role="user"):
    """Tothom veu el QSO; les notes, el propietari, Admin i Col·laborador."""
    result = dict(contact)
    owner = _owner_of(result)
    result["operator"] = owner
    result["ownerCallsign"] = owner
    result["mine"] = owner == current_callsign
    result["canEdit"] = current_role != "control" and (result["mine"] or current_role in {"admin", "collaborator"})
    if not result["canEdit"]:
        result["notes"] = ""
        result.pop("display_name", None)
    return result


@app.get("/api/contacts")
def get_contacts(request: Request, limit: int = 200, offset: int = 0, mine: bool = False):
    user = _current_user(request)
    limit = max(1, min(limit, 200))
    offset = max(0, offset)
    with _lock:
        contacts = _read_contacts()
    if mine:
        contacts = [item for item in contacts if _owner_of(item) == user["callsign"]]
    contacts = sorted(
        contacts,
        key=lambda item: (
            str(item.get("contactDate", "")),
            str(item.get("timeOn", "")),
            int(item.get("lastAccess", 0) or 0),
        ),
        reverse=True,
    )
    page = contacts[offset:offset + limit]
    return {
        "contacts": [_visible_contact(item, user["callsign"], _role(user)) for item in page],
        "total": len(contacts),
        "limit": limit,
        "offset": offset,
    }


@app.post("/api/contacts")
async def create_contact(request: Request):
    user = _current_user(request)
    if _role(user) == "control":
        raise HTTPException(status_code=403, detail="El rol Control no puede modificar datos")
    payload = await _json_body(request)
    contact = _normalise_contact(payload, user["callsign"])
    with _lock:
        contacts = _read_contacts()
        if len(contacts) >= MAX_CONTACTS:
            raise HTTPException(status_code=413, detail="El libro de guardia es demasiado grande")
        if any(str(item.get("id")) == contact["id"] for item in contacts):
            contact["id"] = str(uuid.uuid4())
        contacts.append(contact)
        _write_json(DATA_FILE, contacts)
    return {"ok": True, "contact": _visible_contact(contact, user["callsign"], _role(user))}


@app.put("/api/contacts/{contact_id}")
async def update_contact(contact_id: str, request: Request):
    user = _current_user(request)
    payload = await _json_body(request)
    with _lock:
        contacts = _read_contacts()
        index = next(
            (i for i, item in enumerate(contacts) if str(item.get("id")) == contact_id),
            None,
        )
        if index is None:
            raise HTTPException(status_code=404, detail="Contacto no encontrado")
        owner = _owner_of(contacts[index])
        if _role(user) == "control" or (owner != user["callsign"] and not _can_modify_all(user)):
            raise HTTPException(status_code=403, detail="Solo puedes editar tus contactos")
        contact = _normalise_contact(payload, owner, existing=contacts[index])
        contacts[index] = contact
        _write_json(DATA_FILE, contacts)
    return {"ok": True, "contact": _visible_contact(contact, user["callsign"], _role(user))}


@app.delete("/api/contacts/{contact_id}")
def delete_contact(contact_id: str, request: Request):
    user = _current_user(request)
    with _lock:
        contacts = _read_contacts()
        index = next(
            (i for i, item in enumerate(contacts) if str(item.get("id")) == contact_id),
            None,
        )
        if index is None:
            raise HTTPException(status_code=404, detail="Contacto no encontrado")
        if _role(user) == "control" or (_owner_of(contacts[index]) != user["callsign"] and not _can_modify_all(user)):
            raise HTTPException(status_code=403, detail="Solo puedes borrar tus contactos")
        contacts.pop(index)
        _write_json(DATA_FILE, contacts)
    return {"ok": True}


@app.post("/api/import")
async def import_contacts(request: Request):
    user = _current_user(request)
    if _role(user) == "control":
        raise HTTPException(status_code=403, detail="El rol Control no puede modificar datos")
    payload = await _json_body(request, allow_list=True)
    imported = payload.get("contacts") if isinstance(payload, dict) else payload
    if not isinstance(imported, list) or len(imported) > MAX_CONTACTS:
        raise HTTPException(status_code=422, detail="Se esperaba una lista de contactos válida")

    def key_of(item):
        return "|".join(
            str(item.get(field, "") or "")
            for field in ("callsign", "contactDate", "timeOn", "frequency", "mode")
        ) + "|" + _owner_of(item)

    with _lock:
        contacts = _read_contacts()
        existing = {key_of(item) for item in contacts if _owner_of(item) == user["callsign"]}
        count = duplicates = skipped = 0
        for raw in imported:
            try:
                # La propietat la imposa el servidor: importar mai crea
                # contactes a nom d'un altre usuari.
                contact = _normalise_contact(raw, user["callsign"])
            except HTTPException:
                skipped += 1
                continue
            key = key_of(contact)
            if key in existing:
                duplicates += 1
                continue
            if any(str(item.get("id")) == contact["id"] for item in contacts):
                contact["id"] = str(uuid.uuid4())
            existing.add(key)
            contacts.append(contact)
            count += 1
            if len(contacts) >= MAX_CONTACTS:
                break
        _write_json(DATA_FILE, contacts)
    return {"ok": True, "imported": count, "duplicates": duplicates, "skipped": skipped}


def _own_contacts(callsign):
    with _lock:
        contacts = _read_contacts()
    return [item for item in contacts if _owner_of(item) == callsign]


@app.get("/api/export/json")
def export_json(request: Request):
    """Exportació imposada al servidor: només els contactes de qui demana."""
    user = _current_user(request)
    contacts = _own_contacts(user["callsign"])
    filename = f"callbook_{user['callsign'].replace('/', '-')}.json"
    return JSONResponse(
        contacts,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


def _adif_field(tag, value):
    if value in (None, ""):
        return ""
    text = str(value)
    return f"<{tag}:{len(text.encode('utf-8'))}>{text}\n"


def _band_name(frequency):
    bands = [
        ("160m", 1.8, 2.0), ("80m", 3.5, 4.0), ("40m", 7.0, 7.3),
        ("30m", 10.1, 10.15), ("20m", 14.0, 14.35), ("17m", 18.068, 18.168),
        ("15m", 21.0, 21.45), ("12m", 24.89, 24.99), ("10m", 28.0, 29.7),
        ("6m", 50.0, 54.0), ("2m", 144.0, 148.0), ("70cm", 430.0, 440.0),
    ]
    if frequency is None:
        return ""
    return next((name for name, low, high in bands if low <= frequency <= high), "")


@app.get("/api/export/adif")
def export_adif(request: Request):
    user = _current_user(request)
    contacts = _own_contacts(user["callsign"])
    adif = "CallBook ADIF export v5.9.13\n<ADIF_VER:5>3.1.4\n<PROGRAMID:8>CallBook\n<EOH>\n"
    for contact in contacts:
        full_name = " ".join(
            part for part in (contact.get("qra"), contact.get("name")) if part
        ).strip()
        adif += _adif_field("CALL", contact.get("callsign"))
        if contact.get("contactDate"):
            adif += _adif_field("QSO_DATE", str(contact["contactDate"]).replace("-", ""))
        if contact.get("timeOn"):
            adif += _adif_field("TIME_ON", str(contact["timeOn"]).replace(":", ""))
        adif += _adif_field("FREQ", contact.get("frequency"))
        adif += _adif_field("BAND", contact.get("band") or _band_name(contact.get("frequency")))
        adif += _adif_field("MODE", contact.get("mode"))
        adif += _adif_field("RST_SENT", contact.get("rstSent"))
        adif += _adif_field("RST_RCVD", contact.get("rstReceived"))
        adif += _adif_field("QTH", contact.get("city"))
        adif += _adif_field("GRIDSQUARE", contact.get("locator"))
        adif += _adif_field("NAME", full_name)
        adif += _adif_field("COMMENT", contact.get("notes"))
        adif += _adif_field("OPERATOR", user["callsign"])
        adif += _adif_field("STATION_CALLSIGN", user["callsign"])
        adif += "<EOR>\n"
    filename = f"callbook_{user['callsign'].replace('/', '-')}.adi"
    return PlainTextResponse(
        adif,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


# ---------------------------------------------------------------------------
# Geocodificació i QRZ, només per a usuaris identificats
# ---------------------------------------------------------------------------

@app.get("/api/geocode")
def geocode(city: str, request: Request):
    user = _current_user(request)
    _check_external_rate(user["callsign"], "geocode", limit=30)
    city = city.strip()
    if not city or len(city) > 120:
        raise HTTPException(status_code=400, detail="Ciudad no válida")
    cache_key = city.casefold()
    if cache_key in _geocode_cache:
        return _geocode_cache[cache_key]
    try:
        response = requests.get(
            GEOCODER_URL,
            params={"q": city, "format": "jsonv2", "limit": 1},
            headers={"User-Agent": USER_AGENT},
            timeout=10,
        )
        response.raise_for_status()
        results = response.json()
    except (requests.RequestException, ValueError) as exc:
        raise HTTPException(status_code=502, detail="No se pudo geocodificar la ciudad") from exc
    if not results:
        raise HTTPException(status_code=404, detail="Ciudad no encontrada")
    first = results[0]
    result = {
        "lat": _as_float(first.get("lat")),
        "lon": _as_float(first.get("lon")),
        "display_name": first.get("display_name", city),
    }
    if result["lat"] is None or result["lon"] is None:
        raise HTTPException(status_code=502, detail="Respuesta de geocodificación no válida")
    if len(_geocode_cache) >= 500:
        _geocode_cache.pop(next(iter(_geocode_cache)), None)
    _geocode_cache[cache_key] = result
    return result



def _xml_local_name(tag):
    return str(tag).rsplit('}', 1)[-1].casefold()


def _xml_find(root, name):
    """Troba un element XML ignorant el namespace de QRZ."""
    wanted = name.casefold()
    for element in root.iter():
        if _xml_local_name(element.tag) == wanted:
            return element
    return None


def _xml_text(root, name):
    element = _xml_find(root, name)
    return (element.text or '').strip() if element is not None else ''


def _qrz_login():
    global _qrz_session
    if not QRZ_USER or not QRZ_PASS:
        raise HTTPException(status_code=503, detail="QRZ no está configurado en api/.env")
    try:
        response = requests.get(
            "https://xmldata.qrz.com/xml/current/",
            params={"username": QRZ_USER, "password": QRZ_PASS, "agent": "callbook-5.9.13"},
            headers={"User-Agent": USER_AGENT},
            timeout=10,
        )
        response.raise_for_status()
        root = ET.fromstring(response.content)
    except (requests.RequestException, ET.ParseError) as exc:
        raise HTTPException(status_code=502, detail="No se pudo conectar con QRZ") from exc
    key_text = _xml_text(root, "Key")
    if not key_text:
        error_text = _xml_text(root, "Error") or _xml_text(root, "Message")
        lowered = error_text.casefold()
        if "username/password incorrect" in lowered:
            detail = "QRZ: usuario o contraseña incorrectos en api/.env"
            if "blocked until" in lowered:
                detail += " (QRZ ha bloqueado temporalmente los intentos; espera unos minutos)"
        elif "subscription" in lowered:
            detail = "QRZ: la cuenta no tiene suscripción activa de datos XML"
        elif error_text:
            # L'error de QRZ no conté credencials; es mostra retallat per diagnosticar.
            detail = "QRZ rechazó el inicio de sesión: " + error_text[:180]
        else:
            detail = "QRZ rechazó el inicio de sesión"
        raise HTTPException(status_code=401, detail=detail)
    _qrz_session = key_text
    return _qrz_session


def _qrz_query(callsign, session):
    try:
        response = requests.get(
            "https://xmldata.qrz.com/xml/current/",
            params={"s": session, "callsign": callsign},
            headers={"User-Agent": USER_AGENT},
            timeout=10,
        )
        response.raise_for_status()
        root = ET.fromstring(response.content)
    except (requests.RequestException, ET.ParseError) as exc:
        raise HTTPException(status_code=502, detail="No se pudo consultar QRZ") from exc

    error_text = _xml_text(root, "Error")
    if error_text:
        lowered = error_text.casefold()
        if any(word in lowered for word in ("session", "timeout", "invalid key", "expired")):
            return None, "session"
        return None, "not_found"

    call = _xml_find(root, "Callsign")
    if call is None:
        return None, "not_found"

    def get(tag):
        return _xml_text(call, tag)

    first_name = get("fname")
    last_name = get("name")
    return {
        "callsign": get("call") or callsign,
        "qra": first_name,
        "fname": first_name,
        "lname": last_name,
        "name": last_name,
        "city": get("addr2") or get("state") or get("county"),
        "grid": get("grid"),
        "locator": get("grid"),
        "country": get("country"),
        "lat": _as_float(get("lat")),
        "lon": _as_float(get("lon")),
    }, None


@app.get("/api/qrz")
def api_qrz(callsign: str, request: Request):
    global _qrz_session
    user = _current_user(request)
    _check_external_rate(user["callsign"], "qrz", limit=30)
    callsign = callsign.strip().upper()
    if not CALLSIGN_RE.match(callsign):
        raise HTTPException(status_code=400, detail="Indicativo no válido")
    with _qrz_lock:
        session = _qrz_session or _qrz_login()
        data, error = _qrz_query(callsign, session)
        if error == "session":
            _qrz_session = None
            session = _qrz_login()
            data, error = _qrz_query(callsign, session)
    if not data:
        raise HTTPException(status_code=404, detail="No se encuentran los datos en QRZ")
    return data


@app.get("/")
def root():
    return {"ok": True, "version": VERSION}


@app.exception_handler(HTTPException)
async def http_exception_handler(request: Request, exc: HTTPException):
    return JSONResponse(status_code=exc.status_code, content={"detail": exc.detail})
