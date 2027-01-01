"""Console accounts: users, roles, TOTP two-factor, lockout, temporary accounts.

Rules:
  - every account must enroll an authenticator app (TOTP, RFC 6238) before it can sign in
  - a TOTP code can be used once (replay protection via the last accepted time step)
  - 3 failed passwords or codes within 15 minutes lock the account for 15 minutes
  - unknown usernames and wrong passwords get the same answer, after the same amount of work
Roles:
  admin   everything, including the Users tab
  viewer  read-only: can look at every tab; every change is refused by the server
Temporary accounts are always viewers, expire on their own, and can be revoked at any time.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import io
import re
import secrets
import struct
import time
import uuid

ROLES = ("admin", "viewer")
LOCK_ATTEMPTS, LOCK_WINDOW, LOCK_TIME = 3, 15 * 60, 15 * 60
TEMP_DURATIONS = {"1h": 3600, "24h": 86400, "7d": 7 * 86400}
USERNAME_RE = re.compile(r"[a-z0-9][a-z0-9._-]{2,31}")
MIN_PW = 12
ISSUER = "Aegida"

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
  id TEXT PRIMARY KEY, username TEXT NOT NULL UNIQUE COLLATE NOCASE, pw_hash TEXT NOT NULL,
  role TEXT NOT NULL, totp_secret TEXT NOT NULL DEFAULT '', totp_last_step INTEGER NOT NULL DEFAULT 0,
  must_change_pw INTEGER NOT NULL DEFAULT 0, temporary INTEGER NOT NULL DEFAULT 0, expires_at REAL,
  disabled INTEGER NOT NULL DEFAULT 0, failed INTEGER NOT NULL DEFAULT 0, first_fail REAL NOT NULL DEFAULT 0,
  locked_until REAL NOT NULL DEFAULT 0, created_at REAL, created_by TEXT, last_login REAL, note TEXT DEFAULT '');
"""


class AuthError(Exception):
    pass


# ------------------------------------------------------------------ passwords
def _kdf(alg: str, pw: str, salt: bytes) -> bytes:
    if alg == "scrypt":
        return hashlib.scrypt(pw.encode(), salt=salt, n=2 ** 14, r=8, p=1, dklen=32)
    return hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, 600_000)


def hash_pw(pw: str) -> str:
    alg = "scrypt" if hasattr(hashlib, "scrypt") else "pbkdf2"
    salt = secrets.token_bytes(16)
    return f"{alg}${salt.hex()}${_kdf(alg, pw, salt).hex()}"


def check_pw(pw: str, stored: str) -> bool:
    try:
        alg, salt, dk = stored.split("$")
    except ValueError:
        return False
    return hmac.compare_digest(_kdf(alg, pw, bytes.fromhex(salt)).hex(), dk)


_DUMMY = None


def _dummy_hash() -> str:
    global _DUMMY
    if _DUMMY is None:
        _DUMMY = hash_pw(secrets.token_urlsafe(16))
    return _DUMMY


def new_password() -> str:
    """Random one-time password, easy to read aloud: 4 groups of 4 (no 0/O/1/l)."""
    alphabet = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    return "-".join("".join(secrets.choice(alphabet) for _ in range(4)) for _ in range(4))


def password_problem(pw: str, username: str) -> str | None:
    if len(pw) < MIN_PW:
        return f"password must be at least {MIN_PW} characters"
    if username and username.lower() in pw.lower():
        return "password can't contain the username"
    if len(set(pw)) < 6:
        return "password is too repetitive"
    return None


# ------------------------------------------------------------------ TOTP (RFC 6238, SHA-1, 6 digits, 30 s)
def new_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode()


def totp_at(secret: str, step: int) -> str:
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    mac = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    o = mac[-1] & 0x0F
    return f"{(struct.unpack('>I', mac[o:o + 4])[0] & 0x7FFFFFFF) % 1_000_000:06d}"


def totp_verify(secret: str, code: str, last_step: int, now: float | None = None) -> int | None:
    """Accept the current step +/- 1 (clock drift). Returns the step used, or None.
    A step at or below last_step is refused, so a code can't be replayed."""
    code = re.sub(r"\s", "", str(code or ""))
    if not re.fullmatch(r"\d{6}", code) or not secret:
        return None
    cur = int((now if now is not None else time.time()) // 30)
    for step in (cur - 1, cur, cur + 1):
        if step > last_step and hmac.compare_digest(totp_at(secret, step), code):
            return step
    return None


def otpauth_uri(secret: str, username: str, label: str = ISSUER) -> str:
    from urllib.parse import quote
    return (f"otpauth://totp/{quote(label)}:{quote(username)}?secret={secret}"
            f"&issuer={quote(label)}&algorithm=SHA1&digits=6&period=30")


def qr_svg_data_uri(text: str) -> str | None:
    """QR code as a data: URI (SVG). Needs the optional 'qrcode' package; None if it's missing."""
    try:
        import qrcode
        import qrcode.image.svg
    except ImportError:
        return None
    img = qrcode.make(text, image_factory=qrcode.image.svg.SvgPathFillImage, box_size=8, border=2)
    buf = io.BytesIO()
    img.save(buf)
    return "data:image/svg+xml;base64," + base64.b64encode(buf.getvalue()).decode()


# ------------------------------------------------------------------ storage
def ensure_schema(db) -> None:
    db.con.executescript(SCHEMA)
    # one-time migration: the old single admin password becomes user "admin", who must enroll 2FA next sign-in
    if not db.q("SELECT 1 FROM users LIMIT 1"):
        old = db.get_setting("admin_pw")
        if old:
            db.x("INSERT INTO users(id,username,pw_hash,role,created_at,created_by) VALUES(?,?,?,?,?,?)",
                 (uuid.uuid4().hex[:12], "admin", old, "admin", time.time(), "migration"))
            db.audit("system", "user_migrated", {"username": "admin", "note": "2FA enrollment required"})


def any_users(db) -> bool:
    return bool(db.q("SELECT 1 FROM users LIMIT 1"))


def get(db, uid: str) -> dict | None:
    r = db.q("SELECT * FROM users WHERE id=?", (uid,))
    return r[0] if r else None


def by_name(db, username: str) -> dict | None:
    r = db.q("SELECT * FROM users WHERE username=?", (str(username or "").strip().lower(),))
    return r[0] if r else None


def status(u: dict, now: float | None = None) -> str:
    now = now if now is not None else time.time()
    if u["disabled"]:
        return "disabled"
    if u["temporary"] and u["expires_at"] and u["expires_at"] <= now:
        return "expired"
    if u["locked_until"] > now:
        return "locked"
    if not u["totp_secret"]:
        return "2fa pending"
    return "active"


def usable(u: dict | None, now: float | None = None) -> bool:
    return bool(u) and status(u, now) in ("active", "2fa pending", "locked")


def public(u: dict) -> dict:
    """What the GUI may see about an account: never hashes or secrets."""
    return {"id": u["id"], "username": u["username"], "role": u["role"], "temporary": bool(u["temporary"]),
            "expires_at": u["expires_at"], "status": status(u), "two_factor": bool(u["totp_secret"]),
            "created_at": u["created_at"], "created_by": u["created_by"], "last_login": u["last_login"],
            "note": u["note"] or ""}


def record_failure(db, u: dict, what: str, ip: str) -> bool:
    """Count a failed password/code. Returns True if this failure locked the account."""
    now = time.time()
    fails, first = (u["failed"], u["first_fail"]) if now - u["first_fail"] <= LOCK_WINDOW else (0, now)
    fails += 1
    lock = now + LOCK_TIME if fails >= LOCK_ATTEMPTS else 0
    db.x("UPDATE users SET failed=?, first_fail=?, locked_until=? WHERE id=?",
         (0 if lock else fails, first, lock or u["locked_until"], u["id"]))
    db.audit(f"user:{u['username']}", f"{what}_failed", {"ip": ip, "failures": fails})
    if lock:
        db.audit(f"user:{u['username']}", "account_locked", {"ip": ip, "minutes": LOCK_TIME // 60})
    return bool(lock)


def clear_failures(db, uid: str) -> None:
    db.x("UPDATE users SET failed=0, first_fail=0, locked_until=0 WHERE id=?", (uid,))


def authenticate(db, username: str, pw: str, ip: str) -> dict:
    """Password step. Raises AuthError with a message safe to show (no username enumeration)."""
    u = by_name(db, username)
    if not u:
        check_pw(pw, _dummy_hash())                 # same work as a real check
        db.audit("anonymous", "login_failed", {"ip": ip, "reason": "bad credentials"})
        raise AuthError("wrong username or password")
    if u["locked_until"] > time.time():
        db.audit(f"user:{u['username']}", "login_refused", {"ip": ip, "reason": "locked"})
        raise AuthError("too many failed attempts; this account is locked for 15 minutes")
    if not check_pw(pw, u["pw_hash"]):
        locked = record_failure(db, u, "login", ip)
        raise AuthError("too many failed attempts; this account is locked for 15 minutes" if locked
                        else "wrong username or password")
    st = status(u)
    if st in ("disabled", "expired"):            # only said after a correct password
        db.audit(f"user:{u['username']}", "login_refused", {"ip": ip, "reason": st})
        raise AuthError("this account has expired" if st == "expired" else "this account is disabled")
    return u


def create(db, username: str, role: str, duration: str, actor: str, note: str = "") -> tuple[dict, str]:
    username = str(username or "").strip().lower()
    if not USERNAME_RE.fullmatch(username):
        raise AuthError("username: 3-32 characters, lowercase letters, digits, dot, dash, underscore")
    if by_name(db, username):
        raise AuthError("that username is taken")
    temporary = duration != "permanent"
    if temporary:
        if duration not in TEMP_DURATIONS:
            raise AuthError("pick 1h, 24h, 7d or permanent")
        role = "viewer"                         # temporary accounts are always read-only
    elif role not in ROLES:
        raise AuthError("bad role")
    pw = new_password()
    uid = uuid.uuid4().hex[:12]
    now = time.time()
    db.x("INSERT INTO users(id,username,pw_hash,role,must_change_pw,temporary,expires_at,created_at,created_by,note) "
         "VALUES(?,?,?,?,?,?,?,?,?,?)",
         (uid, username, hash_pw(pw), role, 0 if temporary else 1, int(temporary),
          now + TEMP_DURATIONS[duration] if temporary else None, now, actor, str(note or "")[:200]))
    db.audit(actor, "user_created", {"username": username, "role": role, "temporary": temporary,
                                     "duration": duration})
    return get(db, uid), pw


def active_admins(db, exclude: str | None = None) -> int:
    return sum(1 for u in db.q("SELECT * FROM users WHERE role='admin'")
               if u["id"] != exclude and status(u) in ("active", "locked", "2fa pending"))
