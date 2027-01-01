"""HTTPS to a router with a pinned certificate.

Routers use self-signed certificates, so normal verification can't work. Instead of turning checks off, the first
successful login records the certificate's sha256 (trust on first use, done by you running `routers --login`), and
every later request must present the same certificate or it is refused before anything is sent.
"""
from __future__ import annotations

import hashlib
import http.client
import socket
import ssl


class RouterHTTPError(Exception):
    pass


class PinMismatch(RouterHTTPError):
    pass


def _ctx() -> ssl.SSLContext:
    c = ssl.create_default_context()
    c.check_hostname = False
    c.verify_mode = ssl.CERT_NONE         # identity comes from the pin below, not from a CA
    c.minimum_version = ssl.TLSVersion.TLSv1_2
    return c


def request(host: str, path: str, body: bytes | None = None, headers: dict | None = None, method: str = "POST",
            pin: str | None = None, port: int = 443, timeout: float = 20.0) -> tuple[int, dict, bytes, str]:
    """Returns (status, headers, body, cert_sha256). With pin set, refuses a different certificate before sending."""
    conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=_ctx())
    try:
        conn.connect()
        der = conn.sock.getpeercert(binary_form=True) or b""
        fp = hashlib.sha256(der).hexdigest()
        if pin and fp != pin:
            raise PinMismatch(f"{host} presented a different certificate than the one pinned at login "
                              f"(was {pin[:16]}…, now {fp[:16]}…). If you reset or replaced the router, run "
                              f"`sudo aegida-agent routers --login {host}` again; otherwise something may be "
                              "intercepting traffic to it.")
        conn.request(method, path, body=body, headers={"User-Agent": "aegida-agent", **(headers or {})})
        r = conn.getresponse()
        data = r.read(8 << 20)
        return r.status, {k.lower(): v for k, v in r.getheaders()}, data, fp
    except PinMismatch:
        raise
    except (OSError, socket.timeout, ssl.SSLError, http.client.HTTPException) as e:
        raise RouterHTTPError(f"{host}: {type(e).__name__}: {e}") from None
    finally:
        conn.close()
