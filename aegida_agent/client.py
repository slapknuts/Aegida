"""Agent -> console HTTP client. Stdlib only.

TLS: the console uses a self-signed cert; the agent pins its SHA-256 fingerprint at enrollment
(shown in the web GUI) and refuses any other cert. No CA needed, and no MITM on the LAN.
"""
from __future__ import annotations

import hashlib
import http.client
import json
import re
import socket
import ssl
from urllib.parse import urlparse


class ConsoleError(Exception):
    pass


class Console:
    def __init__(self, url: str, token: str | None = None, fingerprint: str | None = None,
                 timeout: int = 20):
        self.u = urlparse(url.rstrip("/"))
        host = self.u.hostname or ""
        if self.u.scheme not in ("http", "https") or not host or not self.u.port:
            raise ConsoleError(f"bad console address '{url}'. Expected e.g. http://127.0.0.1:8765 "
                               "(on the Mac itself) or https://192.168.1.49:8766 (from the server)")
        if re.fullmatch(r"\d+\.\d+\.\d+\.\d+\.local", host):
            raise ConsoleError(f"'{host}' mixes an IP address with .local. Use just the IP "
                               f"({host[:-6]}) or the Mac's name (like macbook-pro.local), not both")
        self.token = token
        self.fp = (fingerprint or "").replace(":", "").lower() or None
        self.timeout = timeout
        if self.u.scheme == "https" and not self.fp:
            raise ConsoleError("https console requires a pinned certificate fingerprint")
        if self.u.scheme == "http" and self.u.hostname not in ("127.0.0.1", "localhost", "::1"):
            raise ConsoleError("refusing plain HTTP to a non-local console; use https + fingerprint")

    def _conn(self):
        if self.u.scheme == "https":
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE     # replaced by the explicit pin check below
            c = http.client.HTTPSConnection(self.u.hostname, self.u.port or 443, timeout=self.timeout, context=ctx)
            c.connect()
            der = c.sock.getpeercert(binary_form=True)
            got = hashlib.sha256(der).hexdigest()
            if got != self.fp:
                c.close()
                raise ConsoleError(f"console certificate fingerprint mismatch (got {got[:16]}...); "
                                   "possible MITM - not sending anything")
            return c
        return http.client.HTTPConnection(self.u.hostname, self.u.port or 80, timeout=self.timeout)

    def call(self, method: str, path: str, body: dict | None = None) -> dict:
        try:
            c = self._conn()
            headers = {"Content-Type": "application/json"}
            if self.token:
                headers["Authorization"] = f"Bearer {self.token}"
            c.request(method, path, body=json.dumps(body) if body is not None else None, headers=headers)
            r = c.getresponse()
            data = r.read()
            c.close()
        except socket.gaierror as e:
            raise ConsoleError(f"can't resolve '{self.u.hostname}'. Check the address; use an IP like "
                               "192.168.1.49 if the .local name doesn't work") from e
        except ConnectionRefusedError as e:
            raise ConsoleError(f"nothing is listening at {self.u.hostname}:{self.u.port}. Is the console "
                               "running? (Remote agents need it started with --agent-listen 0.0.0.0:8766)") from e
        except (TimeoutError, socket.timeout) as e:
            raise ConsoleError(f"timed out reaching {self.u.hostname}:{self.u.port}. Likely the Mac's "
                               "firewall or the Mac is asleep") from e
        except (OSError, http.client.HTTPException) as e:
            raise ConsoleError(f"console unreachable: {e}") from e
        if r.status >= 400:
            try:
                msg = json.loads(data).get("error") or data[:300].decode(errors="replace")
            except (ValueError, AttributeError):
                msg = data[:300].decode(errors="replace")
            if r.status == 403 and "enrollment code" in msg:
                msg += ". Codes work once and expire after 15 minutes; click '+ Add agent' for a new one"
            raise ConsoleError(f"console said: {msg} (HTTP {r.status})")
        return json.loads(data or b"{}")
