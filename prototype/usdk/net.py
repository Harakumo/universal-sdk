"""A minimal HTTPS client (standard library only).

Each worker thread keeps one open connection per host and reuses it, which saves a
TLS handshake per package: a real win when a project has hundreds of packages.
"""
import http.client
import os
import ssl
import threading
import urllib.parse

USER_AGENT = "usdk-prototype/0.1"
stats = {"requests": 0, "bytes": 0}
_stats_lock = threading.Lock()
_local = threading.local()
_context = None


class FetchError(Exception):
    pass


def _ssl_context():
    global _context
    if _context is None:
        ctx = ssl.create_default_context()
        paths = ssl.get_default_verify_paths()
        has_cafile = bool(paths.cafile and os.path.exists(paths.cafile))
        has_capath = bool(paths.capath and os.path.isdir(paths.capath) and os.listdir(paths.capath))
        if not (has_cafile or has_capath) and os.path.exists("/etc/ssl/cert.pem"):
            ctx.load_verify_locations("/etc/ssl/cert.pem")  # some Python builds ship without CA certs
        _context = ctx
    return _context


def _connection(scheme, host):
    conns = getattr(_local, "conns", None)
    if conns is None:
        conns = _local.conns = {}
    conn = conns.get((scheme, host))
    if conn is None:
        if scheme == "https":
            conn = http.client.HTTPSConnection(host, timeout=60, context=_ssl_context())
        else:
            conn = http.client.HTTPConnection(host, timeout=60)
        conns[(scheme, host)] = conn
    return conn


def get(url, retries=3):
    """GET a URL and return the body, retrying network hiccups and server errors."""
    for attempt in range(retries + 1):
        parts = urllib.parse.urlsplit(url)
        conn = _connection(parts.scheme, parts.netloc)
        target = parts.path + (f"?{parts.query}" if parts.query else "")
        try:
            conn.request("GET", target, headers={"User-Agent": USER_AGENT})
            resp = conn.getresponse()
            body = resp.read()
        except (OSError, http.client.HTTPException) as exc:
            conn.close()
            _local.conns.pop((parts.scheme, parts.netloc), None)
            if attempt == retries:
                raise FetchError(f"GET {url} failed: {exc}") from exc
            continue
        if resp.status in (301, 302, 303, 307, 308) and resp.getheader("Location"):
            url = urllib.parse.urljoin(url, resp.getheader("Location"))
            continue
        if resp.status >= 500 and attempt < retries:
            continue
        if resp.status != 200:
            raise FetchError(f"GET {url} failed with HTTP {resp.status}")
        with _stats_lock:
            stats["requests"] += 1
            stats["bytes"] += len(body)
        return body
    raise FetchError(f"GET {url} failed after {retries + 1} attempts")
