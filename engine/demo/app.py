"""Bundled demo target for ``ptai demo`` — one app, vulnerabilities on or off.

``make_app(vulnerable=True)`` serves a small web app with planted, oracle-
verifiable flaws (reflected XSS, open redirect, SQL injection, path traversal).
``make_app(vulnerable=False)`` serves the SAME routes correctly hardened.

Running ptai against both is the "prove it yourself" demo: every flaw is caught
and oracle-verified on the vulnerable build, and the hardened build — same
routes, same shapes — produces zero vulnerability findings. The point is that
the only difference is the fix, so a skeptic can watch the findings appear and
disappear with the vulnerability, not because the tool decided to be quiet.

This ships with the package (it is the demo's target), so it must stay
dependency-light: standard library plus aiohttp, which ptai already requires.
"""
from __future__ import annotations

import html
import shutil
import sqlite3
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

from aiohttp import web

_SECURE_HEADERS = {
    "Content-Security-Policy": "default-src 'self'",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Server": "demo",
}


def _users_db() -> sqlite3.Connection:
    con = sqlite3.connect(":memory:", check_same_thread=False)
    con.execute("CREATE TABLE users (id INTEGER, email TEXT, password TEXT)")
    con.executemany(
        "INSERT INTO users (id, email, password) VALUES (?, ?, ?)",
        [(1, "admin@demo.local", "s3cret-admin"), (2, "alice@demo.local", "alice-pw")],
    )
    con.commit()
    return con


def make_app(vulnerable: bool = True) -> web.Application:
    con = _users_db()
    # A small file tree of its own. Three levels above the uploads is an etc/passwd
    # for the planted path traversal, because Windows has no real one.
    root = Path(tempfile.mkdtemp(prefix="ptai-demo-"))
    upload_dir = root / "var" / "www" / "uploads"
    upload_dir.mkdir(parents=True)
    (root / "etc").mkdir()
    (root / "etc" / "passwd").write_text("root:x:0:0:root:/root:/bin/bash\ndemo:x:1000:1000::/home/demo:/bin/sh\n", encoding="utf-8")

    @web.middleware
    async def _headers(request: web.Request, handler):
        try:
            resp = await handler(request)
        except web.HTTPException as exc:
            if not vulnerable:
                for key, value in _SECURE_HEADERS.items():
                    exc.headers[key] = value
            raise
        if not vulnerable:
            for key, value in _SECURE_HEADERS.items():
                resp.headers[key] = value
        return resp

    async def index(_request: web.Request) -> web.Response:
        return web.Response(
            text="<html><body><h1>ptai demo target</h1></body></html>",
            content_type="text/html",
        )

    async def search(request: web.Request) -> web.Response:
        # Vulnerable: reflect the query UNESCAPED (reflected XSS). Hardened:
        # HTML-escape it, so the same payload round-trips inert.
        q = request.query.get("q", "")
        body = q if vulnerable else html.escape(q)
        return web.Response(
            text=f"<html><body>Results for: {body}</body></html>",
            content_type="text/html",
        )

    async def go(request: web.Request) -> web.Response:
        target = (
            request.query.get("url") or request.query.get("to")
            or request.query.get("redirect") or request.query.get("redirect_to") or "/"
        )
        if vulnerable:
            # Open redirect: trusts an attacker-controlled destination.
            raise web.HTTPFound(location=target)
        parts = urlsplit(target)
        if parts.scheme or parts.netloc:
            return web.json_response({"error": "external redirect refused"}, status=400)
        raise web.HTTPFound(location="/" + target.lstrip("/"))

    async def login(request: web.Request) -> web.Response:
        data = (await request.json()) if request.content_type == "application/json" \
            else dict(await request.post())
        email = str(data.get("email", ""))
        password = str(data.get("password", ""))
        if vulnerable:
            # SQL injection: credentials interpolated straight into the query.
            sql = f"SELECT id, email FROM users WHERE email = '{email}' AND password = '{password}'"
            try:
                row = con.execute(sql).fetchone()
            except sqlite3.Error as exc:
                return web.json_response({"error": f"SQLITE_ERROR: {exc}", "sql": sql}, status=500)
        else:
            row = con.execute(
                "SELECT id, email FROM users WHERE email = ? AND password = ?",
                (email, password),
            ).fetchone()
        if row is None:
            return web.json_response({"error": "bad credentials"}, status=401)
        return web.json_response({"ok": True, "user_id": row[0]})

    async def files_serve(request: web.Request) -> web.Response:
        name = request.query.get("name", "")
        if not name:
            return web.json_response({"error": "missing name"}, status=400)
        if not vulnerable and ("/" in name or "\\" in name or ".." in name):
            return web.json_response({"error": "invalid filename"}, status=400)
        # Vulnerable: pathlib appends literally, so ../ in name escapes the dir.
        target = upload_dir / name
        try:
            return web.Response(body=target.open("rb").read(),
                                content_type="application/octet-stream")
        except (FileNotFoundError, IsADirectoryError):
            return web.json_response({"error": "not found"}, status=404)
        except OSError:
            return web.json_response({"error": "cannot read"}, status=500)

    async def remove_files(_app: web.Application) -> None:
        shutil.rmtree(root, ignore_errors=True)

    app = web.Application(middlewares=[_headers])
    app.on_cleanup.append(remove_files)
    app.router.add_get("/", index)
    app.router.add_get("/search", search)
    app.router.add_get("/go", go)
    app.router.add_post("/auth/login", login)
    app.router.add_get("/files", files_serve)
    return app
