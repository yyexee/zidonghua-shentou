"""The scanners that need no external tool."""

from __future__ import annotations

import asyncio
import itertools
import socket
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch

import httpx
import pytest

from engine import scanners
from engine.http_client import reset_shared_pacing_state
from engine.orchestrator import engagement_context
from engine.scope import ScopeEnforcer, set_current_scope

# A shell page whose nonce changes with every request.
APP_SHELL = "<html><head><title>App</title></head>\n<body data-nonce={nonce}>\n" + "word " * 40 + "\n</body></html>"


class PatientClient(httpx.AsyncClient):
    """A busy machine can take longer to answer than the scanners wait."""

    async def send(self, request, **kwargs):
        if request.url.scheme == "http":
            request.extensions["timeout"] = dict.fromkeys(("connect", "read", "write", "pool"), 60)
        return await super().send(request, **kwargs)


def _site(monkeypatch, pages: dict[str, tuple[str, str]], catch_all: str = "") -> str:
    """A site in memory: the path scan sends its requests all at once, which a busy machine's sockets may stall."""
    count = itertools.count()

    def answer(request: httpx.Request) -> httpx.Response:
        kind, body = pages.get(request.url.path, ("text/html", catch_all.format(nonce=next(count))))
        return httpx.Response(200 if body else 404, headers={"content-type": kind}, text=body)

    real = httpx.AsyncClient
    monkeypatch.setattr(scanners.httpx, "AsyncClient", lambda **kw: real(transport=httpx.MockTransport(answer), follow_redirects=kw["follow_redirects"]))
    return "http://app.acme.test"


@pytest.fixture
def serve(monkeypatch):
    """Real servers, for what must be shown never to have been contacted."""
    monkeypatch.setattr(scanners.httpx, "AsyncClient", PatientClient)
    servers = []

    def start(pages: dict[str, tuple[str, str]], seen: list[str] | None = None) -> str:
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                if seen is not None:
                    seen.append(self.path)
                kind, body = pages.get(self.path, ("text/html", ""))
                if kind == "redirect":
                    self.send_response(302)
                    self.send_header("Location", body)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                self.send_response(200 if body else 404)
                self.send_header("Content-Type", kind)
                self.end_headers()
                self.wfile.write(body.encode())

            do_HEAD = do_GET  # noqa: N815

            def log_message(self, *args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        servers.append(server)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        # Security software can hold a new process's first connection for a minute.
        socket.create_connection(server.server_address, timeout=300).close()
        return f"http://127.0.0.1:{server.server_port}"

    yield start
    for server in servers:
        server.shutdown()
        server.server_close()


@pytest.mark.parametrize("catch_all", ["", APP_SHELL], ids=["plain", "single-page-app"])
async def test_the_path_scan_reports_real_files_and_not_a_catch_all_page(monkeypatch, catch_all):
    base = _site(monkeypatch, {"/.env": ("text/plain", "DB_PASSWORD=x"), "/actuator/health": ("application/json", '{"status":"UP"}')}, catch_all)
    findings = await scanners.scan_common_paths(base)
    assert {(f["target"].removeprefix(base), f["severity"]) for f in findings} == {("/.env", "critical"), ("/actuator/health", "info")}
    assert not any("response" in f for f in findings)


@pytest.mark.parametrize(("target", "asked"), [("/item?id=1", "/.env"), ("/shop/item.php?id=1#top", "/shop/.env"), ("/shop/?page=/x", "/shop/.env")])
async def test_the_path_scan_looks_beside_a_page_named_with_a_query(target, asked):
    async def fake(client, url, path):
        return {"found": path == "/.env", "target": url}

    with patch.object(scanners, "_check_path", fake):
        findings = await scanners.scan_common_paths("http://app.acme.test" + target)
    assert [f["target"] for f in findings] == ["http://app.acme.test" + asked]


@pytest.mark.parametrize("scan", ["scan_http_headers", "scan_secrets_in_response"])
@pytest.mark.parametrize(("scope", "bare"), [(["localhost"], False), (None, True)], ids=["scope", "no-scope"])
async def test_a_redirect_is_followed_only_to_a_host_in_bounds(serve, scan, scope, bare):
    seen: list[str] = []
    other = serve({"/in?state=x": ("text/html", "api_key = '" + "A1" * 12 + "'")}, seen=seen)
    here = serve({"/": ("redirect", "/login"), "/login": ("redirect", other + "/in?state=x")}).replace("127.0.0.1", "localhost")
    set_current_scope(ScopeEnforcer(allowed_targets=scope) if scope else None)

    findings = await getattr(scanners, scan)(here.removeprefix("http://") if bare else here)
    assert seen == []
    assert [(f["title"], f["severity"]) for f in findings] == [(f"Redirects to {other}, which was not scanned", "info")]
    assert "/in?state=x" in findings[0]["evidence"]

    set_current_scope(ScopeEnforcer(allowed_targets=["localhost", "127.0.0.1"]))
    findings = await getattr(scanners, scan)(here)
    assert seen == ["/in?state=x"]
    assert any(f["title"] in ("Missing Content-Security-Policy header", "Potential Generic API Key exposed") for f in findings)


@pytest.mark.parametrize("scan", ["scan_http_headers", "scan_secrets_in_response"])
async def test_nothing_is_sent_to_a_target_out_of_scope(serve, scan):
    seen: list[str] = []
    base = serve({}, seen=seen)
    set_current_scope(ScopeEnforcer(allowed_targets=["app.acme.test"]))
    findings = await getattr(scanners, scan)(base)
    assert (seen, [f["title"] for f in findings]) == ([], [f"Not scanned: {base}"])


@pytest.fixture
def silence(monkeypatch):
    """Nothing answers. Returns a list of what was tried."""
    tried = []

    def refuse(error):
        def contact(*args, **kwargs):
            tried.append(args)
            raise error
        return contact

    async def connect(host, port):
        refuse(socket.gaierror("no such name"))(host, port)

    real = httpx.AsyncClient
    monkeypatch.setattr(scanners.asyncio, "open_connection", connect)
    monkeypatch.setattr(scanners.socket, "create_connection", refuse(OSError("refused")))
    monkeypatch.setattr(scanners.socket, "getaddrinfo", refuse(socket.gaierror("no such name")))
    monkeypatch.setattr(scanners.httpx, "AsyncClient", lambda **kw: real(**kw, transport=httpx.MockTransport(refuse(httpx.ConnectError("refused")))))
    return tried


@pytest.mark.parametrize("scan", ["scan_ports", "check_ssl", "scan_common_paths", "check_dns"])
async def test_an_excluded_host_is_left_alone_by_every_scan(silence, scan):
    """Only the header and the secrets scan asked the scope."""
    set_current_scope(ScopeEnforcer(allowed_targets=["*.acme.test"], excluded_targets=["app.acme.test"]))
    findings = await getattr(scanners, scan)("http://app.acme.test")
    assert (silence, [f["title"] for f in findings]) == ([], ["Not scanned: http://app.acme.test"])


@pytest.mark.parametrize("scan,title", [
    ("scan_ports", "Port scan failed for app.acme.test"), ("scan_common_paths", "Path scan failed for http://app.acme.test"),
])
async def test_a_target_that_never_answered_does_not_read_as_clean(silence, scan, title):
    assert [f["title"] for f in await getattr(scanners, scan)("http://app.acme.test")] == [title]
    assert silence


async def test_a_secret_is_shown_in_full_not_just_the_word_that_matched(monkeypatch):
    key = "A1" * 12
    base = _site(monkeypatch, {"/": ("text/html", f"<script>api_key = '{key}'</script>")})
    findings = await scanners.scan_secrets_in_response(base + "/")
    assert [f["title"] for f in findings] == ["Potential Generic API Key exposed"]
    assert key in findings[0]["evidence"]


@pytest.mark.parametrize("scan_type", ["headers", "ssl", "paths", "secrets"])
async def test_one_scan_type_runs_on_a_bare_host(scan_type):
    names = {"headers": "scan_http_headers", "ssl": "check_ssl", "paths": "scan_common_paths", "secrets": "scan_secrets_in_response"}
    with patch.object(scanners, names[scan_type], return_value=[{"title": "x", "severity": "low"}]):
        result = await scanners.run_builtin_scan("app.acme.test", scan_type)
    assert (result["status"], result["findings_count"]) == ("complete", 1)


async def test_an_unknown_scan_type_is_an_error_not_a_clean_result():
    result = await scanners.run_builtin_scan("https://app.acme.test", "http")
    assert result["status"] == "error" and "ports" in result["error"]


@pytest.mark.parametrize("entry", ["check_ssl", "run_builtin_scan"])
async def test_the_tls_check_uses_the_port_the_target_names(entry):
    tried = {}
    for target in ("https://app.acme.test:8443/login", "app.acme.test:9443", "http://app.acme.test:8080", "app.acme.test"):
        with patch.object(scanners.socket, "create_connection", side_effect=OSError("refused")) as connect:
            await (scanners.check_ssl(target) if entry == "check_ssl" else scanners.run_builtin_scan(target, "ssl"))
        tried[target] = connect.call_args.args[0]
    assert [port for _, port in tried.values()] == [8443, 9443, 443, 443]
    assert {host for host, _ in tried.values()} == {"app.acme.test"}


async def test_the_port_scan_takes_a_url_and_checks_the_port_it_names():
    async def fake(host, port, *rest):
        return {"open": (host, port) == ("app.acme.test", 3001), "title": f"{host}:{port}"}

    with patch.object(scanners, "_check_port", fake):
        assert [f["title"] for f in await scanners.scan_ports("http://app.acme.test:3001/#/")] == ["app.acme.test:3001"]


# --- the engagement's rate ------------------------------------------------------


@pytest.fixture
def fresh_pacing():
    reset_shared_pacing_state()
    yield
    reset_shared_pacing_state()


@pytest.mark.needs_real_pacing
@pytest.mark.parametrize("scan,sent", [("scan_ports", 30), ("scan_common_paths", 40)])
async def test_a_scan_keeps_to_the_engagements_rate(monkeypatch, fresh_pacing, scan, sent):
    """Both sent everything at once, whatever the engagement declared."""
    times = []

    async def connect(host, port):
        times.append(time.monotonic())
        raise ConnectionRefusedError

    def answer(request):
        times.append(time.monotonic())
        return httpx.Response(404)

    real = httpx.AsyncClient
    monkeypatch.setattr(scanners.asyncio, "open_connection", connect)
    monkeypatch.setattr(scanners.httpx, "AsyncClient", lambda **kw: real(transport=httpx.MockTransport(answer)))
    args = [list(range(1, 31))] if scan == "scan_ports" else []
    with engagement_context({"id": "e", "target": "http://app.acme.test", "intensity": "aggressive", "program_rps": 20.0}):
        assert await getattr(scanners, scan)("http://app.acme.test", *args) == []
    assert len(times) >= sent
    assert times[-1] - times[0] >= (len(times) - 1) / 20 * 0.9


async def test_a_scan_the_target_stopped_does_not_read_as_clean(monkeypatch, fresh_pacing):
    seen = []

    def answer(request):
        seen.append(request.url.path)
        return httpx.Response(429, headers={"Retry-After": "86400"})

    real = httpx.AsyncClient
    monkeypatch.setattr(scanners.httpx, "AsyncClient", lambda **kw: real(transport=httpx.MockTransport(answer)))
    result = await scanners.run_builtin_scan("http://app.acme.test", "paths")
    assert len(seen) == 1
    assert result["status"] == "halted" and "asked to wait" in result["error"]
    assert [f["title"] for f in result["findings"]] == ["Scan stopped before it was finished: http://app.acme.test"]


# --- failures and blocking calls --------------------------------------------------


@pytest.mark.parametrize("error", [httpx.ConnectError, httpx.ReadError, httpx.RemoteProtocolError])
async def test_a_bare_host_that_fails_over_https_is_tried_over_http(monkeypatch, error):
    def answer(request):
        if request.url.scheme == "https":
            raise error("no tls here")
        return httpx.Response(200, text="api_key = '" + "A1" * 12 + "'")

    real = httpx.AsyncClient
    monkeypatch.setattr(scanners.httpx, "AsyncClient", lambda **kw: real(transport=httpx.MockTransport(answer)))
    assert [f["title"] for f in await scanners.scan_secrets_in_response("app.acme.test")] == ["Potential Generic API Key exposed"]


@pytest.mark.parametrize("cookies,secure,httponly", [
    (["session=abc; Path=/", "theme=1; Secure; HttpOnly"], "session", "session"),
    (["insecure_id=httponly; Path=/"], "insecure_id", "insecure_id"),
    (["session=abc; Secure; HttpOnly", "XSRF-TOKEN=1; Secure"], None, None),
    (["session=abc; secure; httponly"], None, None),
])
async def test_each_cookie_is_checked_for_its_own_flags(monkeypatch, cookies, secure, httponly):
    """The flags of one cookie, or its name, hid another cookie without them."""
    def answer(request):
        return httpx.Response(200, headers=[("Set-Cookie", c) for c in cookies])

    real = httpx.AsyncClient
    monkeypatch.setattr(scanners.httpx, "AsyncClient", lambda **kw: real(transport=httpx.MockTransport(answer)))
    found = {f["title"]: f["evidence"] for f in await scanners.scan_http_headers("https://app.acme.test") if "Cookie" in f["title"]}
    for flag, name in (("Secure", secure), ("HttpOnly", httponly)):
        evidence = found.get(f"Cookie missing {flag} flag")
        assert evidence == (name and f"Set-Cookie header missing {flag} attribute: {name}")


def _tls_server(tmp_path, lowest, highest) -> socket.socket:
    """A TLS server that accepts these versions. It ends when its socket is closed."""
    from datetime import datetime, timedelta

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "localhost")])
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(1)
        .not_valid_before(datetime(2020, 1, 1)).not_valid_after(datetime.now() + timedelta(days=90)).sign(key, hashes.SHA256())
    )
    pem = tmp_path / "server.pem"
    pem.write_bytes(cert.public_bytes(serialization.Encoding.PEM) + key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.set_ciphers("ALL:@SECLEVEL=0")
    context.minimum_version, context.maximum_version = lowest, highest
    context.load_cert_chain(pem)
    listener = socket.create_server(("127.0.0.1", 0))

    def answer():
        while True:
            try:
                sock, _ = listener.accept()
            except OSError:
                return
            try:
                context.wrap_socket(sock, server_side=True).close()
            except OSError:
                sock.close()

    threading.Thread(target=answer, daemon=True).start()
    return listener


@pytest.mark.skipif(not ssl.HAS_TLSv1_1, reason="this OpenSSL was built without TLS 1.1")
@pytest.mark.filterwarnings("ignore:ssl.TLSVersion:DeprecationWarning")
@pytest.mark.parametrize("lowest,highest,weak", [("TLSv1_1", "TLSv1_1", True), ("TLSv1_1", "TLSv1_3", True), ("TLSv1_2", "TLSv1_3", False)])
async def test_a_server_that_still_accepts_old_tls_is_reported(monkeypatch, tmp_path, lowest, highest, weak):
    """The normal handshake never goes below TLS 1.2, so this could not be found."""
    connect = socket.create_connection
    monkeypatch.setattr(scanners.socket, "create_connection", lambda address, timeout: connect(address, timeout=60))
    server = _tls_server(tmp_path, ssl.TLSVersion[lowest], ssl.TLSVersion[highest])
    try:
        titles = [f["title"] for f in await scanners.check_ssl(f"127.0.0.1:{server.getsockname()[1]}")]
    finally:
        server.close()
    assert ("Weak TLS version: TLSv1.1" in titles) is weak


@pytest.mark.parametrize("wildcard,expected", [(True, []), (False, ["Subdomain discovered: api.app.acme.test"])])
async def test_a_zone_that_answers_for_any_name_has_no_subdomains_to_report(monkeypatch, wildcard, expected):
    def lookup(host, *args, **kwargs):
        if not wildcard and host not in ("app.acme.test", "api.app.acme.test"):
            raise socket.gaierror("no such name")
        return [(socket.AF_INET, 1, 0, "", ("192.0.2.7", 0))]

    monkeypatch.setattr(scanners.socket, "getaddrinfo", lookup)
    titles = [f["title"] for f in await scanners.check_dns("app.acme.test")]
    assert [t for t in titles if "Subdomain" in t] == expected


async def test_a_scan_that_failed_does_not_read_as_complete():
    with patch.object(scanners, "check_dns", side_effect=RuntimeError("boom")):
        result = await scanners.run_builtin_scan("app.acme.test", "dns")
    assert result["status"] == "incomplete" and "boom" in result["error"]


async def test_two_secrets_of_one_kind_are_both_reported():
    keys = [{"title": "Potential AWS Access Key exposed", "severity": "critical", "evidence": key} for key in ("AKIA1", "AKIA2", "AKIA1")]
    with patch.object(scanners, "scan_secrets_in_response", return_value=keys):
        result = await scanners.run_builtin_scan("app.acme.test", "secrets")
    assert [f["evidence"] for f in result["findings"]] == ["AKIA1", "AKIA2"]


@pytest.mark.parametrize("scan,call", [("check_ssl", "create_connection"), ("check_dns", "getaddrinfo")])
async def test_a_blocking_lookup_does_not_stop_the_other_scans(monkeypatch, scan, call):
    """It held the event loop, so the port scan beside it timed out on open ports."""
    asked, answered = threading.Event(), threading.Event()

    def slow(*args, **kwargs):
        asked.set()
        if not answered.wait(5):
            raise AssertionError("the event loop stood still")
        raise socket.gaierror("refused")

    async def other_scan():
        while not asked.is_set():
            await asyncio.sleep(0.01)
        answered.set()

    monkeypatch.setattr(scanners.socket, call, slow)
    findings, _ = await asyncio.gather(getattr(scanners, scan)("app.acme.test"), other_scan())
    assert "stood still" not in str(findings)
