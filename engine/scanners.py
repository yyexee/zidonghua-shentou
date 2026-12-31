"""
Built-in Security Scanners — No external tool dependencies.

These scanners work out of the box without installing any security tools.
They provide immediate value when zidonghua-shentou is first installed.
"""

import asyncio
import contextlib
import re
import socket
import ssl
import uuid
from typing import Any
from urllib.parse import urlsplit

import httpx

from engine import adaptive_pacing
from engine.auth_session import _scan_extras, pace_client
from engine.http_client import shared_pacing_state
from engine.probes.primitives import _pace_request
from engine.scope import get_current_scope
from tools.registry import _as_host, _host_and_port

_MAX_REDIRECTS = 20


def _off_limits(url: str, target: str) -> str:
    """Why a scan of `target` may not contact `url`, "" when it may."""
    scope = get_current_scope()
    if scope is not None:
        allowed, why = scope.check(url, "built-in scan")
        return "" if allowed else why
    return "" if _as_host(url).lower() == _as_host(target).lower() else "it is another host and no scope is set"


async def _get_page(client: httpx.AsyncClient, url: str, target: str) -> tuple[httpx.Response, str, str]:
    """GET `url`, checking where each redirect points before requesting it.

    Returns the last response and, when a redirect was not followed, its
    address and the reason. `client` must not follow redirects by itself.
    """
    resp = await client.get(url)
    for _ in range(_MAX_REDIRECTS):
        hop = getattr(resp, "next_request", None)
        if hop is None:
            return resp, "", ""
        why = _off_limits(str(hop.url), target)
        if why:
            return resp, str(hop.url), why
        resp = await client.send(hop)
    return resp, str(resp.url), f"there were more than {_MAX_REDIRECTS} redirects"


def _not_scanned(target: str, tool_source: str, why: str, redirect: str = "") -> dict[str, Any]:
    """The finding that keeps a target nobody looked at from reading as a clean one."""
    if redirect:
        parts = urlsplit(redirect)
        title = f"Redirects to {parts.scheme}://{parts.netloc.rpartition('@')[2]}, which was not scanned"
    else:
        title = f"Not scanned: {target}"
    return {
        "title": title,
        "description": f"{title}: {why}.",
        "severity": "info",
        "category": "discovery",
        "tool_source": tool_source,
        "target": target,
        "evidence": f"{target} redirects to {redirect[:300]}" if redirect else "",
        "remediation": "Scan that address directly if it is authorized." if redirect else "Add the target to the scope if it is authorized.",
    }


def _failed(target: str, tool_source: str, what: str, why: str) -> dict[str, Any]:
    """The finding for a scan that got no answer at all."""
    return {
        "title": f"{what} failed for {target}",
        "description": why,
        "severity": "info",
        "category": "error",
        "tool_source": tool_source,
        "target": target,
        "evidence": why,
        "remediation": "Verify the target is online and reachable.",
    }


def _stopped_early(target: str, tool_source: str) -> list[dict[str, Any]]:
    """The finding for a scan the target had stopped, so that what nobody looked at does not read as clean."""
    why = adaptive_pacing.halted(shared_pacing_state())
    if not why:
        return []
    return [{
        "title": f"Scan stopped before it was finished: {target}",
        "description": f"Not everything was checked: {why}.",
        "severity": "info",
        "category": "error",
        "tool_source": tool_source,
        "target": target,
        "evidence": why,
        "remediation": "Scan the target again later.",
    }]


async def _wait_for_turn(extras: dict[str, Any], host: str) -> None:
    """Hold a plain TCP connection to the rate that HTTP requests share."""
    await _pace_request(extras, f"tcp://[{host}]" if ":" in host else f"tcp://{host}")


async def _resolve_http_url(target: str, client: httpx.AsyncClient) -> str | None:
    """Pick the right URL scheme for a bare host.

    If target already has a scheme, return as-is. Otherwise probe https first,
    fall back to http on connection failure. Returns None if both fail so the
    caller can short-circuit cleanly instead of silently scanning the wrong scheme.
    """
    if target.lower().startswith(("http://", "https://")):
        return target
    if target.count(":") > 1 and not target.startswith("["):
        target = f"[{target}]"  # a bare IPv6 address
    for scheme in ("https", "http"):
        url = f"{scheme}://{target}"
        try:
            await client.head(url, timeout=5.0)
            return url
        except (httpx.TransportError, OSError):
            continue
    return None


async def scan_ports(target: str, ports: list[int] | None = None, timeout: float = 2.0) -> list[dict[str, Any]]:
    """Scan common ports on a target host, and the port the target names if any."""
    if why := _off_limits(target, target):
        return [_not_scanned(target, "zidonghua-shentou-port-scan", why)]
    target, named_port = _host_and_port(target)
    if ports is None:
        ports = [
            21,
            22,
            23,
            25,
            53,
            80,
            110,
            135,
            139,
            143,
            443,
            445,
            993,
            995,
            1433,
            1521,
            3306,
            3389,
            5432,
            5900,
            6379,
            8080,
            8443,
            9200,
            27017,
        ]
        if named_port and int(named_port) not in ports:
            ports.append(int(named_port))

    service_map = {
        21: "ftp",
        22: "ssh",
        23: "telnet",
        25: "smtp",
        53: "dns",
        80: "http",
        110: "pop3",
        135: "msrpc",
        139: "netbios-ssn",
        143: "imap",
        443: "https",
        445: "smb",
        993: "imaps",
        995: "pop3s",
        1433: "mssql",
        1521: "oracle",
        3306: "mysql",
        3389: "rdp",
        5432: "postgres",
        5900: "vnc",
        6379: "redis",
        8080: "http-alt",
        8443: "https-alt",
        9200: "elasticsearch",
        27017: "mongodb",
    }

    severity_map = {
        "ftp": "medium",
        "telnet": "high",
        "ssh": "medium",
        "smb": "medium",
        "mysql": "high",
        "postgres": "high",
        "mssql": "high",
        "redis": "high",
        "mongodb": "high",
        "rdp": "medium",
        "vnc": "medium",
        "elasticsearch": "high",
    }

    extras = await _scan_extras()

    async def check(port: int) -> dict[str, Any]:
        await _wait_for_turn(extras, target)
        return await _check_port(target, port, timeout, service_map.get(port, "unknown"), severity_map)

    findings = []
    results = await asyncio.gather(*(check(port) for port in ports), return_exceptions=True)
    for r in results:
        if isinstance(r, dict) and r.get("open"):
            findings.append(r)
    unknown = next((r["unknown_host"] for r in results if isinstance(r, dict) and r.get("unknown_host")), "")
    if unknown and not findings:
        findings.append(_failed(target, "zidonghua-shentou-port-scan", "Port scan", unknown))

    return findings + _stopped_early(target, "zidonghua-shentou-port-scan")


async def _check_port(target: str, port: int, timeout: float, service: str, severity_map: dict) -> dict[str, Any]:
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(target, port), timeout=timeout)
        writer.close()
        with contextlib.suppress(Exception):
            await writer.wait_closed()
        severity = severity_map.get(service, "info")
        return {
            "title": f"Open port {port}/tcp — {service}",
            "description": f"Port {port}/tcp ({service}) is open on {target}",
            "severity": severity,
            "category": "network",
            "tool_source": "zidonghua-shentou-port-scan",
            "target": f"{target}:{port}",
            "evidence": f"TCP connect to {target}:{port} succeeded",
            "open": True,
        }
    except socket.gaierror as e:
        return {"open": False, "unknown_host": f"{target} could not be resolved: {e}"}
    except (asyncio.TimeoutError, ConnectionRefusedError, OSError):
        return {"open": False}


async def scan_http_headers(target: str) -> list[dict[str, Any]]:
    """Analyze HTTP security headers."""
    findings = []
    if why := _off_limits(target, target):
        return [_not_scanned(target, "zidonghua-shentou-header-scan", why)]

    # Built-in scanners scan targets which may have invalid/self-signed certs.
    # Cert problems are part of what we report on, not something to abort on.
    async with httpx.AsyncClient(verify=False, timeout=10, follow_redirects=False) as client:  # nosec B501
        await pace_client(client)
        url = await _resolve_http_url(target, client)
        if url is None:
            return [{
                "title": f"HTTP scan: target unreachable on http and https ({target})",
                "description": f"Tried https://{target} and http://{target}; both failed to connect.",
                "severity": "info",
                "category": "discovery",
                "tool_source": "builtin_http_headers",
                "target": target,
                "evidence": "",
                "remediation": "Verify the target is online and reachable.",
            }]
        try:
            resp, redirect, why = await _get_page(client, url, target)
            if redirect:
                return [_not_scanned(url, "zidonghua-shentou-header-scan", why, redirect)]
            headers = {k.lower(): v for k, v in resp.headers.items()}

            # Missing security headers
            security_headers = {
                "strict-transport-security": (
                    "Missing HSTS header",
                    "medium",
                    "Add Strict-Transport-Security header to enforce HTTPS",
                ),
                "content-security-policy": (
                    "Missing Content-Security-Policy header",
                    "medium",
                    "Add CSP header to prevent XSS and data injection",
                ),
                "x-content-type-options": (
                    "Missing X-Content-Type-Options header",
                    "low",
                    "Add X-Content-Type-Options: nosniff",
                ),
                "x-frame-options": ("Missing X-Frame-Options header", "low", "Add X-Frame-Options: DENY or SAMEORIGIN"),
                "x-xss-protection": ("Missing X-XSS-Protection header", "info", "Add X-XSS-Protection: 1; mode=block"),
                "referrer-policy": ("Missing Referrer-Policy header", "info", "Add Referrer-Policy header"),
                "permissions-policy": (
                    "Missing Permissions-Policy header",
                    "info",
                    "Add Permissions-Policy to restrict browser features",
                ),
            }

            for header, (title, severity, remediation) in security_headers.items():
                if header not in headers:
                    findings.append(
                        {
                            "title": title,
                            "description": f"The {header} header is not set on {url}",
                            "severity": severity,
                            "category": "misconfiguration",
                            "tool_source": "zidonghua-shentou-header-scan",
                            "target": url,
                            "evidence": f"Response headers do not include {header}",
                            "remediation": remediation,
                        }
                    )

            # Server header disclosure
            if "server" in headers:
                findings.append(
                    {
                        "title": f"Server header reveals technology: {headers['server']}",
                        "description": f"The Server header exposes technology information: {headers['server']}",
                        "severity": "info",
                        "category": "information_disclosure",
                        "tool_source": "zidonghua-shentou-header-scan",
                        "target": url,
                        "evidence": f"Server: {headers['server']}",
                        "remediation": "Remove or obfuscate the Server header",
                    }
                )

            # CORS misconfiguration
            if "access-control-allow-origin" in headers:
                acao = headers["access-control-allow-origin"]
                if acao == "*":
                    findings.append(
                        {
                            "title": "Overly permissive CORS policy",
                            "description": f"Access-Control-Allow-Origin is set to * on {url}",
                            "severity": "medium",
                            "category": "misconfiguration",
                            "tool_source": "zidonghua-shentou-header-scan",
                            "target": url,
                            "evidence": "Access-Control-Allow-Origin: *",
                            "remediation": "Restrict CORS to specific trusted origins",
                        }
                    )

            # Cookie security, one by one: a cookie with a flag must not hide another without it.
            cookies = [
                (line.partition("=")[0].strip(), {part.strip().lower() for part in line.split(";")[1:]})
                for line in resp.headers.get_list("set-cookie")
            ]
            if cookies:
                insecure = ", ".join(name for name, flags in cookies if "secure" not in flags)
                # A page's own script has to read a CSRF cookie, so that one cannot be HttpOnly.
                readable = ", ".join(
                    name for name, flags in cookies if "httponly" not in flags and not re.search("csrf|xsrf", name, re.IGNORECASE)
                )
                if insecure:
                    findings.append(
                        {
                            "title": "Cookie missing Secure flag",
                            "description": f"Set without the Secure flag: {insecure}",
                            "severity": "medium",
                            "category": "misconfiguration",
                            "tool_source": "zidonghua-shentou-header-scan",
                            "target": url,
                            "evidence": f"Set-Cookie header missing Secure attribute: {insecure}",
                            "remediation": "Add Secure flag to all cookies",
                        }
                    )
                if readable:
                    findings.append(
                        {
                            "title": "Cookie missing HttpOnly flag",
                            "description": f"Set without the HttpOnly flag: {readable}",
                            "severity": "medium",
                            "category": "misconfiguration",
                            "tool_source": "zidonghua-shentou-header-scan",
                            "target": url,
                            "evidence": f"Set-Cookie header missing HttpOnly attribute: {readable}",
                            "remediation": "Add HttpOnly flag to session cookies",
                        }
                    )

        except Exception as e:
            findings.append(
                {
                    "title": f"HTTP scan failed for {url}",
                    "description": str(e),
                    "severity": "info",
                    "category": "error",
                    "tool_source": "zidonghua-shentou-header-scan",
                    "target": url,
                    "evidence": str(e),
                }
            )

    return findings


def _weak_tls(hostname: str, version: str) -> dict[str, Any]:
    return {
        "title": f"Weak TLS version: {version}",
        "description": f"Server supports deprecated {version}",
        "severity": "high",
        "category": "misconfiguration",
        "tool_source": "zidonghua-shentou-ssl-check",
        "target": hostname,
        "evidence": f"Negotiated version: {version}",
        "remediation": "Disable TLS 1.0/1.1 and SSL, use TLS 1.2+ only",
    }


def _old_tls_version(hostname: str, port: int) -> str:
    """The version below TLS 1.2 that the server still accepts. Raises when it accepts none.

    Offered on its own, because Python's normal handshake never goes that low.
    """
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE  # nothing is sent, only the version counts
    context.set_ciphers("ALL:@SECLEVEL=0")  # above level 0 OpenSSL 3 does not offer the old versions
    context.minimum_version = ssl.TLSVersion.TLSv1
    context.maximum_version = ssl.TLSVersion.TLSv1_1
    with (
        socket.create_connection((hostname, port), timeout=5) as sock,
        context.wrap_socket(sock, server_hostname=hostname) as ssock,
    ):
        return ssock.version() or ""


async def check_ssl(target: str, port: int | None = None) -> list[dict[str, Any]]:
    """Check SSL/TLS configuration on `port`, else the port the target names, else 443."""
    if why := _off_limits(target, target):
        return [_not_scanned(target, "zidonghua-shentou-ssl-check", why)]
    findings = []
    hostname, named_port = _host_and_port(target)
    if port is None:
        port = int(named_port) if named_port and not target.strip().lower().startswith("http://") else 443

    try:
        await _wait_for_turn(await _scan_extras(), hostname)
        context = ssl.create_default_context()
        # In a thread: both calls block, and with them every other scan of this process.
        with (
            await asyncio.to_thread(socket.create_connection, (hostname, port), timeout=5) as sock,
            await asyncio.to_thread(context.wrap_socket, sock, server_hostname=hostname) as ssock,
        ):
            cert = ssock.getpeercert()
            cipher = ssock.cipher()
            version = ssock.version()

            # Check certificate expiration
            not_after = cert.get("notAfter", "")
            if not_after:
                from datetime import datetime

                expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                days_left = (expiry - datetime.now()).days
                if days_left < 0:
                    findings.append(
                        {
                            "title": "SSL certificate has expired",
                            "description": f"The SSL certificate for {hostname} expired {abs(days_left)} days ago",
                            "severity": "high",
                            "category": "misconfiguration",
                            "tool_source": "zidonghua-shentou-ssl-check",
                            "target": hostname,
                            "evidence": f"Certificate expired on {not_after}",
                        }
                    )
                elif days_left < 30:
                    findings.append(
                        {
                            "title": f"SSL certificate expires in {days_left} days",
                            "description": f"The SSL certificate for {hostname} expires soon",
                            "severity": "medium",
                            "category": "misconfiguration",
                            "tool_source": "zidonghua-shentou-ssl-check",
                            "target": hostname,
                            "evidence": f"Certificate expires on {not_after}",
                        }
                    )

            # Check TLS version
            if version in ("TLSv1", "TLSv1.1", "SSLv3", "SSLv2"):
                findings.append(_weak_tls(hostname, version))

            # Check cipher strength
            if cipher:
                cipher_name = cipher[0]
                if "RC4" in cipher_name or "DES" in cipher_name or "3DES" in cipher_name:
                    findings.append(
                        {
                            "title": f"Weak cipher suite: {cipher_name}",
                            "description": f"Server supports weak cipher {cipher_name}",
                            "severity": "high",
                            "category": "misconfiguration",
                            "tool_source": "zidonghua-shentou-ssl-check",
                            "target": hostname,
                            "evidence": f"Cipher: {cipher_name}",
                        }
                    )

    except ssl.SSLCertVerificationError as e:
        findings.append(
            {
                "title": f"SSL certificate verification failed: {hostname}",
                "description": str(e),
                "severity": "high",
                "category": "misconfiguration",
                "tool_source": "zidonghua-shentou-ssl-check",
                "target": hostname,
                "evidence": str(e),
            }
        )
    except Exception as e:
        findings.append(
            {
                "title": f"SSL check failed for {hostname}:{port}",
                "description": str(e),
                "severity": "info",
                "category": "error",
                "tool_source": "zidonghua-shentou-ssl-check",
                "target": hostname,
                "evidence": str(e),
            }
        )
        if not isinstance(e, ssl.SSLError):
            return findings  # no connection, so nothing to ask

    with contextlib.suppress(Exception):  # refused, as it should be, or this OpenSSL cannot offer it
        await _wait_for_turn(await _scan_extras(), hostname)
        findings.append(_weak_tls(hostname, await asyncio.to_thread(_old_tls_version, hostname, port)))

    return findings


async def scan_common_paths(target: str) -> list[dict[str, Any]]:
    """Scan for common sensitive paths."""
    if why := _off_limits(target, target):
        return [_not_scanned(target, "zidonghua-shentou-path-scan", why)]
    findings = []
    # Built-in scanners scan targets that may have invalid certs (see scan_http_headers note).
    async with httpx.AsyncClient(verify=False, timeout=10, follow_redirects=False) as probe:  # nosec B501
        await pace_client(probe)
        resolved = await _resolve_http_url(target, probe)
    if resolved is None:
        return [{
            "title": f"Path scan: target unreachable on http and https ({target})",
            "description": f"Tried https://{target} and http://{target}; both failed to connect.",
            "severity": "info",
            "category": "discovery",
            "tool_source": "builtin_path_scan",
            "target": target,
            "evidence": "",
            "remediation": "Verify the target is online and reachable.",
        }]
    parts = urlsplit(resolved)
    # With a query string the last part of the path is a page, not a folder.
    folder = parts.path.rpartition("/")[0] if parts.query else parts.path
    base = parts._replace(path=folder, query="", fragment="").geturl().rstrip("/")

    common_paths = [
        "/admin",
        "/login",
        "/dashboard",
        "/api",
        "/api/v1",
        "/api/v2",
        "/.env",
        "/.git/config",
        "/.git/HEAD",
        "/wp-admin",
        "/wp-login.php",
        "/phpmyadmin",
        "/server-status",
        "/server-info",
        "/debug",
        "/actuator",
        "/actuator/env",
        "/actuator/health",
        "/swagger.json",
        "/swagger-ui.html",
        "/api-docs",
        "/graphql",
        "/.well-known/security.txt",
        "/robots.txt",
        "/sitemap.xml",
        "/config.json",
        "/config.yml",
        "/backup",
        "/backup.sql",
        "/dump.sql",
        "/database.sql",
        "/test",
        "/staging",
        "/dev",
        "/devops",
        "/console",
        "/manager",
        "/jenkins",
        "/solr",
        "/elasticsearch",
    ]

    # _check_path says "not found" for a failed request too, so this tells a target that is down from one without these paths.
    exchanged: set[str] = set()

    async def note(message: httpx.Request | httpx.Response) -> None:
        exchanged.add(type(message).__name__)

    hooks = {"request": [note], "response": [note]}
    # Built-in scanners scan targets that may have invalid certs (see scan_http_headers note).
    async with httpx.AsyncClient(verify=False, timeout=5, follow_redirects=False, event_hooks=hooks) as client:  # nosec B501
        await pace_client(client)
        tasks = []
        for path in common_paths:
            tasks.append(_check_path(client, base + path, path))

        results = await asyncio.gather(*tasks, return_exceptions=True)
        hits = [(path, r) for path, r in zip(common_paths, results, strict=True) if isinstance(r, dict) and r.get("found")]
        if exchanged == {"Request"} and not adaptive_pacing.halted(shared_pacing_state()):
            findings.append(_failed(base, "zidonghua-shentou-path-scan", "Path scan", "No request was answered."))
        if hits:
            # A server that answers 200 to everything has none of these paths.
            nowhere = f"/{uuid.uuid4().hex}"
            catch_all = (await _check_path(client, base + nowhere, nowhere)).get("response")
            for path, r in hits:
                resp = r.pop("response", None)
                if catch_all is None or resp is None or not _same_page(resp, path, catch_all, nowhere):
                    findings.append(r)

    return findings + _stopped_early(target, "zidonghua-shentou-path-scan")


def _same_page(a: httpx.Response, a_path: str, b: httpx.Response, b_path: str) -> bool:
    """Whether two answers are one catch-all page, such as a single-page app's shell.

    A nonce or a timestamp keeps two copies from being identical, so the word and
    line counts decide for a page long enough for them to mean something.
    """
    if a.headers.get("content-type") != b.headers.get("content-type"):
        return False
    a_text, b_text = a.text.replace(a_path, ""), b.text.replace(b_path, "")
    words = len(a_text.split())
    return a_text == b_text or (words >= 20 and words == len(b_text.split()) and a_text.count("\n") == b_text.count("\n"))


async def _check_path(client: httpx.AsyncClient, url: str, path: str) -> dict[str, Any]:
    try:
        resp = await client.get(url)
        if resp.status_code == 200 and len(resp.text) > 0:
            severity = "info"
            if path in ("/.env", "/.git/config", "/.git/HEAD"):
                severity = "critical"
            elif path in ("/phpmyadmin", "/server-status", "/actuator/env", "/debug"):
                severity = "high"
            elif path in ("/admin", "/dashboard", "/manager", "/console", "/jenkins"):
                severity = "medium"
            elif path in ("/backup", "/backup.sql", "/dump.sql", "/database.sql"):
                severity = "critical"

            return {
                "found": True,
                "response": resp,
                "title": f"Accessible path: {path} (HTTP {resp.status_code})",
                "description": f"The path {path} is accessible and returns HTTP {resp.status_code}",
                "severity": severity,
                "category": "discovery",
                "tool_source": "zidonghua-shentou-path-scan",
                "target": url,
                "evidence": f"GET {path} returned {resp.status_code} ({len(resp.text)} bytes)",
            }
    except Exception:
        pass
    return {"found": False}


async def check_dns(target: str) -> list[dict[str, Any]]:
    """Perform DNS enumeration and checks."""
    if why := _off_limits(target, target):
        return [_not_scanned(target, "zidonghua-shentou-dns-check", why)]
    findings = []
    hostname = _as_host(target)

    try:
        # A record
        infos = await asyncio.to_thread(socket.getaddrinfo, hostname, None, socket.AF_INET)
        ips = list(set(info[4][0] for info in infos))
        for ip in ips:
            findings.append(
                {
                    "title": f"DNS A record: {hostname} → {ip}",
                    "description": f"DNS resolves {hostname} to {ip}",
                    "severity": "info",
                    "category": "recon",
                    "tool_source": "zidonghua-shentou-dns-check",
                    "target": hostname,
                    "evidence": f"A record: {ip}",
                }
            )

        # A zone that answers for any name would have every one of these.
        any_name: set[str] = set()
        with contextlib.suppress(socket.gaierror):
            infos = await asyncio.to_thread(socket.getaddrinfo, f"{uuid.uuid4().hex}.{hostname}", None, socket.AF_INET)
            any_name = {str(info[4][0]) for info in infos}

        # Check for common subdomains
        subdomains = ["www", "mail", "ftp", "admin", "api", "dev", "staging", "test", "db", "git"]
        for sub in subdomains:
            subdomain = f"{sub}.{hostname}"
            try:
                infos = await asyncio.to_thread(socket.getaddrinfo, subdomain, None, socket.AF_INET)
                ips = list(set(info[4][0] for info in infos))
                if any_name.issuperset(ips):
                    continue
                findings.append(
                    {
                        "title": f"Subdomain discovered: {subdomain}",
                        "description": f"DNS resolves {subdomain} to {', '.join(ips)}",
                        "severity": "info",
                        "category": "recon",
                        "tool_source": "zidonghua-shentou-dns-check",
                        "target": subdomain,
                        "evidence": f"A record: {', '.join(ips)}",
                    }
                )
            except socket.gaierror:
                pass

    except socket.gaierror:
        findings.append(
            {
                "title": f"DNS resolution failed for {hostname}",
                "description": f"Could not resolve {hostname}",
                "severity": "info",
                "category": "error",
                "tool_source": "zidonghua-shentou-dns-check",
                "target": hostname,
                "evidence": "DNS resolution failed",
            }
        )

    return findings


async def scan_secrets_in_response(target: str) -> list[dict[str, Any]]:
    """Scan HTTP responses for leaked secrets and credentials."""
    findings = []
    if why := _off_limits(target, target):
        return [_not_scanned(target, "zidonghua-shentou-secret-scan", why)]
    # Built-in scanners scan targets that may have invalid certs (see scan_http_headers note).
    async with httpx.AsyncClient(verify=False, timeout=10, follow_redirects=False) as probe:  # nosec B501
        await pace_client(probe)
        url = await _resolve_http_url(target, probe)
    if url is None:
        return [{
            "title": f"Secrets scan: target unreachable on http and https ({target})",
            "description": f"Tried https://{target} and http://{target}; both failed to connect.",
            "severity": "info",
            "category": "discovery",
            "tool_source": "builtin_secret_scan",
            "target": target,
            "evidence": "",
            "remediation": "Verify the target is online and reachable.",
        }]

    secret_patterns = {
        "AWS Access Key": r"AKIA[0-9A-Z]{16}",
        "AWS Secret Key": r"(?i)aws_secret_access_key\s*=\s*[A-Za-z0-9/+=]{40}",
        "Private Key": r"-----BEGIN (RSA |EC |DSA )?PRIVATE KEY-----",
        "Generic API Key": r"(?i)(api[_-]?key|apikey)\s*[:=]\s*['\"]?[A-Za-z0-9]{20,}",
        "Generic Secret": r"(?i)(secret|password|passwd|pwd)\s*[:=]\s*['\"]?[^\s'\"<>]{8,}",
        "GitHub Token": r"gh[pousr]_[A-Za-z0-9_]{36,}",
        "Slack Token": r"xox[baprs]-[0-9]{10,13}-[a-zA-Z0-9-]+",
        "Google API Key": r"AIza[0-9A-Za-z\\-_]{35}",
        "JWT Token": r"eyJ[A-Za-z0-9-_]+\.eyJ[A-Za-z0-9-_]+\.[A-Za-z0-9-_]+",
        "Connection String": r"(?i)(mongodb|postgres|mysql|redis|amqp)://[^\s]+",
    }

    # Built-in scanners scan targets which may have invalid/self-signed certs.
    # Cert problems are part of what we report on, not something to abort on.
    async with httpx.AsyncClient(verify=False, timeout=10, follow_redirects=False) as client:  # nosec B501
        await pace_client(client)
        try:
            resp, redirect, why = await _get_page(client, url, target)
            if redirect:
                return [_not_scanned(url, "zidonghua-shentou-secret-scan", why, redirect)]
            body = resp.text

            for secret_type, pattern in secret_patterns.items():
                # finditer: with a group in the pattern, findall returns only the group.
                matches = [m.group(0) for m in re.finditer(pattern, body)]
                for match in matches[:3]:  # Limit to first 3 matches per type
                    findings.append(
                        {
                            "title": f"Potential {secret_type} exposed",
                            "description": f"A potential {secret_type} was found in the response from {url}",
                            "severity": "critical",
                            "category": "secret",
                            "tool_source": "zidonghua-shentou-secret-scan",
                            "target": url,
                            "evidence": f"Pattern matched: {match[:50]}...",
                            "remediation": "Remove the secret immediately and rotate credentials",
                        }
                    )
        except adaptive_pacing.ScanHalted:
            pass  # _stopped_early says so
        except Exception as e:  # noqa: BLE001 - a scan that failed must not read as clean
            findings.append(_failed(url, "zidonghua-shentou-secret-scan", "Secrets scan", f"{type(e).__name__}: {e}"))

    return findings + _stopped_early(target, "zidonghua-shentou-secret-scan")


async def run_builtin_scan(target: str, scan_type: str = "all") -> dict[str, Any]:
    """Run all built-in scans against a target. No external tools required."""
    findings = []

    scans = {
        "ports": lambda: scan_ports(target),
        "headers": lambda: scan_http_headers(target),
        "ssl": lambda: check_ssl(target),
        "paths": lambda: scan_common_paths(target),
        "dns": lambda: check_dns(target),
        "secrets": lambda: scan_secrets_in_response(target),
    }

    if scan_type != "all" and scan_type not in scans:
        return {
            "target": target,
            "scan_type": scan_type,
            "findings_count": 0,
            "findings": [],
            "by_severity": {},
            "status": "error",
            "error": f"Unknown scan type '{scan_type}'. Use one of: all, {', '.join(scans)}",
            "builtin": True,
        }

    chosen = [scan_type] if scan_type != "all" else list(scans)
    results = await asyncio.gather(*(scans[name]() for name in chosen), return_exceptions=True)
    failed = []
    for name, r in zip(chosen, results, strict=True):
        if isinstance(r, list):
            findings.extend(r)
        elif isinstance(r, BaseException):
            failed.append(f"{name}: {type(r).__name__}: {r}")
    halted = adaptive_pacing.halted(shared_pacing_state())
    why = halted or "; ".join(failed)

    # Two secrets of one kind share a title, so the evidence counts too.
    seen = set()
    unique_findings = []
    for f in findings:
        key = (f.get("title", ""), f.get("target", ""), f.get("evidence", ""))
        if key not in seen:
            seen.add(key)
            unique_findings.append(f)

    severity_counts = {}
    for f in unique_findings:
        sev = f.get("severity", "info")
        severity_counts[sev] = severity_counts.get(sev, 0) + 1

    return {
        "target": target,
        "scan_type": scan_type,
        "findings_count": len(unique_findings),
        "findings": unique_findings,
        "by_severity": severity_counts,
        "status": "halted" if halted else "incomplete" if failed else "complete",
        **({"error": why} if why else {}),
        "builtin": True,
    }
