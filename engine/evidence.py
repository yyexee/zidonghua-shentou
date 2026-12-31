"""Evidence collection engine. Auto-captures timestamped artifacts for every finding.

Stores tool output, HTTP interactions, and screenshots with SHA-256 integrity hashes.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import unquote_plus

from engine.dedup import normalize_target

logger = logging.getLogger("zidonghua-shentou.evidence")


def resolve_engagement_dir(base: str | Path, engagement_id: str) -> Path:
    """Return ``base / engagement_id`` only when the id cannot escape ``base``.

    ``engagement_id`` must be a single path component (the shape the rest of
    ptai already issues: a short hex id). Multi-component values, ``.``,
    ``..``, and a name that resolves — via symlink — outside ``base`` raise
    ``ValueError``. Does not create the directory.
    """
    if not engagement_id or engagement_id in {".", ".."}:
        raise ValueError(f"invalid engagement_id: {engagement_id!r}")
    if Path(engagement_id).name != engagement_id:
        raise ValueError(f"invalid engagement_id: {engagement_id!r}")
    root = Path(base).resolve()
    path = (root / engagement_id).resolve()
    if not path.is_relative_to(root):
        raise ValueError(f"invalid engagement_id: {engagement_id!r}")
    return path


@dataclass(frozen=True)
class EvidenceArtifact:
    id: str
    finding_id: str
    artifact_type: str  # tool_output, http_request, http_response, screenshot, pcap, config
    filename: str
    sha256: str
    size_bytes: int
    created_at: str


class EvidenceCollector:
    def __init__(self, base_dir: str = "evidence"):
        self.base_dir = Path(base_dir)
        self._artifacts: list[EvidenceArtifact] = []

    def _engagement_dir(self, engagement_id: str) -> Path:
        path = resolve_engagement_dir(self.base_dir, engagement_id)
        path.mkdir(parents=True, exist_ok=True)
        return path

    async def store_tool_output(
        self,
        engagement_id: str,
        finding_id: str,
        tool_name: str,
        command: str,
        stdout: str,
        stderr: str,
        exit_code: int,
        duration_ms: int,
    ) -> EvidenceArtifact:
        timestamp = datetime.now(timezone.utc).isoformat()
        content = (
            f"Tool: {tool_name}\n"
            f"Command: {command}\n"
            f"Exit Code: {exit_code}\n"
            f"Duration: {duration_ms}ms\n"
            f"Timestamp: {timestamp}\n"
            f"{'=' * 60}\n"
            f"STDOUT:\n{stdout}\n"
            f"{'=' * 60}\n"
            f"STDERR:\n{stderr}\n"
        )
        filename = f"{tool_name}_{finding_id}_{_safe_timestamp()}.txt"
        return await self._write_artifact(engagement_id, finding_id, "tool_output", filename, content)

    async def store_http_exchange(
        self,
        engagement_id: str,
        finding_id: str,
        method: str,
        url: str,
        request_headers: dict[str, str],
        request_body: str,
        status_code: int,
        response_headers: dict[str, str],
        response_body: str,
    ) -> EvidenceArtifact:
        req_lines = [f"{method} {url}"]
        req_lines.extend(f"{k}: {v}" for k, v in request_headers.items())
        req_lines.append("")
        req_lines.append(request_body)

        resp_lines = [f"HTTP {status_code}"]
        resp_lines.extend(f"{k}: {v}" for k, v in response_headers.items())
        resp_lines.append("")
        resp_lines.append(response_body[:50000])

        content = "REQUEST:\n" + "\n".join(req_lines) + "\n\nRESPONSE:\n" + "\n".join(resp_lines)
        filename = f"http_{finding_id}_{_safe_timestamp()}.txt"
        return await self._write_artifact(engagement_id, finding_id, "http_request", filename, content)

    async def store_raw(
        self,
        engagement_id: str,
        finding_id: str,
        artifact_type: str,
        filename: str,
        content: str | bytes,
    ) -> EvidenceArtifact:
        return await self._write_artifact(engagement_id, finding_id, artifact_type, filename, content)

    async def _write_artifact(
        self,
        engagement_id: str,
        finding_id: str,
        artifact_type: str,
        filename: str,
        content: str | bytes,
    ) -> EvidenceArtifact:
        dir_path = self._engagement_dir(engagement_id)
        safe_filename = Path(filename).name
        file_path = dir_path / safe_filename

        data = content.encode("utf-8") if isinstance(content, str) else content

        file_path.write_bytes(data)
        sha256 = hashlib.sha256(data).hexdigest()
        artifact_id = sha256[:12]

        artifact = EvidenceArtifact(
            id=artifact_id,
            finding_id=finding_id,
            artifact_type=artifact_type,
            filename=filename,
            sha256=sha256,
            size_bytes=len(data),
            created_at=datetime.now(timezone.utc).isoformat(),
        )
        self._artifacts.append(artifact)
        logger.info(f"Evidence stored: {filename} ({len(data)} bytes, sha256={sha256[:12]}...)")
        return artifact

    def get_artifacts(self, finding_id: str = "", engagement_id: str = "") -> list[EvidenceArtifact]:
        results = self._artifacts
        if finding_id:
            results = [a for a in results if a.finding_id == finding_id]
        return results

    def verify_integrity(self, engagement_id: str) -> list[dict[str, Any]]:
        issues = []
        try:
            dir_path = resolve_engagement_dir(self.base_dir, engagement_id)
        except ValueError:
            return [{"error": f"Invalid engagement_id: {engagement_id}"}]
        if not dir_path.exists():
            return [{"error": f"Evidence directory not found: {dir_path}"}]

        for artifact in self._artifacts:
            file_path = dir_path / artifact.filename
            if not file_path.exists():
                issues.append({"artifact": artifact.filename, "error": "File missing"})
                continue
            actual_hash = hashlib.sha256(file_path.read_bytes()).hexdigest()
            if actual_hash != artifact.sha256:
                issues.append({"artifact": artifact.filename, "error": "SHA-256 mismatch", "expected": artifact.sha256, "actual": actual_hash})
        return issues


# verification_recipe fields that hold what the probe sent to trigger the flaw.
_PAYLOAD_FIELDS = ("payload", "true_payload", "xml_payload", "forged_token", "header_value", "value", "bad_value")


def carries_payload(finding: dict[str, Any], text: str) -> bool:
    """True when text holds the payload this finding was proven with, plain, URL-encoded or inside JSON."""
    recipe = finding.get("verification_recipe")
    values = [recipe.get(k) for k in _PAYLOAD_FIELDS] if isinstance(recipe, dict) else []
    needles = {n for v in values if isinstance(v, str) and v.strip() for n in (v, json.dumps(v)[1:-1])}
    return any(n in text or n in unquote_plus(text) for n in needles)


def captured_request(finding: dict[str, Any], artifact: dict[str, Any]) -> dict[str, Any]:
    """The request behind an http_request artifact: method, url, headers, body.

    The artifact on the finding is a summary, so headers and body come from the
    capture on disk. ``body`` is None when that file is gone or was changed.
    """
    request = {"method": artifact["method"], "url": artifact["url"], "headers": artifact.get("headers") or {}, "body": artifact.get("body")}
    try:
        folder = resolve_engagement_dir(os.getenv("PENTEST_EVIDENCE_DIR", "evidence"), finding.get("engagement_id") or "")
        data = (folder / Path(artifact.get("filename") or "").name).read_bytes()
    except (OSError, ValueError):
        return request
    if hashlib.sha256(data).hexdigest() != artifact.get("sha256"):
        return request
    sent = data.decode("utf-8", errors="replace").removeprefix("REQUEST:\n").split("\n\nRESPONSE:\n", 1)[0]
    head, _, body = sent.partition("\n\n")
    headers = dict(line.split(": ", 1) for line in head.split("\n")[1:] if ": " in line)
    return {**request, "headers": headers, "body": body}


def exploit_artifact(finding: dict[str, Any]) -> dict[str, Any] | None:
    """The http_request artifact that shows this finding, or None.

    A probe attaches every request it made, in order: other paths, controls and
    failed attempts first. The one to show went to the finding's target. Among
    those, one that carries the payload wins, then the last one sent.
    """
    artifacts = [
        a for a in finding.get("evidence_artifacts") or []
        if isinstance(a, dict) and a.get("type") == "http_request" and a.get("method") and a.get("url")
    ]
    if len(artifacts) < 2:
        return artifacts[0] if artifacts else None
    target = finding.get("target") or ""
    place = normalize_target(target)
    same = [a for a in artifacts if normalize_target(a["url"]) == place]
    if not same and "/" in place:
        # The payload may sit in the path itself: /items/1%20AND%201=1
        below = re.compile(re.escape(place) + r"(?![a-z0-9])")
        same = [a for a in artifacts if below.match(normalize_target(a["url"]))]
    if len(same) < 2:
        return same[0] if same else None

    def rank(i: int) -> tuple[bool, bool, int]:
        sent = captured_request(finding, same[i])
        text = "\n".join([sent["url"], *sent["headers"].values(), sent["body"] or ""])
        return carries_payload(finding, text), sent["url"] == target, i

    return same[max(range(len(same)), key=rank)]


def _safe_timestamp() -> str:
    # Includes a short random suffix so concurrent probe HTTP calls within
    # the same second don't collide on filename and overwrite each other's
    # captured exchanges. Surfaced as a Phase-1 e2e bug under
    # api_path_discovery, which sends ~100 requests in well under a second.
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "_" + uuid.uuid4().hex[:8]


def _shell_single_quote(value: str) -> str:
    # Wraps value in single quotes, escaping any embedded ' as '"'"'.
    return "'" + value.replace("'", "'\"'\"'") + "'"


def request_to_curl(method: str, url: str, headers: dict[str, str], body: str = "") -> str:
    """Build a copy-pasteable curl command from a captured HTTP exchange.

    Mirrors the input shape of EvidenceCollector.store_http_exchange() so the
    same structured request data can be both stored as evidence and rendered
    as a one-line repro for HackerOne / Bugcrowd submissions.
    """
    parts: list[str] = ["curl"]
    # curl sends POST when there is a body, whatever was captured.
    if method.upper() != "GET" or body:
        parts.append(f"-X {method.upper()}")
    # Left alone, curl resolves /../ and expands [1-3] and {a,b} before sending.
    if re.search(r"/(\.|%2e){1,2}([/?#]|$)", url, re.IGNORECASE):
        parts.append("--path-as-is")
    if re.search(r"[\[\]{}]", url):
        parts.append("--globoff")
    for key, value in headers.items():
        parts.append(f"-H {_shell_single_quote(f'{key}: {value}')}")
    if body:
        parts.append(f"--data-raw {_shell_single_quote(body)}")
    parts.append(_shell_single_quote(url))
    return " ".join(parts)
