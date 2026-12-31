"""The injection phase must never feed an off-host URL to an active tool
(sqlmap/dalfox). The crawler scrapes third-party embeds (soundcloud/steam) out
of a target's content; those must be dropped before any tool touches them."""
import json
from unittest.mock import AsyncMock, MagicMock

import pytest

from agents.web.web_agent import WebAgent, _scope_filter


def test_scope_filter_drops_third_party_urls():
    target = "http://127.0.0.1:3001"
    urls = [
        "http://127.0.0.1:3001/rest/products/1/reviews?q=x",
        "https://w.soundcloud.com/player/?url=https%3A//api.soundcloud.com/tracks/771984076",
        "https://steamcommunity.com/sharedfiles/filedetails/?id=1970691216",
        "/relative?p=1",
        "http://127.0.0.1:3001/search?q=1",
    ]
    out = _scope_filter(urls, target)
    assert "https://w.soundcloud.com/player/?url=https%3A//api.soundcloud.com/tracks/771984076" not in out
    assert not any("steamcommunity" in u for u in out)
    assert "http://127.0.0.1:3001/rest/products/1/reviews?q=x" in out
    assert "http://127.0.0.1:3001/search?q=1" in out
    assert "/relative?p=1" in out  # relative URLs are in-scope


def test_scope_filter_empty_and_malformed():
    assert _scope_filter([], "http://t:3001") == []
    # malformed entries are skipped, not raised
    out = _scope_filter(["http://t:3001/a", "http://["], "http://t:3001")
    assert "http://t:3001/a" in out


@pytest.mark.parametrize(
    ("target", "url", "kept"),
    [
        ("https://t.test:443", "https://t.test/a?q=1", True),
        ("http://t.test:80/", "http://t.test/a?q=1", True),
        ("http://me:pw@t.test", "http://t.test/a?q=1", True),
        ("http://t.test", "http://t.test:8080/a?q=1", False),
        ("http://t.test", "http://t.test@evil.test/a?q=1", False),
    ],
)
def test_scope_filter_compares_hosts_not_spellings(target, url, kept):
    """A crawler writes https://t.test:443 without the port, and every URL it found was dropped."""
    assert _scope_filter([url], target) == ([url] if kept else [])


_PATHS = {"/pets": {"get": {"parameters": [{"in": "query", "name": "q"}]}}}


@pytest.mark.parametrize(
    ("spec", "found"),
    [
        ({"servers": [{"url": "/api/v3"}], "paths": _PATHS}, ["/api/v3/pets?q=1"]),
        ({"servers": [{"url": "https://prod.test/api/v3"}], "paths": _PATHS}, ["/api/v3/pets?q=1"]),
        ({"swagger": "2.0", "basePath": "/v2", "paths": _PATHS}, ["/v2/pets?q=1"]),
        ({"servers": [{"url": "http://[x"}], "paths": _PATHS}, ["/pets?q=1"]),
        ({"paths": {"@evil.test/x": _PATHS["/pets"]}}, ["/@evil.test/x?q=1"]),
        ({"paths": None}, []),
        ({"paths": {"/a": {"get": {"parameters": None}}, **_PATHS}}, ["/pets?q=1"]),
    ],
)
async def test_an_api_spec_yields_urls_on_the_target_and_cannot_end_the_phase(monkeypatch, spec, found):
    """The target writes the spec. An odd one ended the web phase, and a base path was ignored."""

    async def answer(_session, url, **_k):
        # An answer to /api-docs that is JSON but no spec must not end the search.
        body = {"http://t.test/api-docs": {"status": "ok"}, "http://t.test/openapi.json": spec}.get(url)
        return (200, {}, json.dumps(body)) if body else (404, {}, "")

    monkeypatch.setattr("engine.probes.primitives.http_get", answer)
    agent = WebAgent(MagicMock(get_tool=lambda _name: None), MagicMock())
    monkeypatch.setattr(agent, "_discover_param_urls_via_browser", AsyncMock(return_value=["http://t.test/seen?id=1"]))
    urls = await agent._discover_param_urls("http://t.test")
    assert urls == [f"http://t.test{path}" for path in found] + ["http://t.test/seen?id=1"]
