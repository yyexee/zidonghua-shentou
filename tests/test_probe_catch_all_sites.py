"""A site that answers every path proves nothing by a 200, and one that says "error" with a 200 is still tested."""
from __future__ import annotations

import html
import itertools
import json
from urllib.parse import unquote

import pytest
from aiohttp import web

from agents.web.spa_probes import run_all_probes
from tests.test_probe_false_positives import SIGNED_IN, changing_page, claims
from tests.test_probe_missed_bugs import NOT_FOUND, Site, data, page, scan

PROBES = (
    "business_logic_fuzz", "deserialization", "file_upload_validation", "hidden_discovery",
    "idor_authz_differential", "mass_assignment", "nosql_fuzz", "ssti_polyglot",
)


async def one_json_answer(_request, _body):
    return data({"status": "ok", "message": "success"})


async def repeats_the_request(request, body):
    try:
        sent = json.loads(body)
    except ValueError:
        sent = None
    return data({"ok": True, "path": request.path, "args": dict(request.query), "json": sent})


async def prints_the_request(_request, body):
    return page(f"<html><title>Search</title><h1>No results</h1><p>{html.escape(body.decode('utf-8', 'replace'))}</p><ul>{'<li>tip</li>' * 10}</ul></html>")


SITES = {"changing_page": changing_page(), "one_json": one_json_answer, "echo_json": repeats_the_request, "echo_html": prints_the_request}


@pytest.mark.parametrize("site", SITES)
async def test_a_site_that_takes_any_path_has_no_finding(site):
    found = {probe: claims(await scan(probe, SITES[site], **SIGNED_IN)) for probe in PROBES}

    assert {probe: hits for probe, hits in found.items() if hits} == {}


@pytest.mark.parametrize("probe", ["business_logic_fuzz", "file_upload_validation", "idor_authz_differential", "mass_assignment"])
async def test_an_api_that_answers_200_to_an_unknown_path_is_still_tested(probe):
    async def api(request, body):
        if not request.path.startswith(("/api/", "/rest/", "/file-upload")):
            return data({"status": "error", "message": f"no route {request.path}"})
        try:
            stored = json.loads(body)
        except ValueError:
            stored = {}
        return data({"status": "success", "message": f"saved {request.path}", **stored})

    assert claims(await scan(probe, api, **SIGNED_IN))


def login_by_query(operators: bool):
    """Reads ``email[$ne]=1`` as an operator the way Express does; ``email=[$ne]=1`` is a name nobody has."""

    async def handler(request, _body):
        if request.path != "/api/auth/login":
            return data(NOT_FOUND, 404)
        names = [unquote(pair.partition("=")[0]) for pair in request.rel_url.raw_query_string.split("&")]
        if operators and "email[$ne]" in names:
            return data({"token": "eyJhbGciOi.x.y", "email": "admin@corp.test", "role": "admin"})
        return data({"error": "Unknown user"}, 401)

    return handler


async def test_a_nosql_operator_is_sent_as_part_of_the_parameters_name():
    assert claims(await scan("nosql_fuzz", login_by_query(operators=False))) == []
    assert claims(await scan("nosql_fuzz", login_by_query(operators=True)))


async def test_the_product_inside_a_longer_number_is_no_template():
    loads = itertools.count()

    async def orders(request, _body):
        return page(f"<html>Order {'49132894' if next(loads) % 2 else '50132904'}</html>") if request.path == "/search" else page("no", 404)

    assert await scan("ssti_polyglot", orders) == []


@pytest.mark.parametrize(("answer", "expected"), [
    (lambda text: data({"id": 1, "description": text}, 201), ["low"]),
    (lambda text: page(f"<html><p>{html.escape(text)}</p></html>"), []),
    (lambda text: page(f"<html><p>{text}</p></html>"), ["high"]),
], ids=["json", "escaped", "raw"])
async def test_stored_html_counts_by_how_it_comes_back(answer, expected):
    async def products(request, body):
        if request.path != "/api/Products/" or request.method != "POST":
            return data(NOT_FOUND, 404)
        return answer(json.loads(body)["description"])

    assert [f["severity"] for f in await scan("reflected_xss", products)] == expected


# --- The older probes in agents/web/spa_probes.py ---------------------------------


async def debug_page_everywhere(_request, _body):
    return page(f"<html><title>Status</title><p>solved: 3</p><ul>{'<li>ok</li>' * 60}</ul></html>")


async def any_token_is_welcome(request, _body):
    """Asks for a login, then shows one page to whoever sends an Authorization header."""
    if "Authorization" not in request.headers:
        return data({"error": "sign in"}, 401)
    return data({"users": [{"email": "a@corp.test"}, {"email": "b@corp.test"}], "note": "x" * 60})


async def a_guest_token_for_everyone(request, _body):
    if request.method == "POST" and request.path.endswith("/login"):
        return data({"token": "guest-" + "0" * 60, "role": "guest"})
    return data(NOT_FOUND, 404)


async def a_refused_login_names_the_token(request, _body):
    if request.method == "POST" and request.path.endswith("/login"):
        return data({"token": None, "error": "Wrong password"})
    return data(NOT_FOUND, 404)


async def a_search_page_that_prints_the_term(request, _body):
    if "search" not in request.path:
        return data(NOT_FOUND, 404)
    term = html.escape(request.query.get("q", ""))
    return page(f"<html><title>{term}</title><h1>{term}</h1><p>No results for {term}. Try again: {term} {term}</p></html>")


OLDER = {
    **SITES,
    "debug_page": debug_page_everywhere,
    "any_token": any_token_is_welcome,
    "guest_token": a_guest_token_for_everyone,
    "null_token": a_refused_login_names_the_token,
    "prints_the_term": a_search_page_that_prints_the_term,
}


@pytest.mark.parametrize("site", OLDER)
async def test_the_older_probes_have_no_finding_there_either(site):
    async with Site(OLDER[site]) as target:
        assert claims(await run_all_probes(target.base)) == []


async def a_real_shop(request, body):
    """Has the bugs, and answers 200 to a path that does not exist."""
    if request.path == "/api/login":
        email = json.loads(body).get("email", "")
        return data({"token": "eyJhbGciOi." + "x" * 60} if "OR 1=1" in email else {"token": None, "error": "Wrong password"})
    if request.path == "/api/orders":
        return data([{"id": 1, "customer": "alice", "total": 12.5, "address": "Main Street 1"}])
    if request.path == "/debug":
        return page("<html><title>Debug</title><pre>" + "DATABASE_URL=postgres://db.internal/shop\n" * 10 + "</pre></html>")
    if request.path == "/api/admin/users":
        if "Authorization" not in request.headers:
            return data({"error": "sign in"}, 401)
        return data([{"id": 1, "email": "a@corp.test"}, {"id": 2, "email": "b@corp.test"}])
    if request.path == "/rest/products/search":
        term = request.query.get("q", "")
        rows = [{"id": n, "name": f"row {n}", "note": "x" * 40} for n in range(60)] if "UNION" in term else []
        return data({"term": term, "status": "success", "rows": rows})
    return data({"status": "error", "message": f"no route {request.path}"})


async def test_the_older_probes_still_find_the_bugs_of_a_site_like_that():
    async with Site(a_real_shop) as target:
        titles = " | ".join(title for _, title, _ in claims(await run_all_probes(target.base, discovered_endpoints=["/api/orders"])))

    for expected in ("auth bypass on login", "without authentication: /api/orders", "interface reachable at /debug", "alg: none", "GET-method SQL injection"):
        assert expected in titles


@pytest.mark.parametrize("nothing", [None, [], {}, {"items": [], "total": 0}])
async def test_rows_are_not_the_empty_answer_of_the_same_shape(nothing):
    """An API that wraps every answer the same way, and says "no such path" with an empty one."""
    number = itertools.count()
    rows = [{"id": 1, "customer": "alice", "address": "Main Street 1"}]

    async def api(request, _body):
        return data({"data": {"items": rows, "total": 1} if request.path == "/api/orders" else nothing, "requestId": f"r-{next(number)}"})

    async with Site(api) as target:
        found = claims(await run_all_probes(target.base, discovered_endpoints=["/api/orders", "/api/nothing"]))

    assert [title for _, title, _ in found] == ["REST resource leaks data without authentication: /api/orders"]


async def test_the_login_does_not_go_to_a_script_on_another_port():
    partner = "https://old-partner.example.org/donate"

    async def script(_request, _body):
        return page(f"var allowed = ['{partner}']")

    async with Site(script) as other:

        async def shop(request, _body):
            if partner in request.query.get("to", ""):
                return web.Response(status=302, headers={"Location": request.query["to"]})
            return page(f"<html><script src='{other.base}/other.js'></script><script src='/own.js'></script></html>" if request.path == "/" else "")

        async with Site(shop) as target:
            findings = await run_all_probes(target.base, captured_auth={"token": "operator", "kind": "bearer"})

    assert any(r.path == "/own.js" and "Authorization" in r.headers for r in target.requests)
    assert not any("Authorization" in r.headers for r in other.requests)
    assert any(f["title"].startswith("Open Redirect") for f in findings), "that script names the addresses the site redirects to"
