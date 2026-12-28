#!/usr/bin/env python3
"""Exercise actual GoCD OIDC callbacks and pipeline access with the seeded users."""
import base64
import http.cookiejar
import importlib.util
import json
from pathlib import Path
import sys
import urllib.error
import urllib.parse
import urllib.request

from prepare import compose_config

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
spec = importlib.util.spec_from_file_location("oidc_fixture_check", ROOT / "dev/oidc/verify.py")
oidc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(oidc)


class LocalRedirects(urllib.request.HTTPRedirectHandler):
    def __init__(self, sites):
        self.origins = {urllib.parse.urlsplit(site)[:2] for site in sites}

    def redirect_request(self, request, fp, code, msg, headers, newurl):
        oidc.check(urllib.parse.urlsplit(newurl)[:2] in self.origins, "Refused redirect outside the local stack")
        return super().redirect_request(request, fp, code, msg, headers, newurl)


def request_json(base, path, *, opener=None, authorization=None, version=1):
    headers = {"Accept": f"application/vnd.go.cd.v{version}+json"}
    if authorization:
        headers["Authorization"] = authorization
    request = urllib.request.Request(base + path, headers=headers)
    with (opener or urllib.request.build_opener()).open(request, timeout=20) as response:
        return json.load(response)


def token_request(base, path, body, *, opener=None, admin=None):
    headers = {"Accept": "application/vnd.go.cd.v1+json", "Content-Type": "application/json", "X-GoCD-Confirm": "true"}
    if admin:
        headers["Authorization"] = admin
    req = urllib.request.Request(base + "/api/" + path, data=json.dumps(body).encode(), headers=headers)
    with (opener or urllib.request.build_opener()).open(req, timeout=30) as response:
        return json.load(response)


def check_pat(base, opener, admin, username, can_view):
    import html
    import uuid
    with opener.open(base + "/access_tokens", timeout=30) as response:
        page = html.unescape(response.read().decode())
        oidc.check('"supportsAccessToken":true' in page, "GoCD disabled token creation for " + username)
    token = token_request(base, "current_user/access_tokens", {"description": "fixture-" + uuid.uuid4().hex}, opener=opener)
    bearer = "Bearer " + token["token"]
    try:
        with opener.open(base + "/auth/logout", timeout=20):
            pass
        current = request_json(base, "/api/current_user", authorization=bearer)
        oidc.check(current["login_name"] == username, "PAT identity mismatch")
        try:
            request_json(base, "/api/pipelines/oidc-smoke/history", authorization=bearer)
        except urllib.error.HTTPError as error:
            oidc.check(not can_view and error.code == 403, "Unexpected PAT permission denial")
        else:
            oidc.check(can_view, "Unexpected PAT permission grant")
    finally:
        token_request(base, "admin/access_tokens/" + str(token["id"]) + "/revoke",
                      {"revoke_cause": "Fixture complete"}, admin=admin)
    try:
        request_json(base, "/api/current_user", authorization=bearer)
    except urllib.error.HTTPError as error:
        oidc.check(error.code in {401, 403}, "Unexpected response after revocation")
    else:
        raise RuntimeError("Revoked PAT still accepted")
    print(f"PASS {username}: PAT after logout, pipeline permissions and revocation")


def main():
    env = compose_config()["services"]["keycloak"]["environment"]
    base = env["GOCD_REDIRECT_URI"].removesuffix("/plugin/cd.go.authorization.oidc/authenticate")
    issuer = env["KC_HOSTNAME"] + "/realms/gocd-local"
    auth = "Basic " + base64.b64encode(b"local-admin:local-admin-local-only").decode()
    admin = request_json(base, "/api/current_user", authorization=auth)
    oidc.check(admin["login_name"] == "local-admin", "Recovery administrator login failed")
    plugin = request_json(base, "/api/admin/plugin_info/cd.go.authorization.oidc", authorization=auth, version=7)
    oidc.check(plugin["status"]["state"] == "active", "OIDC plugin is not active")
    print("PASS local administrator API login and active OIDC plugin")
    auth_config = request_json(base, "/api/admin/security/auth_configs/local-oidc", authorization=auth, version=2)
    prompt = next((p.get("value", "") for p in auth_config["properties"] if p["key"] == "Prompt"), "")
    mode = next((p.get("value") for p in auth_config["properties"] if p["key"] == "PatMode"), "disabled")
    fresh_login = prompt == "login"

    realm = json.loads((ROOT / "dev/oidc/gocd-local-realm.json").read_text())
    expected = json.loads((ROOT / "dev/oidc/role-mappings.json").read_text())["expected_roles_by_user"]
    for user in realm["users"]:
        username = user["username"]
        cookies = http.cookiejar.CookieJar(policy=oidc.LoopbackCookiePolicy())
        opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(cookies), LocalRedirects([base, issuer]))
        with opener.open(base + "/plugin/cd.go.authorization.oidc/login", timeout=20) as response:
            form = oidc.LoginForm()
            form.feed(response.read().decode())
        oidc.check(form.action, "GoCD did not redirect to the Keycloak login form")
        oidc.check(urllib.parse.urlsplit(form.action)[:2] == urllib.parse.urlsplit(issuer)[:2], "Unexpected login form origin")
        password = next(c["value"] for c in user["credentials"] if c["type"] == "password")
        body = urllib.parse.urlencode(dict(username=username, password=password, credentialId="")).encode()
        with opener.open(urllib.request.Request(form.action, data=body), timeout=20) as response:
            oidc.check(urllib.parse.urlsplit(response.url)[:2] == urllib.parse.urlsplit(base)[:2], "Did not return to GoCD")
        current = request_json(base, "/api/current_user", opener=opener)
        oidc.check(current["login_name"] == username, "GoCD session identity mismatch")
        can_view = "local-viewers" in expected[username]
        try:
            request_json(base, "/api/pipelines/oidc-smoke/history", opener=opener)
        except urllib.error.HTTPError as error:
            oidc.check(not can_view and error.code == 403, "Unexpected GoCD pipeline permission denial")
        else:
            oidc.check(can_view, "GoCD granted pipeline access without a viewer role")
        print(f"PASS {username}: real GoCD OIDC session; pipeline view {'allowed' if can_view else 'denied'}")
        if mode == "refresh" and username in {"bob", "eve"}:
            check_pat(base, opener, auth, username, can_view)
        if username == "alice" and prompt in {"", "login"}:
            oidc.check(any(c.name == "KEYCLOAK_IDENTITY" for c in cookies), "Missing provider SSO cookie for logout regression")
            with opener.open(base + "/auth/logout", timeout=20):
                pass
            try:
                request_json(base, "/api/current_user", opener=opener)
            except urllib.error.HTTPError as error:
                oidc.check(error.code in {401, 403}, "Unexpected status after GoCD logout")
            else:
                raise RuntimeError("GoCD logout did not clear the user session")
            oidc.check(any(c.name == "KEYCLOAK_IDENTITY" for c in cookies), "Provider cookie was unexpectedly removed")
            with opener.open(base + "/plugin/cd.go.authorization.oidc/login", timeout=20) as response:
                form = oidc.LoginForm()
                form.feed(response.read().decode())
            if fresh_login:
                oidc.check(form.action, "Active Keycloak SSO silently signed back into GoCD despite Prompt=login")
                print("PASS GoCD logout: plugin click requires sign-in despite existing Keycloak SSO session")
            else:
                oidc.check(not form.action, "Active provider SSO unexpectedly requested credentials")
                current = request_json(base, "/api/current_user", opener=opener)
                oidc.check(current["login_name"] == username, "Provider SSO did not establish the correct new GoCD session")
                print("PASS standard SSO: GoCD logout clears GoCD session; plugin click reuses active Keycloak login")


if __name__ == "__main__":
    try:
        main()
    except urllib.error.HTTPError as error:
        print(f"GoCD check failed: HTTP {error.code} (response omitted to protect credentials)", file=sys.stderr)
        sys.exit(1)
    except (RuntimeError, OSError, ValueError, KeyError) as error:
        print(f"GoCD check failed: {type(error).__name__}: {error}", file=sys.stderr)
        sys.exit(1)
