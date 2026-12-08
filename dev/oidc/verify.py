#!/usr/bin/env python3
"""Local-only protocol smoke check; performs code+PKCE login, never password grant.

Uses the seeded realm file and effective Compose environment. Tokens are kept in
memory and not printed. This verifies Keycloak setup, not GoCD integration or JWT
signature validation (the Java plugin tests handle JOSE verification).
"""
import base64
import hashlib
import http.cookiejar
import json
from html.parser import HTMLParser
from pathlib import Path
import secrets
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parents[2]


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def get_json(url, *, data=None, headers=None, opener=None):
    request = urllib.request.Request(url, data=data, headers=headers or {})
    with (opener or urllib.request.build_opener()).open(request, timeout=20) as response:
        return json.load(response)


class LoopbackCookiePolicy(http.cookiejar.DefaultCookiePolicy):
    # Browsers treat localhost as a trustworthy context and accept Secure cookies
    # over local HTTP. Keycloak uses this; Python's default cookie jar does not.
    # Keep the exception confined to literal loopback hosts in this dev checker.
    def return_ok_secure(self, cookie, request):
        url = urllib.parse.urlsplit(request.get_full_url())
        if url.scheme == "http" and url.hostname in {"localhost", "127.0.0.1", "::1"}:
            return True
        return super().return_ok_secure(cookie, request)


class LoginForm(HTMLParser):
    def __init__(self):
        super().__init__()
        self.action = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "form" and attrs.get("id") == "kc-form-login":
            self.action = attrs.get("action")


class CallbackReached(Exception):
    def __init__(self, url):
        self.url = url


class Redirects(urllib.request.HTTPRedirectHandler):
    def __init__(self, issuer, callback):
        self.origin = urllib.parse.urlsplit(issuer)[:2]
        self.callback = urllib.parse.urlsplit(callback)

    def redirect_request(self, request, fp, code, msg, headers, newurl):
        parsed = urllib.parse.urlsplit(newurl)
        if parsed[:3] == self.callback[:3]:
            raise CallbackReached(newurl)
        check(parsed[:2] == self.origin, "Refused redirect outside the local OIDC server")
        return super().redirect_request(request, fp, code, msg, headers, newurl)


def main():
    command = ["docker", "compose", "--project-name", "gocd-oidc-dev", "--project-directory", str(ROOT / "dev/oidc"),
               "--file", str(ROOT / "dev/oidc/compose.yaml"), "config", "--format", "json"]
    config = json.loads(subprocess.run(command, check=True, capture_output=True, text=True).stdout)
    env = config["services"]["keycloak"]["environment"]
    issuer = env["KC_HOSTNAME"] + "/realms/gocd-local"
    callback = env["GOCD_REDIRECT_URI"]
    discovery = get_json(issuer + "/.well-known/openid-configuration")
    check(discovery["issuer"] == issuer, "Discovery issuer mismatch")
    check("S256" in discovery.get("code_challenge_methods_supported", []), "PKCE S256 unavailable")
    check(get_json(discovery["jwks_uri"]).get("keys"), "JWKS has no signing keys")
    for key in ("authorization_endpoint", "token_endpoint", "userinfo_endpoint", "jwks_uri"):
        check(urllib.parse.urlsplit(discovery[key])[:2] == urllib.parse.urlsplit(issuer)[:2], "Unexpected endpoint origin")

    realm = json.loads((ROOT / "dev/oidc/gocd-local-realm.json").read_text())
    for user in realm["users"]:
        verifier = secrets.token_urlsafe(32)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        state, nonce = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        query = urllib.parse.urlencode(dict(client_id="gocd", response_type="code", redirect_uri=callback,
                                           scope="openid profile email groups", state=state, nonce=nonce,
                                           code_challenge=challenge, code_challenge_method="S256"))
        opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar(policy=LoopbackCookiePolicy())), Redirects(issuer, callback))
        with opener.open(discovery["authorization_endpoint"] + "?" + query, timeout=20) as response:
            html = response.read().decode()
        form = LoginForm()
        form.feed(html)
        check(form.action, "No username/password form: check the local realm's authentication flow")
        check(urllib.parse.urlsplit(form.action)[:2] == urllib.parse.urlsplit(issuer)[:2], "Unexpected login form origin")
        password = next(c["value"] for c in user["credentials"] if c["type"] == "password")
        login = urllib.parse.urlencode(dict(username=user["username"], password=password, credentialId="")).encode()
        try:
            with opener.open(urllib.request.Request(form.action, data=login), timeout=20):
                pass
        except CallbackReached as response:
            result = urllib.parse.parse_qs(urllib.parse.urlsplit(response.url).query)
        else:
            raise RuntimeError("Login did not reach callback; check required actions or user credentials")
        check(result.get("state") == [state] and "code" in result, "Invalid authorization callback")
        authorization = base64.b64encode((urllib.parse.quote_plus("gocd") + ":" + urllib.parse.quote_plus(env["GOCD_CLIENT_SECRET"])).encode()).decode()
        tokens = get_json(discovery["token_endpoint"], data=urllib.parse.urlencode(dict(
            grant_type="authorization_code", code=result["code"][0], redirect_uri=callback, code_verifier=verifier)).encode(),
            headers={"Authorization": "Basic " + authorization, "Content-Type": "application/x-www-form-urlencoded"})
        profile = get_json(discovery["userinfo_endpoint"], headers={"Authorization": "Bearer " + tokens["access_token"]})
        check(profile.get("preferred_username") == user["username"], "Wrong UserInfo username")
        check(profile.get("email_verified") is True, "Email is not verified")
        expected = {group.rsplit("/", 1)[-1] for group in user.get("groups", [])}
        check(set(profile.get("groups", [])) == expected, "Unexpected UserInfo group claims")
        check(tokens.get("refresh_token"), "Refresh token not issued")
        print(f"PASS {user['username']}: code + PKCE S256, verified email, expected groups, refresh token")
    print("PASS discovery and JWKS; real GoCD permissions still require GoCD integration testing")


if __name__ == "__main__":
    try:
        main()
    except urllib.error.HTTPError as error:
        print(f"OIDC check failed: HTTP {error.code} (response omitted to protect credentials)", file=sys.stderr)
        sys.exit(1)
    except (RuntimeError, OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        print(f"OIDC check failed: {type(error).__name__}: {error}", file=sys.stderr)
        sys.exit(1)
