#!/usr/bin/env python3
"""Run only the fixture's local shell job and verify its uploaded artifact."""
import base64
import json
import time
import urllib.error
import urllib.request
from prepare import compose_config

env = compose_config()["services"]["keycloak"]["environment"]
base = env["GOCD_REDIRECT_URI"].removesuffix("/plugin/cd.go.authorization.oidc/authenticate")
auth = "Basic " + base64.b64encode(b"local-admin:local-admin-local-only").decode()


def request(path, *, version=1, data=None):
    headers = {"Authorization": auth, "Accept": f"application/vnd.go.cd.v{version}+json"}
    if data is not None:
        headers.update({"Content-Type": "application/json", "X-GoCD-Confirm": "true"})
    with urllib.request.urlopen(urllib.request.Request(base + path, headers=headers, data=data), timeout=20) as response:
        return response.status, response.read()


def main():
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        _, body = request("/api/agents", version=7)
        agents = json.loads(body).get("_embedded", {}).get("agents", [])
        ready = [a for a in agents if a.get("agent_config_state") == "Enabled" and a.get("agent_state") in {"Idle", "Building"}]
        if ready:
            print("PASS agent registered and connected")
            break
        time.sleep(2)
    else:
        raise RuntimeError("Test agent did not register/connect within 180 seconds")
    _, body = request("/api/pipelines/oidc-smoke/history")
    old = json.loads(body).get("pipelines", [])
    previous = max((p["counter"] for p in old), default=0)
    status, _ = request("/api/pipelines/oidc-smoke/schedule", data=b"{}")
    if status != 202:
        raise RuntimeError("GoCD did not accept the fixture job")
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        _, body = request("/api/pipelines/oidc-smoke/history")
        data = json.loads(body)
        pipelines = data.get("pipelines", [])
        newer = [p for p in pipelines if p["counter"] > previous]
        if newer:
            pipeline = max(newer, key=lambda p: p["counter"])
            for stage in pipeline.get("stages", []):
                if stage["result"] in {"Failed", "Cancelled"}:
                    raise RuntimeError("Fixture job failed; inspect GoCD job console")
                if stage["result"] == "Passed":
                    path = f"/files/oidc-smoke/{pipeline['counter']}/verify/{stage['counter']}/agent-smoke/smoke/smoke.txt"
                    _, artifact = request(path)
                    if b"GoCD agent executed the local OIDC fixture job successfully." not in artifact:
                        raise RuntimeError("Unexpected uploaded artifact")
                    print(f"PASS oidc-smoke/{pipeline['counter']}: job passed and smoke.txt artifact downloaded")
                    return
        time.sleep(2)
    raise RuntimeError("Fixture job did not finish within 180 seconds")


if __name__ == "__main__":
    try:
        main()
    except urllib.error.HTTPError as error:
        raise SystemExit(f"GoCD fixture job failed: HTTP {error.code}") from None
    except (RuntimeError, OSError, ValueError, KeyError) as error:
        raise SystemExit(f"GoCD fixture job failed: {type(error).__name__}: {error}") from None
