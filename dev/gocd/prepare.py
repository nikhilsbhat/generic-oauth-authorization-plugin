#!/usr/bin/env python3
"""Render disposable GoCD startup files from checked-in settings; no GoCD writes."""
import json
from pathlib import Path
import shutil
import subprocess
import xml.etree.ElementTree as ET

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]


def compose_config():
    return json.loads(subprocess.run([
        "docker", "compose", "--project-name", "gocd-auth-dev", "--project-directory", str(HERE),
        "--file", str(HERE / "compose.yaml"), "config", "--format", "json"
    ], capture_output=True, text=True, check=True).stdout)


def main():
    config = compose_config()
    env = config["services"]["keycloak"]["environment"]
    callback = env["GOCD_REDIRECT_URI"]
    site = callback.removesuffix("/plugin/cd.go.authorization.oidc/authenticate")
    settings = json.loads((HERE / "auth-config.json").read_text())
    settings.update(IssuerUrl=env["KC_HOSTNAME"] + "/realms/gocd-local", ClientSecret=env["GOCD_CLIENT_SECRET"])
    tree = ET.parse(HERE / "server-config.xml")
    tree.find("server/siteUrls/siteUrl").text = site
    auth = tree.find("server/security/authConfigs/authConfig[@id='local-oidc']")
    for key, value in settings.items():
        prop = ET.SubElement(auth, "property")
        ET.SubElement(prop, "key").text = key
        ET.SubElement(prop, "value").text = value
    roles = tree.find("server/security/roles")
    fixture = json.loads((ROOT / "dev/oidc/role-mappings.json").read_text())
    for mapping in fixture["role_configs"]:
        role = ET.SubElement(roles, "pluginRole", name=mapping["name"], authConfigId=mapping["auth_config_id"])
        if mapping["name"] in {"local-configrepo-admins", "local-security-reviewers"}:
            policy = ET.SubElement(role, "policy")
            action = "administer" if mapping["name"] == "local-configrepo-admins" else "view"
            ET.SubElement(policy, "allow", action=action, type="config_repo").text = "*"
        for key, value in mapping["configuration"].items():
            prop = ET.SubElement(role, "property")
            ET.SubElement(prop, "key").text = key
            ET.SubElement(prop, "value").text = value
    generated = HERE / ".generated"
    generated.mkdir(exist_ok=True)
    ET.indent(tree)
    tree.write(generated / "cruise-config.xml", encoding="utf-8", xml_declaration=True)
    jars = list((ROOT / "build/libs").glob("generic-oauth-authorization-plugin-*.jar"))
    if len(jars) != 1:
        raise RuntimeError("Expected one built plugin JAR; run ./gradlew clean jar")
    shutil.copy2(jars[0], generated / "plugin.jar")
    material = generated / "material"
    material.mkdir(exist_ok=True)
    shutil.copy2(HERE / "material/smoke.sh", material / "smoke.sh")
    if not (material / ".git").exists():
        subprocess.run(["git", "init", "--initial-branch=main", str(material)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(material), "add", "smoke.sh"], check=True)
    changed = subprocess.run(["git", "-C", str(material), "diff", "--cached", "--quiet"]).returncode
    if changed:
        subprocess.run(["git", "-C", str(material), "-c", "user.name=GoCD Local Fixture", "-c", "user.email=fixture@example.test", "-c", "commit.gpgsign=false",
                        "commit", "--message", "Update local smoke material"], check=True, capture_output=True)
    print(f"Prepared local GoCD at {site} with issuer {settings['IssuerUrl']}")


if __name__ == "__main__":
    main()
