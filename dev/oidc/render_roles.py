#!/usr/bin/env python3
"""Render the checked-in role mappings as a GoCD roles XML fragment; never apply it."""
import json
from pathlib import Path
import sys
import xml.etree.ElementTree as ET

path = Path(__file__).with_name('role-mappings.json')
roles = ET.Element('roles')
for config in json.loads(path.read_text())['role_configs']:
    role = ET.SubElement(roles, 'pluginRole', name=config['name'], authConfigId=config['auth_config_id'])
    for key, value in config['configuration'].items():
        prop = ET.SubElement(role, 'property')
        ET.SubElement(prop, 'key').text = key
        ET.SubElement(prop, 'value').text = value
ET.indent(roles)
sys.stdout.write(ET.tostring(roles, encoding='unicode') + '\n')
