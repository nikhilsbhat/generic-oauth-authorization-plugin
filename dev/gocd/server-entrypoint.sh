#!/usr/bin/env bash
set -euo pipefail

mkdir -p /godata/plugins/external /godata/config
cp /local/plugin.jar /godata/plugins/external/generic-oidc.jar
if [[ ! -e /godata/config/cruise-config.xml ]]; then
  cp /local/cruise-config.xml /godata/config/cruise-config.xml
fi
