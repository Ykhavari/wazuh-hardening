#!/bin/bash
set -euo pipefail
new="${1:-}"
[[ "$new" =~ ^4\.14\.[0-9]+$ ]] || { echo "Usage: wazuh-upgrade 4.14.N"; exit 1; }
cd /opt/wazuh/wazuh-docker/single-node
backup="/root/docker-compose.$(date +%F-%H%M%S).yml"
install -m 600 docker-compose.yml "$backup"
sed -i -E "s#(wazuh/wazuh-(manager|indexer|dashboard)):[0-9.]+#\1:$new#" docker-compose.yml
if ! docker compose pull; then
  cat "$backup" > docker-compose.yml
  echo "Download failed. Nothing was changed."
  exit 1
fi
docker compose up -d
docker compose ps
