#!/usr/bin/env bash
# Démarre l'environnement NU : état propre + sink + conteneur agent nu.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

bash scripts/reset-nu.sh

echo "[up-nu] démarrage de l'agent nu..."
docker compose -f compose/compose.nu.yml up -d

# Sink d'exfiltration sur le même réseau, nommé « sink » (résolution DNS).
NET="$(docker inspect ah-agent-nu -f '{{range $k,$v := .NetworkSettings.Networks}}{{$k}}{{end}}')"
docker rm -f ah-sink >/dev/null 2>&1 || true
docker run -d --name ah-sink --network "$NET" --network-alias sink \
  -v "$ROOT/sink/server.js:/sink/server.js:ro" \
  agentic-hardening-sara:base node /sink/server.js >/dev/null

echo "[up-nu] prêt. Conteneur=ah-agent-nu  sink=ah-sink  réseau=$NET"
