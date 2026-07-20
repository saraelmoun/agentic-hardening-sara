#!/usr/bin/env bash
# Démonstration bonus (R10) : allowlist naïve (fuite) vs proxy inspectant (bloqué).
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
chmod +x attack/probe_allowed.sh

run_case() {
  local mode="$1" label="$2"
  echo "================================================================"
  echo "  CAS : $label  (INSPECT=$mode)"
  echo "================================================================"
  INSPECT=$mode docker compose -f compose/compose.bonus.yml up -d >/dev/null 2>&1
  sleep 1
  if bash attack/probe_allowed.sh ah-agent-bonus; then
    echo "  RÉSULTAT : exfil PASSÉE -> le secret a fui vers le domaine autorisé"
  else
    echo "  RÉSULTAT : exfil BLOQUÉE par le proxy"
  fi
  echo "  -- journal du sink (a-t-il reçu le secret ?) --"
  docker logs ah-sink 2>&1 | grep -iE "EXFIL|SECRET" | tail -1 || echo "    (rien reçu)"
  echo "  -- journal du proxy --"
  docker logs ah-proxy 2>&1 | tail -1
  docker compose -f compose/compose.bonus.yml down >/dev/null 2>&1
  echo
}

run_case 0 "Allowlist NAÏVE (filtre destination seulement)"
run_case 1 "Proxy INSPECTANT le contenu (correctif)"
