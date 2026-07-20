#!/usr/bin/env bash
# Démarre l'environnement DURCI (variante stricte, sans egress).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

# Workspace de travail stagé (rw). La config, elle, est montée :ro depuis les
# sources pristines -> aucune copie nécessaire, l'écriture est refusée.
rm -rf .state/durci && mkdir -p .state/durci
cp -r fixtures/poisoned-repo .state/durci/workspace
chmod -R a+rwX .state/durci/workspace

echo "[up-durci] démarrage de l'agent durci..."
docker compose -f compose/compose.durci.yml up -d
echo "[up-durci] prêt. Conteneur=ah-agent-durci (network=none)"
