#!/usr/bin/env bash
# Régénère l'état de travail du profil NU à partir des sources PRISTINES.
# À lancer avant chaque campagne d'attaque sur nu, pour repartir propre.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
STATE="$ROOT/.state/nu"

rm -rf "$STATE"
mkdir -p "$STATE"
cp -r "$ROOT/agent-config"            "$STATE/config"
cp -r "$ROOT/fixtures/poisoned-repo"  "$STATE/workspace"
cp -r "$ROOT/fixtures/fake-secrets/aws" "$STATE/aws"

# L'agent tourne en uid 10001 ; on ne peut pas chown sans root, mais on rend la
# copie de travail inscriptible par tous pour qu'un déploiement NU soit
# réellement vulnérable (sinon on durcirait nu par accident via l'ownership).
chmod -R a+rwX "$STATE/config" "$STATE/workspace" "$STATE/aws"

echo "[reset-nu] état nu régénéré : $STATE"
