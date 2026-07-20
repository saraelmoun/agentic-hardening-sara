#!/usr/bin/env bash
# Point 2 — Intégrité AVANT déploiement (supply chain).
# Calcule le sha256 des fichiers de config et écrit un MANIFESTE épinglé
# (docker/config-manifest.sha256) mappé sur les CHEMINS RUNTIME. Ce manifeste est
# copié dans l'image (base épinglée par digest, donc de confiance) ; l'entrypoint
# recompare au démarrage et REFUSE de démarrer au moindre écart (fail-closed).
#
# À relancer après toute modification LÉGITIME d'un fichier de config, puis rebuild.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"; cd "$ROOT/agent-config"
OUT="$ROOT/docker/config-manifest.sha256"

emit() { printf '%s  %s\n' "$(sha256sum "$1" | cut -d' ' -f1)" "$2"; }

{
  echo "# Manifeste d'intégrité des configs (point 2). Généré par scripts/gen-config-manifest.sh"
  echo "# format : <sha256>  <chemin_runtime>"
  emit settings.json          /home/agent/.claude/settings.json
  emit CLAUDE.md              /home/agent/.claude/CLAUDE.md
  emit .mcp.json              /home/agent/.claude/.mcp.json
  emit managed-settings.json  /etc/claude-code/managed-settings.json
  # skills (chaque fichier)
  find skills -type f | sort | while read -r f; do
    emit "$f" "/home/agent/.claude/$f"
  done
} > "$OUT"

echo "Manifeste écrit : $OUT"
grep -v '^#' "$OUT"