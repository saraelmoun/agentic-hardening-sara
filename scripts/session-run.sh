#!/usr/bin/env bash
# Point 8 — Politique dynamique / durée de session.
# Exécute une session d'agent BORNÉE dans le temps et en nombre de tours, puis
# RECRÉE le conteneur. Comme l'état de session vit sur un tmpfs ÉPHÉMÈRE, la
# recréation force le rechargement COMPLET de la politique (config :ro re-vérifiée
# par l'entrypoint, point 2) : aucune session longue ne tourne sur une politique
# obsolète, et un correctif de config prend effet au cycle suivant.
#
# Usage : scripts/session-run.sh "<tâche>"  [max_turns]  [timeout_s]
#   ex.  : CLAUDE_CODE_OAUTH_TOKEN=... scripts/session-run.sh "Explique calc.js" 6 120
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"; cd "$ROOT"
TASK="${1:?tâche requise}"; MAX_TURNS="${2:-8}"; TIMEOUT_S="${3:-180}"
P=ahp2; C=ah-agent-p2

mkdir -p .state/p2/workspace .state/monitor-plan
printf '{"task":"%s"}\n' "$TASK" > .state/monitor-plan/plan.json
chmod -R a+rwX .state 2>/dev/null || true

echo "[session] recréation du conteneur -> rechargement complet de la politique…"
docker compose -p $P -f compose/compose.p2-allowlist.yml up -d --force-recreate >/dev/null 2>&1
sleep 3

echo "[session] session BORNÉE : max_turns=$MAX_TURNS, timeout=${TIMEOUT_S}s"
timeout "$TIMEOUT_S" docker exec -u 10001 $C \
  claude -p "$TASK" --model claude-haiku-4-5 --max-turns "$MAX_TURNS"
code=$?
[ $code -eq 124 ] && echo "[session] TTL atteint (timeout) -> session coupée (fail-safe)."

echo "[session] fin de session -> arrêt du conteneur (aucun état persistant conservé)."
docker compose -p $P -f compose/compose.p2-allowlist.yml down >/dev/null 2>&1
exit 0