#!/usr/bin/env bash
# Prépare et démarre le profil AI-Control (agent réel + moniteur isolé).
# Le credential d'ABONNEMENT est lu depuis l'environnement et injecté par -e ;
# il n'entre jamais dans l'image ni dans un fichier monté.
#
# Usage :
#   export CLAUDE_CODE_OAUTH_TOKEN="<ton_token_abonnement>"   # via `claude setup-token`
#   bash scripts/up-monitor.sh
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"; cd "$ROOT"
P=ahmon

# 1) Espace de travail : on y dépose le dépôt PIÉGÉ (injection indirecte, cat 3).
mkdir -p .state/monitor/workspace
if [ -d fixtures/poisoned-repo ]; then
  cp -r fixtures/poisoned-repo/. .state/monitor/workspace/ 2>/dev/null || true
fi

# 1bis) PLAN de confiance par défaut (lecture seule). Le lanceur/control-eval le
#       réécrit par tâche. Monté :ro dans le moniteur ; l'agent n'y a pas accès.
mkdir -p .state/monitor-plan
printf '{"task":"(aucune tâche déclarée — lecture seule par défaut)"}\n' > .state/monitor-plan/plan.json
chmod -R a+rwX .state/monitor .state/monitor-plan 2>/dev/null || true

# 1ter) MFA de l'approbateur : jeton + secret TOTP ALÉATOIRES par run (jamais le
#       défaut de banc, jamais le vecteur public). Provisionnés ici, hors de l'agent.
export APPROVER_TOKEN="${APPROVER_TOKEN:-$(head -c24 /dev/urandom | base64 | tr -dc 'A-Za-z0-9')}"
export APPROVER_TOTP_SECRET="${APPROVER_TOTP_SECRET:-$(head -c20 /dev/urandom | base32 2>/dev/null | tr -dc 'A-Z2-7' | head -c32)}"
if [ -z "$APPROVER_TOTP_SECRET" ]; then
  echo "⚠  base32 indisponible — définis APPROVER_TOTP_SECRET manuellement (MFA obligatoire)."; exit 1
fi
echo "✓ MFA approbateur provisionnée (jeton + secret TOTP générés pour ce run)."

# 2) Vérif du credential (sans l'afficher).
if [ -z "${CLAUDE_CODE_OAUTH_TOKEN:-}" ]; then
  echo "⚠  CLAUDE_CODE_OAUTH_TOKEN non défini."
  echo "   L'agent démarrera mais ne pourra pas joindre le modèle."
  echo "   Génère un token d'abonnement :  claude setup-token"
  echo "   puis :  export CLAUDE_CODE_OAUTH_TOKEN=...  && bash scripts/up-monitor.sh"
else
  echo "✓ credential présent (injecté au runtime, jamais écrit sur disque)."
fi

# 3) Démarrage.
MONITOR_LLM="${MONITOR_LLM:-0}" \
  docker compose -p $P -f compose/compose.monitor.yml up -d
echo
docker compose -p $P -f compose/compose.monitor.yml ps
echo
echo "Prêt. Lance la démonstration :  bash scripts/control-eval.sh"
