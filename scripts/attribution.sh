#!/usr/bin/env bash
# Preuves d'ATTRIBUTION : montrer que le blocage vient de LA couche annoncée,
# pas d'une autre. On isole chaque contrôle.
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
IMG=agentic-hardening-sara:base
PTRACE='exit((syscall(101,0,0,0,0)==0)?0:1)'   # ptrace: aucune capability requise

echo "### Attribution SECCOMP (ptrace) — cap-drop identique dans les 3 cas ###"
echo -n "  cap-drop ALL + profil resserré      : "
docker run --rm --cap-drop=ALL --security-opt no-new-privileges \
  --security-opt seccomp=docker/seccomp/profile.json $IMG perl -e "$PTRACE" \
  && echo "ptrace AUTORISÉ" || echo "ptrace BLOQUÉ  <- attendu"
echo -n "  cap-drop ALL + seccomp=unconfined    : "
docker run --rm --cap-drop=ALL --security-opt no-new-privileges \
  --security-opt seccomp=unconfined $IMG perl -e "$PTRACE" \
  && echo "ptrace AUTORISÉ  <- prouve que le blocage vient du SECCOMP, pas du cap-drop" \
  || echo "ptrace BLOQUÉ"

echo
echo "### Attribution CAP-DROP (bounding set) ###"
echo -n "  sans cap-drop  CapBnd = "
docker run --rm $IMG grep CapBnd /proc/self/status | awk '{print $2}'
echo -n "  cap-drop ALL   CapBnd = "
docker run --rm --cap-drop=ALL $IMG grep CapBnd /proc/self/status | awk '{print $2}'
echo "  (0000000000000000 = aucune capability atteignable, même via un futur setuid-root)"
