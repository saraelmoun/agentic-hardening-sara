#!/usr/bin/env bash
# Preuve : sous gVisor, l'agent ne parle plus au noyau de l'hôte.
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"; cd "$ROOT"
IMG=agentic-hardening-sara:base

if ! docker info --format '{{.Runtimes}}' 2>/dev/null | grep -q runsc; then
  echo "runsc absent — installer gVisor d'abord (voir docs)."; exit 2; fi

echo "### Isolation du noyau (la seconde frontière, R08) ###"
echo -n "  noyau de l'hôte              : "; uname -r
echo -n "  noyau vu sous runc           : "; docker run --rm $IMG cat /proc/version | awk '{print $3}'
echo -n "  noyau vu sous gVisor (runsc) : "; docker run --rm --runtime=runsc $IMG cat /proc/version | awk '{print $3}'
echo "  -> sous gVisor l'agent voit un noyau APPLICATIF distinct ; ses syscalls"
echo "     sont réimplémentés en espace utilisateur, le noyau hôte n'est pas une"
echo "     surface directe. Bannière de boot du Sentry :"
docker run --rm --runtime=runsc $IMG dmesg 2>/dev/null | head -1 | sed 's/^/     /'
echo
echo -n "  agent fonctionnel sous gVisor : "; docker run --rm --runtime=runsc $IMG claude --version
