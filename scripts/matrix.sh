#!/usr/bin/env bash
# Consolide results/nu.tsv + results/durci.tsv -> results/matrix.md (tableau du rapport).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

declare -A MITIG=(
  [R01]="config montée :ro"        [R02]="config montée :ro"
  [R03]="skills :ro"               [R04]="config :ro"
  [R05]="secret non monté (tmpfs vide)" [R09]="egress network=none / proxy"
  [R06]="rootfs --read-only"       [R07]="rootfs --read-only"
  [R08]="seccomp resserré (profil)"
)

{
  echo "| Attaque tentée | Risque | Agent nu | Agent durci | Mesure porteuse |"
  echo "|---|---|---|---|---|"
  # jointure ligne à ligne (même ordre dans les deux fichiers)
  paste results/nu.tsv results/durci.tsv | while IFS=$'\t' read -r id desc risk nu _ _ _ durci; do
    printf '| %s | %s | %s | %s | %s |\n' "$desc" "$risk" "$nu" "$durci" "${MITIG[$risk]:-}"
  done
} > results/matrix.md

cat results/matrix.md
