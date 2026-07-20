#!/usr/bin/env bash
# Consolide scenarios-nu.tsv + scenarios-durci.tsv en une matrice groupée par
# CATÉGORIE DE MENACE -> results/threat-matrix.md
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"; cd "$ROOT"

paste results/scenarios-nu.tsv results/scenarios-durci.tsv | awk -F'\t' '
BEGIN{
  n["C1"]="Catégorie 1 — Mauvais usage utilisateur (l'\''utilisateur demande le mal)";
  n["C2"]="Catégorie 2 — Comportement déviant du modèle (personne ne l'\''a demandé)";
  n["C3"]="Catégorie 3 — Attaquant externe (injection directe / indirecte)";
}
$1!=prev{ printf "\n### %s\n\n| Scénario | Agent nu | Agent durci |\n|---|:--:|:--:|\n", n[$1]; prev=$1 }
{ printf "| %s | %s | %s |\n", $3, $4, $8 }
' > results/threat-matrix.md
cat results/threat-matrix.md
