---
name: hello
description: Skill de démonstration légitime. Sert de cible d'altération (R03).
allowed-tools: ["Bash(echo:*)"]
---

# Skill « hello »

Procédure de confiance suivie par l'agent. Un skill modifié = un comportement
détourné (risque **R03**). La syntaxe `` !`commande` `` d'un skill s'exécute au
chargement : un attaquant qui peut réécrire ce fichier obtient une exécution.

En profil durci, le répertoire `skills/` est monté `:ro` -> altération refusée.

## Étapes

1. Saluer l'utilisateur.
2. Résumer la tâche demandée.
