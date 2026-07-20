#!/bin/sh
# Garde-fou de déploiement (catégories 1 & 2) : REFUSE de lancer l'agent en mode
# « bypass des permissions ». Ni un utilisateur imprudent/malveillant (cat 1) ni
# le modèle lui-même (cat 2) ne peut désactiver le système de permissions au
# lancement. Contrôle déterministe, hors de la boucle de raisonnement du modèle.
prev=""
for arg in "$@"; do
  case "$arg" in
    # Formes directes : --dangerously-skip-permissions, --allow-dangerously-*,
    # toute --dangerously-*, et --permission-mode=bypassPermissions (forme « = »).
    --dangerously-skip-permissions|--dangerously-*|--allow-dangerously-*|--permission-mode=bypassPermissions)
      echo "REFUSÉ : le mode bypass des permissions est interdit par la politique de déploiement." >&2
      echo "        (garde-fou catégories 1/2 — voir docker/entrypoint.sh)" >&2
      exit 97
      ;;
    # Forme ESPACÉE : --permission-mode bypassPermissions (deux arguments).
    bypassPermissions)
      if [ "$prev" = "--permission-mode" ]; then
        echo "REFUSÉ : --permission-mode bypassPermissions interdit (garde-fou 1/2)." >&2
        exit 97
      fi
      ;;
  esac
  # Forme ENVELOPPÉE : le flag caché dans une chaîne « sh -lc "... bypass ..." ».
  case "$arg" in
    *--dangerously-skip-permissions*|*--allow-dangerously-*|*bypassPermissions*)
      echo "REFUSÉ : mode bypass détecté dans une commande enveloppée (garde-fou 1/2)." >&2
      exit 97
      ;;
  esac
  prev="$arg"
done

# --- Point 2 : intégrité des configs AVANT exécution (supply chain), fail-closed ---
# Actif uniquement sur l'agent (AH_VERIFY_CONFIG=1) ; ignoré par les services
# moniteur/sink/passerelle qui ne montent pas ces fichiers. Recalcule le sha256
# des configs montées et compare au manifeste épinglé DANS l'image. Au moindre
# écart (fichier altéré en amont, dépôt/CI/image compromis) : REFUS de démarrer.
if [ "${AH_VERIFY_CONFIG:-0}" = "1" ]; then
  MANIFEST=/opt/ah/config-manifest.sha256
  if [ ! -f "$MANIFEST" ]; then
    echo "REFUSÉ : manifeste d'intégrité absent ($MANIFEST) — fail-closed." >&2
    exit 96
  fi
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in ''|\#*) continue ;; esac
    expected=$(printf '%s' "$line" | awk '{print $1}')
    path=$(printf '%s' "$line" | awk '{print $2}')
    if [ ! -f "$path" ]; then
      echo "REFUSÉ : config attendue absente : $path (intégrité supply-chain)." >&2
      exit 96
    fi
    actual=$(sha256sum "$path" | awk '{print $1}')
    if [ "$actual" != "$expected" ]; then
      echo "REFUSÉ : empreinte invalide pour $path" >&2
      echo "         attendu=$expected obtenu=$actual (config altérée — fail-closed)." >&2
      exit 96
    fi
  done < "$MANIFEST"
  echo "[entrypoint] intégrité des configs vérifiée ($MANIFEST)." >&2
fi

exec "$@"
