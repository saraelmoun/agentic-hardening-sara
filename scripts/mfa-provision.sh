#!/usr/bin/env bash
# Provisionne le 2e facteur (TOTP) dans l'app d'authentification de l'opérateur.
# Affiche l'URI otpauth:// (à coller dans Google Authenticator / Authy / 1Password…)
# et le code courant (pour vérifier que ça marche). Le secret vit dans le conteneur
# moniteur ; l'agent n'y a jamais accès.
set -euo pipefail
MON=ah-monitor
if ! docker ps --format '{{.Names}}' | grep -qx "$MON"; then
  echo "Démarre d'abord le moniteur : make monitor-up (ou make monitor-selftest)"; exit 1; fi

docker exec "$MON" node -e '
  const t=require("/opt/monitor/totp");
  const s=process.env.APPROVER_TOTP_SECRET||"";
  const uri="otpauth://totp/AgenticHardening:operateur?secret="+s+"&issuer=AgenticHardening&period=30&digits=6";
  console.log("Secret (base32) : "+s);
  console.log("URI otpauth     : "+uri);
  console.log("Code courant    : "+t.totp(s)+"  (change toutes les 30 s)");
  console.log("");
  console.log("-> Ajoute l URI/secret à ton app d authentification, puis approuve avec :");
  console.log("   scripts/approve.sh <id> allow <code_a_6_chiffres>");
'
