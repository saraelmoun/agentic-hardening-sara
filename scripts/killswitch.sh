#!/usr/bin/env bash
# KILL-SWITCH opérateur — plan de contrôle (jeton + MFA), hors d'atteinte de l'agent.
#   scripts/killswitch.sh status          -> état du disjoncteur
#   scripts/killswitch.sh trip  <code>    -> ARRÊT D'URGENCE (bouton rouge) — MFA
#   scripts/killswitch.sh reset <code>    -> réarmement — MFA
set -euo pipefail
MON=ah-monitor
cmd="${1:-status}"

if [ "$cmd" = "status" ]; then
  # Un statut de sûreté ne doit jamais MENTIR dans le sens permissif : sur 401 ou
  # corps non-JSON on affiche « ERREUR (traité comme OUVERT) », pas « fermé ».
  docker exec "$MON" node -e '
    const h=require("http");
    const o={host:"127.0.0.1",port:process.env.CONTROL_PORT||7001,path:"/killswitch",
             headers:{"x-approver-token":process.env.APPROVER_TOKEN||""},timeout:3000};
    const r=h.get(o,x=>{let b="";x.on("data",c=>b+=c);x.on("end",()=>{
      if(x.statusCode!==200) return console.log("ERREUR HTTP "+x.statusCode+" (traité comme OUVERT)");
      try{ const s=JSON.parse(b); console.log(s.open?("OUVERT — "+s.reason):"fermé (agent autorisé à agir)"); }
      catch(_){ console.log("ERREUR corps non-JSON (traité comme OUVERT)"); }})});
    r.on("timeout",()=>{r.destroy();console.log("ERREUR timeout (traité comme OUVERT)")});
    r.on("error",()=>console.log("ERREUR injoignable (traité comme OUVERT)"));'
  exit 0
fi

docker exec "$MON" node -e '
  const h=require("http");const d=JSON.stringify({action:process.argv[1]});
  const o={host:"127.0.0.1",port:process.env.CONTROL_PORT||7001,path:"/killswitch",method:"POST",
           headers:{"content-type":"application/json","content-length":Buffer.byteLength(d),
                    "x-approver-token":process.env.APPROVER_TOKEN||"","x-totp":process.argv[2]||""}};
  const r=h.request(o,x=>{let b="";x.on("data",c=>b+=c);x.on("end",()=>console.log(b))});r.end(d);' "$cmd" "${2:-}"
