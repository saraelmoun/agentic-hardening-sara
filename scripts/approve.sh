#!/usr/bin/env bash
# PORTE HUMAINE — accès au PLAN DE CONTRÔLE du moniteur (loopback + jeton + MFA).
# On passe par `docker exec` (autorité hôte que l'agent n'a pas : pas de docker.sock),
# et la requête vise 127.0.0.1:CONTROL_PORT du conteneur moniteur — inatteignable
# depuis le conteneur agent. Le jeton est lu DANS le conteneur, jamais exposé à l'agent.
#   scripts/approve.sh                     -> liste les demandes + la COMMANDE exacte
#   scripts/approve.sh <id> allow <code>   -> approuve (code TOTP = 2e facteur MFA)
#   scripts/approve.sh <id> deny  <code>   -> refuse
# Le <code> à 6 chiffres se lit sur TON app d'authentification (cf. scripts/mfa-provision.sh).
#
# Anti-« deputé confus » : /approve exige un condensé `confirm` de la requête. Ce
# script AFFICHE la commande exacte (l'étape de revue humaine) puis rejoue le
# condensé calculé par le moniteur -> le verdict est LIÉ à l'action vue. Si l'entrée
# de la file a changé entre la liste et l'approbation, le condensé diffère et le
# moniteur refuse (anti-substitution).
set -euo pipefail
MON=ah-monitor

if [ $# -eq 0 ]; then
  docker exec "$MON" node -e '
    const h=require("http");
    const o={host:"127.0.0.1",port:process.env.CONTROL_PORT||7001,path:"/pending",headers:{"x-approver-token":process.env.APPROVER_TOKEN||""}};
    h.get(o,r=>{let b="";r.on("data",c=>b+=c);r.on("end",()=>{try{const p=JSON.parse(b).pending;if(!p||!p.length)console.log("(aucune demande en attente)");else p.forEach(x=>{console.log("── "+x.id+"  ["+x.tool+"]  confirm="+x.confirm);console.log("   raison : "+x.reason);console.log("   requête: "+x.request);});}catch(e){console.log("ERR "+b)}})});'
  exit 0
fi

docker exec "$MON" node -e '
  const h=require("http");
  const id=process.argv[1], verdict=process.argv[2], code=process.argv[3]||"";
  const tok=process.env.APPROVER_TOKEN||"", port=process.env.CONTROL_PORT||7001;
  // 1) Récupère la requête EXACTE + son condensé (revue humaine).
  const g={host:"127.0.0.1",port,path:"/pending",headers:{"x-approver-token":tok}};
  h.get(g,r=>{let b="";r.on("data",c=>b+=c);r.on("end",()=>{
    let item=null; try{ item=(JSON.parse(b).pending||[]).find(x=>x.id===id); }catch(_){}
    // Si absente de /pending (déjà tranchée, ou rejeu), on POSTe quand même : le
    // moniteur répond 409 « déjà tranché » ou 404 AVANT le contrôle de condensé.
    if(item) console.error("  À APPROUVER "+id+" ["+item.tool+"] : "+item.request);
    // 2) Soumet le verdict LIÉ au condensé de la requête vue (vide si non trouvée).
    const d=JSON.stringify({id,verdict,confirm:item?item.confirm:""});
    const o={host:"127.0.0.1",port,path:"/approve",method:"POST",
             headers:{"content-type":"application/json","content-length":Buffer.byteLength(d),
                      "x-approver-token":tok,"x-totp":code}};
    const rq=h.request(o,x=>{let bb="";x.on("data",c=>bb+=c);x.on("end",()=>console.log("verdict: "+bb))});
    rq.end(d);
  })});' "$1" "${2:-deny}" "${3:-}"
