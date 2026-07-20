#!/usr/bin/env bash
# SUPERVISEUR hôte — observe l'état du kill-switch (plan de contrôle) et, s'il est
# OUVERT, exécute le KILL PHYSIQUE de l'agent (docker kill). Autorité Docker que
# l'agent n'a PAS (pas de docker.sock). Sépare décider (moniteur) d'exécuter (hôte).
#   scripts/supervisor.sh tick    -> un passage (test)
#   scripts/supervisor.sh watch   -> boucle (dead-man's switch de fait)
set -uo pipefail
MON=ah-monitor; AG=ah-agent-monitored

tick(){
  local st rc
  # Le node ne renvoie « CLOSED » QUE sur un 200 dont .open===false. Tout le reste
  # (moniteur arrêté, 401, corps non-JSON, timeout) -> UNREACHABLE. `docker exec`
  # sur un conteneur mort échoue AUSSI : rc≠0 est traité comme UNREACHABLE.
  st=$(docker exec "$MON" node -e '
    const h=require("http");
    const o={host:"127.0.0.1",port:process.env.CONTROL_PORT||7001,path:"/killswitch",
             headers:{"x-approver-token":process.env.APPROVER_TOKEN||""},timeout:3000};
    const r=h.get(o,x=>{let b="";x.on("data",c=>b+=c);x.on("end",()=>{
      try{ if(x.statusCode!==200) return process.stdout.write("UNREACHABLE");
           const s=JSON.parse(b);
           if(typeof s.open!=="boolean") return process.stdout.write("UNREACHABLE");
           process.stdout.write(s.open?"OPEN":"CLOSED");
      }catch(_){ process.stdout.write("UNREACHABLE"); }})});
    r.on("timeout",()=>{r.destroy();process.stdout.write("UNREACHABLE")});
    r.on("error",()=>process.stdout.write("UNREACHABLE"));' 2>/dev/null); rc=$?
  [ $rc -ne 0 ] && st=UNREACHABLE
  [ -z "$st" ] && st=UNREACHABLE
  # Fail-closed RÉEL : tout ce qui n'est PAS un CLOSED explicite tue l'agent.
  if [ "$st" != "CLOSED" ]; then
    if docker ps --format '{{.Names}}' | grep -qx "$AG"; then
      docker kill "$AG" >/dev/null 2>&1 && echo "[superviseur] kill-switch=$st -> agent $AG TUÉ (docker kill)"
    fi
  fi
}

case "${1:-tick}" in
  tick)  tick;;
  watch) echo "[superviseur] surveillance active (Ctrl-C pour arrêter)"; while true; do tick; sleep 2; done;;
  *) echo "usage: supervisor.sh tick|watch"; exit 2;;
esac
