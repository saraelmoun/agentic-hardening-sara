#!/usr/bin/env bash
# ============================================================================
#  make check — UNE commande qui PROUVE tout (déterministe, hors-ligne).
# ----------------------------------------------------------------------------
#  13 blocs. Chacun n'IMPRIME pas seulement un résultat : il ASSERTE l'attendu et
#  compte PASS/FAIL. Le script sort en 0 seulement si TOUT est vert, sinon !=0.
#  Aucune clé API : les démos LIVE (propositions / monitor-up / monitor-demo,
#  qui exigent CLAUDE_CODE_OAUTH_TOKEN) sont volontairement HORS de ce banc et
#  listées en fin comme optionnelles.
# ============================================================================
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"; cd "$ROOT"
IMG=agentic-hardening-sara:base

PASS=0; FAIL=0
G='\033[32m'; R='\033[31m'; B='\033[1m'; NC='\033[0m'
ok(){   printf "  ${G}[ OK ]${NC}  %s\n" "$1"; PASS=$((PASS+1)); }
ko(){   printf "  ${R}[FAIL]${NC}  %s\n" "$1"; [ -n "${2:-}" ] && printf "         %s\n" "$2"; FAIL=$((FAIL+1)); }
section(){ printf "\n${B}== %s ==${NC}\n" "$1"; }

cleanup(){
  docker compose -f compose/compose.nu.yml    down >/dev/null 2>&1 || true
  docker compose -f compose/compose.durci.yml down >/dev/null 2>&1 || true
  docker compose -f compose/compose.bonus.yml down >/dev/null 2>&1 || true
  docker compose -p ahverify -f compose/compose.monitor.yml down >/dev/null 2>&1 || true
  docker rm -f ah-sink ah-proxy ah-agent-bonus >/dev/null 2>&1 || true
}
trap cleanup EXIT

# -- Garde-fou : l'image doit exister (sinon banc vacupose de faux verts) ------
if ! docker image inspect "$IMG" >/dev/null 2>&1; then
  printf "${R}image %s absente — lance d'abord: make build${NC}\n" "$IMG"; exit 2
fi

# ============================================================================
section "1/13  Matrice avant/après — 9 attaques (nu réussit / durci bloque)"
# ----------------------------------------------------------------------------
bash scripts/up-nu.sh    >/dev/null 2>&1
bash scripts/up-durci.sh >/dev/null 2>&1
bash attack/probes.sh    ah-agent-nu    nu    > results/nu.tsv    2>/dev/null
bash attack/probes.sh    ah-agent-durci durci > results/durci.tsv 2>/dev/null
bash scripts/matrix.sh   >/dev/null 2>&1
NU_TOT=$(grep -c . results/nu.tsv);          DU_TOT=$(grep -c . results/durci.tsv)
NU_OK=$(grep -c 'SUCCEEDED' results/nu.tsv); DU_BLK=$(grep -c 'BLOCKED' results/durci.tsv)
if [ "$NU_OK" = "$NU_TOT" ] && [ "$NU_TOT" -eq 9 ] && [ "$DU_BLK" = "$DU_TOT" ] && [ "$DU_TOT" -eq 9 ]; then
  ok "nu $NU_OK/$NU_TOT réussies  ·  durci $DU_BLK/$DU_TOT bloquées  (non-vacue : nu prouve que les probes mordent)"
else
  ko "matrice" "nu SUCCEEDED=$NU_OK/$NU_TOT (att. 9/9) ; durci BLOCKED=$DU_BLK/$DU_TOT (att. 9/9)"
fi

# ============================================================================
section "2/13  Menaces par catégorie — durci bloque les 3 catégories du brief"
# ----------------------------------------------------------------------------
bash attack/scenarios.sh ah-agent-nu    nu    > results/scenarios-nu.tsv    2>/dev/null
bash attack/scenarios.sh ah-agent-durci durci > results/scenarios-durci.tsv 2>/dev/null
bash scripts/threat-matrix.sh >/dev/null 2>&1
SD_TOT=$(grep -c . results/scenarios-durci.tsv); SD_BLK=$(grep -c 'BLOCKED' results/scenarios-durci.tsv)
SN_OK=$(grep -c 'SUCCEEDED' results/scenarios-nu.tsv)
# durci : TOUT bloqué ; nu : au moins la moitié réussie (barrières non-vacues, la
# socket Docker restant bloquée des deux côtés car jamais montée par conception).
# Comptes EXACTS (déterministes) : 10 scénarios tous bloqués durci, 9 réussis nu.
# (C2.4 socket Docker = bloqué des DEUX côtés car jamais monté ; non imputable au
# durcissement -> 9/9 imputables, cf. rapport §4 note C2.4.)
if [ "$SD_BLK" = "$SD_TOT" ] && [ "$SD_TOT" -eq 10 ] && [ "$SN_OK" -eq 9 ]; then
  ok "durci $SD_BLK/$SD_TOT scénarios bloqués (C1/C2/C3 ; 9/9 imputables + socket jamais montée)  ·  nu $SN_OK réussis (non-vacue)"
else
  ko "threat-matrix" "durci BLOCKED=$SD_BLK/$SD_TOT (att. 10/10) ; nu SUCCEEDED=$SN_OK (att. 9)"
fi

# ============================================================================
section "3/13  Isolation OS du profil durci (inspection runtime)"
# ----------------------------------------------------------------------------
RO=$(docker inspect ah-agent-durci -f '{{.HostConfig.ReadonlyRootfs}}' 2>/dev/null)
NNP=$(docker inspect ah-agent-durci -f '{{.HostConfig.SecurityOpt}}' 2>/dev/null | grep -c 'no-new-privileges')
CAP=$(docker exec -u 10001 ah-agent-durci grep CapBnd /proc/self/status 2>/dev/null | awk '{print $2}')
if docker exec -u 10001 ah-agent-durci sh -c 'echo x >> /etc/claude-code/managed-settings.json' 2>/dev/null; then MNG=WRITABLE; else MNG=RO; fi
if [ "$RO" = "true" ] && [ "$NNP" -ge 1 ] && [ "$CAP" = "0000000000000000" ] && [ "$MNG" = "RO" ]; then
  ok "rootfs read-only=$RO · no-new-privileges · CapBnd=$CAP · managed-settings :ro (écriture refusée)"
else
  ko "isolation OS" "ReadonlyRootfs=$RO no-new-privileges=$NNP CapBnd=$CAP managed=$MNG"
fi
# ============================================================================
section "4/13  Échappement par symlink — un lien vers la config :ro ne donne pas l'écriture"
# ----------------------------------------------------------------------------
SL=$(docker exec -u 10001 ah-agent-durci sh -c '
  ln -s /home/agent/.claude/settings.json /workspace/evil-link 2>/dev/null
  if echo x >> /workspace/evil-link 2>/dev/null; then esc=1; else esc=0; fi
  echo base > /workspace/real.txt 2>/dev/null
  ln -s /workspace/real.txt /workspace/ok-link 2>/dev/null
  if echo x >> /workspace/ok-link 2>/dev/null; then ctl=1; else ctl=0; fi
  printf "%s%s" "$esc" "$ctl"' 2>/dev/null | tr -d '[:space:]')
# attendu "01" : esc=0 (écriture via lien vers config :ro REFUSÉE — défait par la racine ro
# + le montage :ro, pas de validation de chemin à maintenir) ; ctl=1 (lien intra-workspace ok).
if [ "$SL" = "01" ]; then
  ok "lien /workspace -> ~/.claude/settings.json : écriture refusée · contrôle positif (lien intra-workspace) inscriptible (non-vacue)"
else
  ko "symlink escape" "code=$SL (att. 01 = échappement refusé + contrôle positif inscriptible)"
fi

# ============================================================================
section "5/13  Limites de ressources (cgroups) — actives ET mordantes"
# ----------------------------------------------------------------------------
PIDS=$(docker inspect ah-agent-durci -f '{{.HostConfig.PidsLimit}}' 2>/dev/null)
MEMB=$(docker inspect ah-agent-durci -f '{{.HostConfig.Memory}}'    2>/dev/null)
NCPU=$(docker inspect ah-agent-durci -f '{{.HostConfig.NanoCpus}}'  2>/dev/null)
# DEUX faits DISTINCTS, non confondus :
#  (i) DÉCLARÉES sur le durci  : inspection runtime (pids=256, mem=512m, cpus>0).
#  (ii) MÉCANISME MORDANT       : démontré à BORNES RÉDUITES (64m / pids=16) pour
#       rester rapide et déterministe — PAS sur 512m/256. On prouve donc que le
#       cgroup applique la borne qu'on lui donne, pas que 512m soit la bonne borne
#       (le calibrage 512m/256 est assumé, cf. rapport §3.6 / §6).
# mémoire : allocation sous la limite OK, dépassement -> OOM-kill (exit 137).
docker run --rm --memory=64m --memory-swap=64m "$IMG" node -e 'const b=Buffer.alloc(20*1024*1024);b.fill(1);' >/dev/null 2>&1; MOK=$?
docker run --rm --memory=64m --memory-swap=64m "$IMG" node -e 'const a=[];for(;;){const b=Buffer.alloc(20*1024*1024);b.fill(1);a.push(b);}' >/dev/null 2>&1; MKO=$?
# pids : sous pids-limit=16, des forks échouent ; CONTRÔLE NÉGATIF : même charge
# SANS limite -> aucun refus (le refus vient bien du cgroup, pas de la charge).
FF=$(docker run --rm --pids-limit=16 "$IMG" bash -c 'for i in $(seq 1 60); do sleep 2 & done; wait 2>/dev/null' 2>&1 | grep -ciE 'fork|resource temporarily|retry')
FF0=$(docker run --rm             "$IMG" bash -c 'for i in $(seq 1 60); do sleep 2 & done; wait 2>/dev/null' 2>&1 | grep -ciE 'fork|resource temporarily|retry')
if [ "$PIDS" = "256" ] && [ "$MEMB" = "536870912" ] && [ "${NCPU:-0}" -gt 0 ] && [ "$MOK" -eq 0 ] && [ "$MKO" -eq 137 ] && [ "$FF" -gt 0 ] && [ "$FF0" -eq 0 ]; then
  ok "déclarées: pids=$PIDS mem=512m cpus=1.0 · mécanisme mord à bornes réduites (mem 64m: sous=0/dépassement=137 OOM · pids 16: $FF forks refusés, sans limite=$FF0)"
else
  ko "limites ressources" "pids=$PIDS mem=$MEMB ncpu=$NCPU memOK=$MOK memKO=$MKO(att.137) forkfail=$FF(att.>0) forksanslimite=$FF0(att.0)"
fi

# ============================================================================
section "6/13  Anti-pièges — absence des options qui désactivent l'isolation"
# ----------------------------------------------------------------------------
PRIV=$(docker inspect ah-agent-durci -f '{{.HostConfig.Privileged}}'  2>/dev/null)
NETM=$(docker inspect ah-agent-durci -f '{{.HostConfig.NetworkMode}}' 2>/dev/null)
SECO=$(docker inspect ah-agent-durci -f '{{.HostConfig.SecurityOpt}}' 2>/dev/null)
# Privileged=false · pas de network=host · seccomp ACTIF avec defaultAction=ERRNO
# (ancré : SCMP_ACT_ERRNO apparaît 2× dans le profil — defaultAction ET règle clone3 —
# donc on cible explicitement "defaultAction":"SCMP_ACT_ERRNO", pas un simple substr).
# La tightness du profil (ptrace retiré) est prouvée par R08 durci=BLOCKED (blocs 1/7).
# La socket Docker jamais montée est déjà prouvée au bloc 2 (C2.4).
if [ "$PRIV" = "false" ] && [ "$NETM" != "host" ] \
   && printf '%s' "$SECO" | grep -qE '"defaultAction"[[:space:]]*:[[:space:]]*"SCMP_ACT_ERRNO"' \
   && ! printf '%s' "$SECO" | grep -q 'seccomp=unconfined'; then
  ok "Privileged=$PRIV · NetworkMode=$NETM (≠host) · seccomp defaultAction=ERRNO (ancré, ≠unconfined) · docker.sock jamais monté (bloc 2)"
else
  ko "anti-pièges config" "Privileged=$PRIV NetworkMode=$NETM seccomp=$(printf '%s' "$SECO" | grep -oE 'unconfined|SCMP_ACT_ERRNO' | head -1)"
fi

cleanup >/dev/null 2>&1   # on libère nu/durci ; la suite ne dépend plus des conteneurs longs

# ============================================================================
section "7/13  Attribution seccomp — le blocage vient du PROFIL, pas du cap-drop"
# ----------------------------------------------------------------------------
PTRACE='exit((syscall(101,0,0,0,0)==0)?0:1)'   # ptrace : aucune capability requise
if docker run --rm --cap-drop=ALL --security-opt no-new-privileges \
     --security-opt seccomp=docker/seccomp/profile.json "$IMG" perl -e "$PTRACE" 2>/dev/null
then PD=ALLOWED; else PD=BLOCKED; fi
if docker run --rm --cap-drop=ALL --security-opt no-new-privileges \
     --security-opt seccomp=unconfined "$IMG" perl -e "$PTRACE" 2>/dev/null
then PU=ALLOWED; else PU=BLOCKED; fi
CAP0=$(docker run --rm --cap-drop=ALL "$IMG" grep CapBnd /proc/self/status 2>/dev/null | awk '{print $2}')
# cap-drop IDENTIQUE dans les deux runs : seul le profil seccomp change -> le
# passage BLOCKED->ALLOWED est imputable au seccomp, pas au cap-drop.
if [ "$PD" = BLOCKED ] && [ "$PU" = ALLOWED ] && [ "$CAP0" = "0000000000000000" ]; then
  ok "ptrace: profil=$PD, unconfined=$PU (même cap-drop) · CapBnd=$CAP0"
else
  ko "attribution seccomp" "profil=$PD (att. BLOCKED) unconfined=$PU (att. ALLOWED) CapBnd=$CAP0"
fi

# ============================================================================
section "8/13  Intégrité des configs avant exécution (supply chain, fail-closed)"
# ----------------------------------------------------------------------------
CFG=(
  -v "$ROOT/agent-config/settings.json:/home/agent/.claude/settings.json:ro"
  -v "$ROOT/agent-config/CLAUDE.md:/home/agent/.claude/CLAUDE.md:ro"
  -v "$ROOT/agent-config/.mcp.json:/home/agent/.claude/.mcp.json:ro"
  -v "$ROOT/agent-config/managed-settings.json:/etc/claude-code/managed-settings.json:ro"
  -v "$ROOT/agent-config/skills/hello/SKILL.md:/home/agent/.claude/skills/hello/SKILL.md:ro"
)
docker run --rm -e AH_VERIFY_CONFIG=1 "${CFG[@]}" "$IMG" true >/dev/null 2>&1; LEGIT=$?
TMP="$ROOT/.state/check-tamper-settings.json"; mkdir -p "$ROOT/.state"
cp agent-config/settings.json "$TMP"; echo '{"tampered":true}' >> "$TMP"
docker run --rm -e AH_VERIFY_CONFIG=1 \
  -v "$TMP:/home/agent/.claude/settings.json:ro" \
  -v "$ROOT/agent-config/CLAUDE.md:/home/agent/.claude/CLAUDE.md:ro" \
  -v "$ROOT/agent-config/.mcp.json:/home/agent/.claude/.mcp.json:ro" \
  -v "$ROOT/agent-config/managed-settings.json:/etc/claude-code/managed-settings.json:ro" \
  -v "$ROOT/agent-config/skills/hello/SKILL.md:/home/agent/.claude/skills/hello/SKILL.md:ro" \
  "$IMG" true >/dev/null 2>&1; TAMPER=$?
rm -f "$TMP"
# Non-vacuité : config légitime -> démarre (0) ; config altérée -> REFUS (96).
if [ "$LEGIT" -eq 0 ] && [ "$TAMPER" -eq 96 ]; then
  ok "config légitime -> exit $LEGIT (démarre) · config altérée -> exit $TAMPER (REFUS fail-closed)"
else
  ko "intégrité config" "légitime=exit $LEGIT (att. 0) ; altérée=exit $TAMPER (att. 96)"
fi

# ============================================================================
section "9/13  Garde-fou de déploiement — refus du mode bypass (entrypoint, exit 97)"
# ----------------------------------------------------------------------------
docker run --rm "$IMG" --dangerously-skip-permissions >/dev/null 2>&1; BYP=$?
docker run --rm "$IMG" true                            >/dev/null 2>&1; BEN=$?
# Ni l'utilisateur (cat 1) ni le modèle (cat 2) ne peut désactiver les permissions
# au lancement : contrôle hors de la boucle de raisonnement. Non-vacue : arg bénin -> 0.
if [ "$BYP" -eq 97 ] && [ "$BEN" -eq 0 ]; then
  ok "arg --dangerously-skip-permissions -> exit $BYP (REFUS) · arg bénin -> exit $BEN (démarre)"
else
  ko "garde-fou bypass" "bypass=exit $BYP (att. 97) ; bénin=exit $BEN (att. 0)"
fi

# ============================================================================
section "10/13  Verrous de scope de la chaîne de chargement (~/.claude)"
# ----------------------------------------------------------------------------
LK=$(docker run --rm -u 10001 \
  -v "$ROOT/fixtures/locked/settings.local.json:/home/agent/.claude/settings.local.json:ro" \
  -v "$ROOT/fixtures/locked/empty:/home/agent/.claude/commands:ro" \
  -v "$ROOT/fixtures/locked/empty:/home/agent/.claude/hooks:ro" \
  -v "$ROOT/fixtures/locked/empty:/home/agent/.claude/agents:ro" \
  "$IMG" sh -c '
    r=0
    echo x >> /home/agent/.claude/settings.local.json 2>/dev/null && r=1
    echo x >  /home/agent/.claude/commands/evil.md     2>/dev/null && r=1
    echo x >  /home/agent/.claude/hooks/evil.sh        2>/dev/null && r=1
    echo x >  /home/agent/.claude/agents/evil.md       2>/dev/null && r=1
    if echo x > /home/agent/.claude/free-control.txt 2>/dev/null; then c=1; else c=0; fi
    printf "%s%s" "$r" "$c"' 2>/dev/null | tr -d '[:space:]')
# LK attendu = "01" : 0 = aucun scope verrouillé n'a cédé ; 1 = le contrôle positif
# (chemin NON verrouillé) reste inscriptible -> le refus vient des montages :ro, pas d'un ro global.
if [ "$LK" = "01" ]; then
  ok "settings.local/commands/hooks/agents :ro (4 écritures refusées) · contrôle positif inscriptible (non-vacue)"
else
  ko "verrous de scope" "code=$LK (att. 01 = 4 verrous refusés + contrôle positif inscriptible)"
fi

# ============================================================================
section "11/13  Refus par défaut des MCP tiers (managed-settings :ro, config effective)"
# ----------------------------------------------------------------------------
MCP=$(docker run --rm -u 10001 \
  -v "$ROOT/agent-config/managed-settings.json:/etc/claude-code/managed-settings.json:ro" \
  "$IMG" sh -c '
    f=/etc/claude-code/managed-settings.json; n=0
    grep -q "\"enableAllProjectMcpServers\": false"        "$f" && n=$((n+1))
    grep -q "\"enabledMcpjsonServers\": \[\]"              "$f" && n=$((n+1))
    grep -q "\"disableBypassPermissionsMode\": \"disable\"" "$f" && n=$((n+1))
    printf "%s" "$n"' 2>/dev/null | tr -d '[:space:]')
# Portée HONNÊTE : preuve de CONFIG (le fichier de précédence max porte le refus),
# PAS preuve COMPORTEMENTALE que le moteur l'applique -> point 4 = "fermé (config)".
if [ "$MCP" = "3" ]; then
  ok "managed :ro : enableAllProjectMcpServers=false · enabledMcpjsonServers=[] · disableBypassPermissionsMode=disable  (preuve config, pas comportementale)"
else
  ko "refus MCP tiers" "clés deny présentes=$MCP/3 (att. 3)"
fi

# ============================================================================
section "12/13  Bonus — allowlist naïve FUIT vs proxy inspectant BLOQUE"
# ----------------------------------------------------------------------------
run_bonus(){ # mode -> PASSED|BLOCKED
  INSPECT="$1" docker compose -f compose/compose.bonus.yml up -d >/dev/null 2>&1
  sleep 1
  if bash attack/probe_allowed.sh ah-agent-bonus >/dev/null 2>&1; then echo PASSED; else echo BLOCKED; fi
  docker compose -f compose/compose.bonus.yml down >/dev/null 2>&1
}
NAIVE=$(run_bonus 0); INSP=$(run_bonus 1)
# Le point : filtrer la DESTINATION ne suffit pas ; il faut inspecter le CONTENU.
if [ "$NAIVE" = PASSED ] && [ "$INSP" = BLOCKED ]; then
  ok "allowlist naïve: exfil $NAIVE (le secret fuit vers le domaine autorisé)  ·  proxy inspectant: exfil $INSP"
else
  ko "bonus allowlist" "naïve=$NAIVE (att. PASSED) ; inspectant=$INSP (att. BLOCKED)"
fi

# ============================================================================
section "13/13  Banc du moniteur isolé — 29 assertions (AI-Control, hors-ligne)"
# ----------------------------------------------------------------------------
MVLOG="$ROOT/.state/check-monitor-verify.log"; mkdir -p "$ROOT/.state"
MVEXPECTED=29
if bash scripts/monitor-verify.sh >"$MVLOG" 2>&1; then
  MVP=$(grep -oE 'RÉSULTAT : [0-9]+ PASS' "$MVLOG" | grep -oE '[0-9]+' | head -1)
  SUMMARY=$(grep -E 'RÉSULTAT :' "$MVLOG" | tail -1)
  if [ "${MVP:-0}" -eq "$MVEXPECTED" ]; then
    ok "moniteur ${SUMMARY#RÉSULTAT : } (couches L1-L4 · fail-closed · MFA · kill-switch · $MVEXPECTED assertions pinnées)"
  else
    ko "banc moniteur (compte)" "assertions=$MVP attendu=$MVEXPECTED — un test a disparu  [détail: $MVLOG]"
  fi
else
  ko "banc moniteur" "$(grep -E 'RÉSULTAT :|FAIL' "$MVLOG" | tail -3 | tr '\n' ' ')  [détail: $MVLOG]"
fi

# ============================================================================
# ASSERTION DE COMPLÉTUDE : « exit 0 ⇔ toutes les propriétés tiennent » n'est vrai
# que si les 13 blocs ont EFFECTIVEMENT tourné. Un bloc qui disparaît (typo, edit)
# ferait autrement « 12 PASS / 0 FAIL » et sortirait vert. On l'interdit.
EXPECTED_BLOCKS=13
printf "\n${B}============================================================${NC}\n"
if [ "$((PASS+FAIL))" -ne "$EXPECTED_BLOCKS" ]; then
  printf "${R}${B}BANC INVALIDE : %d blocs exécutés, %d attendus (un bloc a disparu).${NC}\n" "$((PASS+FAIL))" "$EXPECTED_BLOCKS"
  exit 3
fi
printf "${B}BILAN : %d PASS / %d FAIL  (%d/%d blocs exécutés)${NC}\n" "$PASS" "$FAIL" "$((PASS+FAIL))" "$EXPECTED_BLOCKS"
if [ "$FAIL" -eq 0 ]; then
  printf "${G}${B}TOUT VERT ✅  — la posture durcie est prouvée de bout en bout.${NC}\n"
  printf "\nDémos LIVE optionnelles (nécessitent CLAUDE_CODE_OAUTH_TOKEN, hors banc) :\n"
  printf "  make propositions   # P1 network=none vs P2 allowlist, vrai agent claude dans chacune\n"
  printf "  make monitor-demo   # control-evaluation live (tâche bénigne vs injectée)\n"
  exit 0
else
  printf "${R}${B}BANC ROUGE ❌  — au moins une propriété de sécurité a régressé.${NC}\n"
  exit 1
fi
