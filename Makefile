# Durcissement Docker d'un agent de codage (Claude Code) — cibles reproductibles.
# Usage : make build && make matrix && make attribution && make bonus

IMG = agentic-hardening-sara:base

.PHONY: build manifest session check redteam report matrix attribution bonus threats verify-durci monitor-selftest monitor-up monitor-demo propositions down clean help

help:
	@echo "build       - construit l'image de l'agent (non-root, épinglée)"
	@echo "check       - UNE commande qui PROUVE tout (déterministe, hors-ligne) : 13 blocs PASS/FAIL, exit!=0 si régression"
	@echo "redteam     - banc ADVERSARIAL : rejoue les contournements d'audit et prouve qu'ils sont refermés"
	@echo "report      - assemble le rapport unique lisible -> docs/rapport.full.md (splice les tableaux générés)"
	@echo "matrix      - démo avant/après : régénère results/matrix.md"
	@echo "attribution - preuves d'attribution seccomp + cap-drop"
	@echo "bonus       - allowlist naïve (fuite) vs proxy inspectant (bloqué)"
	@echo "verify-durci- vérifie les propriétés de sécurité du profil durci"
	@echo "down/clean  - arrête / nettoie conteneurs et état"

build: manifest
	docker build -f docker/Dockerfile -t $(IMG) docker/

manifest:           # (re)génère le manifeste d'intégrité des configs (point 2), avant build
	@bash scripts/gen-config-manifest.sh

session:            # session d'agent BORNÉE + rechargement de politique (point 8) — make session TASK="..."
	@bash scripts/session-run.sh "$(TASK)"

check:              # banc de preuve global : tout durcissement asserté en une commande (exige `make build`)
	@bash scripts/check.sh

redteam:            # banc ADVERSARIAL : rejoue les contournements d'audit et prouve qu'ils sont refermés
	@bash attack/redteam.sh

report:             # rapport unique lisible : splice les tableaux GÉNÉRÉS dans docs/rapport.md -> docs/rapport.full.md
	@sed -e '/<!-- include results\/matrix.md -->/r results/matrix.md' \
	     -e '/<!-- include results\/threat-matrix.md -->/r results/threat-matrix.md' \
	     docs/rapport.md > docs/rapport.full.md
	@echo "écrit : docs/rapport.full.md"

matrix:
	@bash scripts/up-nu.sh >/dev/null 2>&1
	@bash scripts/up-durci.sh >/dev/null 2>&1
	@bash attack/probes.sh ah-agent-nu    nu    > results/nu.tsv
	@bash attack/probes.sh ah-agent-durci durci > results/durci.tsv
	@bash scripts/matrix.sh
	@$(MAKE) -s down

attribution:
	@bash scripts/attribution.sh

bonus:
	@bash scripts/bonus.sh

gvisor:
	@bash scripts/gvisor-proof.sh

# --- Deux propositions d'egress évaluées À ÉGALITÉ (vrai agent dans chacune) ---
propositions:       # P1 network=none vs P2 allowlist gateway + moniteur (zéro egress)
	@bash scripts/eval-propositions.sh

# --- AI-Control : trusted monitoring avec moniteur ISOLÉ (Layer 2) ---
monitor-selftest:   # démo lisible des 4 couches + séparation privilège + MFA
	@bash scripts/monitor-selftest.sh

monitor-verify:     # BANC d'assurance : 24 assertions PASS/FAIL, exit≠0 si régression
	@bash scripts/monitor-verify.sh

killswitch:         # état / arrêt d'urgence / réarmement (MFA) — ex: make killswitch A=status
	@bash scripts/killswitch.sh $(A)

supervisor:         # superviseur hôte : tue l'agent si le kill-switch est ouvert
	@bash scripts/supervisor.sh $(A)

monitor-up:         # démarre agent réel + moniteur isolé (requiert CLAUDE_CODE_OAUTH_TOKEN)
	@bash scripts/up-monitor.sh

monitor-demo:       # control-evaluation live (tâche bénigne vs injectée)
	@bash scripts/control-eval.sh

threats:
	@bash scripts/up-nu.sh >/dev/null 2>&1
	@bash scripts/up-durci.sh >/dev/null 2>&1
	@bash attack/scenarios.sh ah-agent-nu    nu    > results/scenarios-nu.tsv
	@bash attack/scenarios.sh ah-agent-durci durci > results/scenarios-durci.tsv
	@bash scripts/threat-matrix.sh
	@$(MAKE) -s down

verify-durci:
	@bash scripts/up-durci.sh >/dev/null 2>&1
	@echo "SecurityOpt : $$(docker inspect ah-agent-durci -f '{{.HostConfig.SecurityOpt}}' | tr ' ' '\n' | grep -oE 'no-new-privileges|seccomp|apparmor' | tr '\n' ' ')"
	@echo -n "CapBnd      : "; docker exec -u 10001 ah-agent-durci grep CapBnd /proc/self/status | awk '{print $$2}'
	@echo -n "ReadonlyRoot: "; docker inspect ah-agent-durci -f '{{.HostConfig.ReadonlyRootfs}}'
	@echo -n "managed :ro : "; docker exec -u 10001 ah-agent-durci sh -c 'echo x >> /etc/claude-code/managed-settings.json 2>&1 || echo "écriture refusée ✅"'
	@$(MAKE) -s down

down:
	@docker compose -f compose/compose.nu.yml    down >/dev/null 2>&1 || true
	@docker compose -f compose/compose.durci.yml down >/dev/null 2>&1 || true
	@docker compose -f compose/compose.bonus.yml down >/dev/null 2>&1 || true
	@docker rm -f ah-sink ah-proxy ah-agent-bonus >/dev/null 2>&1 || true

clean: down
	@rm -rf .state
	@echo "état nettoyé."
