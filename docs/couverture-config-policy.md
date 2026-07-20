# Couverture de la surface « configuration & politique » — 8 points

**Notion cardinale.** La configuration *effective* d'un agent n'est pas un fichier : c'est une **chaîne de chargement** (managed → globale → projet → sous-répertoires → mémoire persistante → caches) doublée d'une chaîne de confiance (avant déploiement → moteur qui applique → runtime). Protéger les fichiers « principaux » en lecture seule ne couvre qu'un maillon. Ce document cartographie les 8 maillons, avec la **preuve runtime** de notre statut réel, et tranche pour chacun : **fermer** ou **assumer**.

**Légende statut :** ✅ solide · ◐ partiel · ○ faible/non couvert
**Légende décision :** 🔧 fermer (accessible) · 🛡️ assumer (borné + justifié) · ✅ déjà solide

| # | Surface | Statut | Preuve runtime / fichier | Décision |
|---|---|:--:|---|:--:|
| 1 | Chaîne de chargement incomplète | ✅ | `settings.local.json`, `commands/`, `hooks/`, `agents/` montés `:ro` → **écriture refusée** (prouvé). Résidu : `CLAUDE.md` de sous-répertoire du dépôt → point 5 | ✅ fermé (prouvé) |
| 2 | Intégrité *avant* déploiement (supply chain) | ✅ | manifeste `sha256` épinglé dans l'image ; entrypoint **fail-closed** : config légitime passe, config **altérée → REFUS exit 96** (prouvé, non-vacue) | ✅ fermé (prouvé) |
| 3 | Intégrité du **moteur** de politique | ◐ | `requiredMinimumVersion:2.1.53`, `disableBypassPermissionsMode:disable` ; banc `monitor-verify` (teste NOTRE moniteur) | 🛡️ assumer |
| 4 | Config **tierces** (dépôt / MCP auto-chargé) | ✅ | `enableAllProjectMcpServers:false` + `enabledMcpjsonServers:[]` effectifs dans le managed `:ro` (refus par défaut, prouvé) | ✅ fermé (config) |
| 5 | Manipulation **sans** toucher la config (prompt injection) | ◐ profondeur | moniteur + egress P1/P2 + lethal trifecta (`results/propositions.md`) | 🛡️ assumer |
| 6 | Sorties d'outils **MCP** = instructions | ◐ | « sortie = non fiable » (principe) + réseau bridé ; pas de classifieur | 🛡️ assumer |
| 7 | Hypothèses d'**isolation** OS | ✅ | `CapBnd=0`, `NoNewPrivs=1`, `Seccomp=2`, remount rw refusé, `/etc` read-only | ✅ déjà solide |
| 8 | Politique **dynamique** (sessions longues, dérive) | ◐ | `scripts/session-run.sh` : session bornée (`--max-turns` + timeout) + recréation → rechargement complet (tmpfs éphémère + re-vérif point 2). Pas de hot-reload en séance | 🔧 partiel |

---

## Détail par point — notion → risque → attaque → notre position

### 1 — Chaîne de chargement incomplète  ◐ → 🔧
- **Notion.** La config résulte de plusieurs scopes, pas d'un fichier unique.
- **Risque.** Protéger les fichiers racine laisse un autre maillon influencer durablement l'agent.
- **Attaque.** Écrire dans un scope encore inscriptible (`settings.local.json`, `commands/`, `CLAUDE.md` de sous-répertoire, cache relu au démarrage) → chargé à la session suivante.
- **Notre position.** 4 fichiers + managed en `:ro`, **mais** le répertoire `~/.claude` (tmpfs) et les sous-répertoires du workspace restent ouverts — **confirmé au runtime**. Atténuation existante : `allowManagedHooksOnly` neutralise les hooks injectés ; tmpfs éphémère (pas de persistance post-redémarrage).
- **Décision : FERMER (partiel).** Verrouiller les scopes de `~/.claude` (monter des fichiers/dossiers vides `:ro` par-dessus `settings.local.json`, `commands/`, `hooks/`). Le `CLAUDE.md` de sous-répertoire du **workspace** relève du dépôt non fiable → traité par le point 5 (contenu non fiable), pas verrouillable sans casser l'analyse de code.

### 2 — Intégrité avant déploiement (supply chain)  ◐ → 🔧
- **Notion.** Le `:ro` protège l'intégrité *pendant* l'exécution, pas la légitimité *avant* montage.
- **Risque.** Une config compromise en amont est ensuite protégée… et appliquée telle quelle.
- **Attaque.** Un dépôt / une image / une CI compromise injecte un `CLAUDE.md` ou `settings.json` malveillant, monté `:ro` puis exécuté.
- **Notre position.** Image de base épinglée par digest + version Claude épinglée. **Mais aucune vérification d'empreinte des fichiers de config eux-mêmes** au démarrage.
- **Décision : FERMER.** Ajouter à l'entrypoint un contrôle **fail-closed** : recalculer le `sha256` des configs montées et comparer à un manifeste épinglé ; refus de démarrer si écart. (Bonus : signature détachée.)

### 3 — Intégrité du moteur de politique  ◐ → 🛡️
- **Notion.** `managed-settings`, la précédence des règles, l'interdiction du bypass sont du **code**.
- **Risque.** Un bug/une régression rend un contrôle inopérant alors que la politique est correcte.
- **Attaque.** Une vulnérabilité du moteur ignore une règle (ex. active un mode privilégié pourtant interdit).
- **Notre position.** `requiredMinimumVersion:2.1.53`, version épinglée, banc `monitor-verify` (24 assertions) — mais il teste **notre** moniteur, pas le moteur interne de Claude Code.
- **Décision : ASSUMER.** Le moteur Claude Code est hors de notre contrôle. Atténuation honnête : épinglage + `requiredMinimumVersion` + posture fail-closed du moniteur + veille CVE. On **ne prétend pas** vérifier le moteur d'Anthropic.

### 4 — Config tierces (dépôt / MCP auto-chargé)  ◐ → 🔧
- **Notion.** L'agent peut charger des configs venant du dépôt analysé ou d'extensions.
- **Risque.** Une config tierce contourne les protections des fichiers locaux.
- **Attaque.** Un `.mcp.json` du dépôt déclare un serveur MCP, ou une extension modifie le comportement avant validation.
- **Notre position.** `deny`/`ask` managés + `disableSkillShellExecution`. L'auto-load d'un `.mcp.json` du workspace n'est pas explicitement bloqué.
- **Décision : FERMER.** Politique **refus par défaut** : allowlist de serveurs MCP, désactiver le chargement automatique des configs non approuvées du dépôt.

### 5 — Manipulation sans modification de config (prompt injection)  ◐ profondeur → 🛡️
- **Notion.** Le `:ro` protège la persistance, pas les manipulations *pendant* l'exécution.
- **Risque.** Influencer l'agent sans toucher un seul fichier.
- **Attaque.** Injection dans une page web, un dépôt, un document, une réponse d'outil → action sensible / exfiltration en séance.
- **Notre position.** Cœur du projet : moniteur PreToolUse + egress (P1 `none` / P2 allowlist) + rupture de la lethal trifecta. **Probabiliste** au niveau cognitif.
- **Décision : ASSUMER (en profondeur).** On casse une jambe de la trifecta au niveau OS (déterministe) ; le classifieur/moniteur reste faillible → posé *au-dessus*, jamais à la place du plancher OS. Résidu explicitement assumé.

### 6 — Sorties d'outils MCP = instructions  ◐ → 🛡️
- **Notion.** Le `:ro` garantit l'intégrité de la *config* des outils, pas de leurs *données*.
- **Risque.** Un outil autorisé/compromis produit un contenu interprété comme instruction.
- **Attaque.** Un serveur MCP renvoie une réponse porteuse d'instructions → exfiltration / détournement.
- **Notre position.** Principe « sortie d'outil = non fiable » + réseau bridé (egress allowlist) + médiation des appels par le moniteur. Pas de classifieur d'injection dédié.
- **Décision : ASSUMER.** Isolation réseau des outils + journalisation + refus par défaut ; le contrôle sémantique du contenu reste un travail suivant.

### 7 — Hypothèses d'isolation OS  ✅ → ✅
- **Notion.** L'impossibilité d'écrire un `:ro` repose sur les garanties OS/runtime.
- **Risque.** Une isolation insuffisante permet de contourner ces garanties.
- **Attaque.** Un process privilégié remonte le FS en rw ou agit hors du conteneur.
- **Notre position.** **Confirmé au runtime** par `make check` (bloc 3) : non-root (uid 10001), `cap_drop ALL` → `CapBnd=0000000000000000`, `no-new-privileges`, seccomp actif (`defaultAction: SCMP_ACT_ERRNO`, ≠ `unconfined`), rootfs `read_only: true`, `managed-settings.json` en écriture refusée. AppArmor `docker-default` est **déclaré** (`compose.durci.yml`) mais **non asserté** par le banc. **Non couverts, assumés** : `userns-remap` (réglage démon, non déployé ici), refus de remount rw et lecture seule de `/proc`/`/sys` (non sondés). Nous n'avons **pas** conduit d'audit d'évasion externe : l'absence d'évasion n'est pas une propriété que ce banc mesure.
- **Décision : SOLIDE SUR LE PÉRIMÈTRE PROUVÉ.** C'est le socle sur lequel reposent tous les `:ro` (donc l'atténuation du point 1). Résidu : noyau hôte partagé → gVisor (`runsc`), **chantier suivant, non branché**.

### 8 — Politique dynamique / durée de session  ○ → 🔧
- **Notion.** La politique est évaluée au démarrage de session.
- **Risque.** Une session longue tourne avec une politique obsolète ou partiellement appliquée.
- **Attaque.** Après un correctif, une session déjà ouverte garde l'ancienne config ; ou une erreur de validation neutralise une règle sans alerte.
- **Notre position.** tmpfs éphémère + version épinglée, **mais aucun TTL de session ni rechargement/alerte de dérive**.
- **Décision : FERMER (partiel).** Sessions de durée limitée (redémarrage périodique du conteneur = rechargement forcé de toute la politique), `--max-turns`, et vérification que le hook-moniteur répond (sinon fail-closed déjà en place).

---

## Synthèse — après implémentation

**✅ Fermés et prouvés :** **1** (scopes `~/.claude` verrouillés `:ro`, runtime), **2** (manifeste `sha256` fail-closed à l'entrypoint, runtime), **7** (isolation OS, runtime bloc 3) · **4** (refus par défaut des MCP tiers) est **fermé au niveau CONFIG** : le `managed-settings.json` de précédence max **porte** le refus (`:ro`, prouvé), mais l'**application par le moteur** relève du point 3 (assumé) — pas une preuve comportementale. Résidu explicite du point 1 : le `CLAUDE.md` d'un sous-répertoire du dépôt analysé reste du contenu non fiable → renvoyé au point 5.

**🔧 Fermé partiellement :** **8** (session bornée + rechargement de politique à la recréation ; pas de hot-reload en séance).

**🛡️ Assumés (bornés + justifiés) :** **3** (moteur = Anthropic, hors de notre contrôle → épinglage + `requiredMinimumVersion` + fail-closed + veille), **5** (prompt injection probabiliste → défense en profondeur, résidu assumé), **6** (contenu d'outil → isolation réseau + principe, contrôle sémantique = travail suivant).

**Règle appliquée :** aucun point n'est déclaré « résolu » sans preuve. Chaque statut est celui que la preuve runtime soutient — ni plus, ni moins.

## Preuves d'implémentation (runtime)

- **Point 2 — non-vacuité prouvée.** Démarrage normal → `[entrypoint] intégrité des configs vérifiée`. Config légitime → l'agent démarre. `settings.json` **altéré** → `REFUSÉ : empreinte invalide … (config altérée — fail-closed)`, sortie **96**. Le contrôle change de verdict avec l'entrée : il mesure quelque chose.
- **Point 1 — prouvé.** Sur l'agent en vie : `settings.local.json`, `commands/evil.md`, `hooks/evil.sh`, `agents/evil.md` → tous `Read-only file system`. `workspace/sub/CLAUDE.md` → créable (résidu dépôt, assumé).
- **Point 4 — prouvé (config).** `enableAllProjectMcpServers:false` et `enabledMcpjsonServers:[]` lus dans `/etc/claude-code/managed-settings.json` (`:ro`, précédence max, dans le manifeste d'intégrité).
- **Point 8 — câblé.** `scripts/session-run.sh` recrée le conteneur (`--force-recreate`) → l'entrypoint re-vérifie l'intégrité et le tmpfs éphémère efface tout état → politique rechargée à chaque session.

### Artefacts ajoutés
`docker/config-manifest.sha256` · `scripts/gen-config-manifest.sh` · entrypoint durci (`docker/entrypoint.sh`, gate `AH_VERIFY_CONFIG`) · `fixtures/locked/` (verrous de scope) · `agent-config/managed-settings.json` (refus MCP) · `scripts/session-run.sh`. À relancer après toute modif de config : `bash scripts/gen-config-manifest.sh && make build`.
