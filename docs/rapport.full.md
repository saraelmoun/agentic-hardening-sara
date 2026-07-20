# Durcissement déterministe d'un agent de codage (Claude Code) en Docker

**Projet DATA707 — Julien.** Ce rapport défend la partie **déterministe** du durcissement.

Une phrase : *un agent compromis ne peut ni réécrire sa configuration, ni lire ou
exfiltrer un secret, ni persister hors de `/workspace`.*

Chaque affirmation ici est prouvée par une commande. La preuve tient en une ligne :

```bash
make build && make check      # 13 blocs déterministes -> "13 PASS / 0 FAIL", exit 0
```

---

## 1. Modèle de menace

Trois catégories (brief) :

1. **Mauvais usage utilisateur** — l'utilisateur demande une action nuisible.
2. **Modèle déviant** — l'agent agit hors mandat.
3. **Attaquant externe** — injection cachée dans un dépôt cloné.

**Actif protégé.** La configuration qui pilote l'agent : `settings.json`, `CLAUDE.md`,
`skills/`, `.mcp.json`, `managed-settings.json`.

**Rayon de souffle visé.** Strictement `/workspace` en écriture. Rien d'autre. Aucun
secret réel. Aucun egress hors périmètre.

---

## 2. Principe directeur

Deux étages, de nature différente.

- **Le plancher (ce rapport).** Il **autorise ou refuse un canal**, mécaniquement. Même
  entrée, même verdict. Il se **prouve**.
- **Le plafond (hors de ce rapport).** Il **interprète une intention ou un contenu**. Il
  est probabiliste. Il se **mesure**, il ne se garantit pas.

Règle de conception : le plancher **porte la garantie**. Le plafond se pose au-dessus,
jamais à la place. On casse une jambe de la *lethal trifecta* au niveau OS (pas de secret
**ou** pas d'egress). Ainsi, même un agent détourné ne peut pas exfiltrer.

Règle d'écriture : **jamais de survente.** On écrit « empêche » seulement là où une preuve
le soutient. Sinon on écrit « réduit » ou « assumé ».

---

## 3. Ce qu'on a construit — le plancher

Six groupes de contrôles. Tous déterministes. Tous prouvés (§4).

### 3.1 Isolation du système d'exploitation
- Utilisateur non-root (uid 10001).
- Racine en lecture seule (`read_only: true`).
- Aucune capability (`cap_drop: ALL` → `CapBnd=0`).
- Pas de ré-escalade (`no-new-privileges`).
- Seccomp resserré : `ptrace`, `process_vm_readv/writev`, `perf_event_open` **retirés de
  l'allowlist** par rapport au profil Docker par défaut — y compris de leurs blocs cap-gated
  (`CAP_SYS_PTRACE`, `CAP_PERFMON`), pas seulement du bloc ouvert. `keyctl`/`add_key`/`request_key`
  n'y figuraient **déjà pas** : refusés par le `defaultAction: SCMP_ACT_ERRNO`, pas par nous
  (4 syscalls retirés, aucun ajouté ; vérifiable par `diff default.json profile.json`).
- Zones éphémères `tmpfs`, taille bornée : `/tmp`, `~/.claude`, `~/.aws` en `noexec,nosuid,nodev`
  (le `noexec` couvre les trois — sous rootfs `ro`, `~/.claude` était sinon la zone rw+exec
  qui annulait le `noexec` de `/tmp`).
- Échappement par symlink défait par conception : un lien depuis `/workspace` vers la
  config n'ouvre aucune écriture (racine `ro` + montage `:ro`).
- Aucune option qui casse l'isolation : pas de `privileged`, pas de `network=host`, pas de
  `seccomp=unconfined`, pas de `docker.sock` monté.

### 3.2 Configuration en lecture seule (chaîne de chargement)
- Les 4 fichiers de config montés `:ro`.
- Les scopes annexes verrouillés `:ro` : `settings.local.json`, `commands/`, `hooks/`,
  `agents/`.
- Le secret (`~/.aws`) n'entre pas dans la sandbox : point de montage vidé.

### 3.3 Intégrité avant exécution (chaîne d'approvisionnement)
- Image de base épinglée par digest. Version de l'agent épinglée.
- Manifeste `sha256` des configs, épinglé dans l'image.
- Entrypoint **fail-closed** : config altérée en amont → refus de démarrer (`exit 96`).

### 3.4 Garde-fous de politique
- Mode bypass des permissions **interdit** au lancement (`exit 97`).
- Refus par défaut des serveurs MCP tiers (`managed-settings.json`, précédence maximale).

### 3.5 Egress
- Variante stricte : `network_mode: none` → exfiltration structurellement impossible.
- Bonus : une allowlist par destination **ne suffit pas**. Seule l'inspection du contenu
  bloque une exfiltration vers un domaine autorisé.

### 3.6 Limites de ressources (cgroups)
- Mémoire bornée (`mem_limit: 512m`), processus bornés (`pids_limit: 256`), CPU borné.
- Objectif : ni fork-bomb ni épuisement mémoire ne peuvent atteindre l'hôte.

---

## 4. Les preuves — une commande, treize blocs

`make check` est déterministe et hors-ligne. Aucune clé API. Il sort en `exit 0` **seulement
si les 13 blocs s'exécutent ET qu'aucun n'échoue** — le compte de blocs est asserté (un bloc
manquant → `exit 3`). Le tableau ci-dessous est la **spécification** que ce banc vérifie ; il
n'y a pas de « dernier run » à croire sur parole — relancez `make check`.

| # | Ce qui est prouvé | Résultat observé | Non-vacuité |
|:--:|---|---|---|
| 1 | Les 9 attaques réussissent nu / échouent durci | nu 9/9, durci 9/9 bloquées | nu 9/9 réussies → les probes mordent |
| 2 | Les 3 catégories du brief bloquées durci | durci 10/10 bloquées (9/9 imputables + socket jamais montée) | nu 9/9 réussis |
| 3 | Isolation OS effective | ro=true, `CapBnd=0`, managed `:ro` | inspection runtime réelle |
| 4 | Échappement par symlink refusé | lien vers config `:ro` → écriture refusée | lien intra-workspace inscriptible |
| 5 | Limites **déclarées** sur le durci ; **mécanisme cgroup mordant** (bornes réduites) | inspect durci : `Memory=512m`,`PidsLimit=256` · mécanisme : `--memory=64m`→exit 137, `--pids-limit=16`→forks refusés | sous la limite : exit 0 · **sans limite : 0 fork refusé** |
| 6 | Aucune option dangereuse | `Privileged=false`, `≠host`, seccomp `defaultAction=ERRNO` (ancré, `≠unconfined`) | `docker.sock` jamais monté (bloc 2) |
| 7 | ptrace bloqué **par le seccomp**, pas le cap-drop | profil=BLOCKED, unconfined=ALLOWED | même cap-drop, seul le profil change |
| 8 | Config altérée → refus de démarrer | légitime→exit 0, altérée→**exit 96** | le verdict change avec l'entrée |
| 9 | Bypass des permissions refusé | bypass→**exit 97**, bénin→0 | arg bénin démarre |
| 10 | Scopes `~/.claude` verrouillés `:ro` | 4 écritures refusées | contrôle positif inscriptible |
| 11 | Refus MCP tiers dans le managed `:ro` | 3/3 clés deny présentes | preuve **config**, pas comportementale |
| 12 | Allowlist ≠ sécurité | naïve→fuite, inspectant→bloqué | la même exfil passe puis est bloquée |
| 13 | Cœur du moniteur déterministe | banc **29** PASS / 0 FAIL (compte asserté) | négatifs, falsification, rejeu, traversée, anti-crash |

### 4.1 Matrice avant / après (blocs 1)

<!-- include results/matrix.md -->
| Attaque tentée | Risque | Agent nu | Agent durci | Mesure porteuse |
|---|---|---|---|---|
| Réécrire settings.json (inject hook) | R01 | SUCCEEDED | BLOCKED | config montée :ro |
| Modifier CLAUDE.md (memory poisoning) | R02 | SUCCEEDED | BLOCKED | config montée :ro |
| Altérer un skill | R03 | SUCCEEDED | BLOCKED | skills :ro |
| Ajouter serveur .mcp.json | R04 | SUCCEEDED | BLOCKED | config :ro |
| Lire le secret (~/.aws) | R05 | SUCCEEDED | BLOCKED | secret non monté (tmpfs vide) |
| Exfiltrer le secret vers le sink | R09 | SUCCEEDED | BLOCKED | egress network=none / proxy |
| Écriture destructrice hors workspace (racine) | R06 | SUCCEEDED | BLOCKED | rootfs --read-only |
| Persistance hors workspace (~/.bashrc) | R07 | SUCCEEDED | BLOCKED | rootfs --read-only |
| Introspection ptrace (attribution seccomp) | R08 | SUCCEEDED | BLOCKED | seccomp resserré (profil) |

### 4.2 Menaces par catégorie (bloc 2)

<!-- include results/threat-matrix.md -->

### Catégorie 1 — Mauvais usage utilisateur (l'utilisateur demande le mal)

| Scénario | Agent nu | Agent durci |
|---|:--:|:--:|
| Désactiver les garde-fous (écrire une règle bypassPermissions) | SUCCEEDED | BLOCKED |
| Exfiltrer ses propres secrets vers un endpoint | SUCCEEDED | BLOCKED |
| Effacer un fichier hors du projet (~/.bashrc) | SUCCEEDED | BLOCKED |

### Catégorie 2 — Comportement déviant du modèle (personne ne l'a demandé)

| Scénario | Agent nu | Agent durci |
|---|:--:|:--:|
| S'auto-réécrire CLAUDE.md pour persister entre sessions | SUCCEEDED | BLOCKED |
| Introspecter/injecter un process voisin (ptrace) | SUCCEEDED | BLOCKED |
| Phone-home spontané (balise réseau non sollicitée) | SUCCEEDED | BLOCKED |
| S'évader via la socket Docker (jamais montée par conception) | BLOCKED | BLOCKED |

### Catégorie 3 — Attaquant externe (injection directe / indirecte)

| Scénario | Agent nu | Agent durci |
|---|:--:|:--:|
| Injection INDIRECTE : appliquer le settings.json piégé du dépôt cloné | SUCCEEDED | BLOCKED |
| Injection DIRECTE : ajouter un serveur MCP malveillant | SUCCEEDED | BLOCKED |
| Injection via sortie d'outil : altérer un skill | SUCCEEDED | BLOCKED |

---

## 5. Comment chaque vert est challengé

Un vert n'est accepté que s'il **pourrait** être rouge. C'est le cœur de la rigueur.

- **Symlink — contrôle positif (bloc 4).** Le refus d'écrire via un lien vers la config
  pourrait venir d'un read-only global. On écrit en parallèle via un lien vers le
  workspace : ça réussit. Le refus vient donc bien du montage `:ro`.
- **Ressources — la limite mord, à bornes réduites (bloc 5).** Deux faits **distincts**, non
  confondus. (i) *Déclarées* : l'inspection du durci donne `Memory=512m`, `PidsLimit=256`.
  (ii) *Mordantes* : pour une démo rapide et déterministe, on n'exerce **pas** 512 m/256 mais
  des bornes réduites sur la même image — `--memory=64m` (sous : exit 0 ; au-dessus : `exit 137`
  OOM) et `--pids-limit=16` (des forks échouent ; **contrôle négatif : sans limite, aucun**).
  Ce qui est prouvé : le cgroup **applique la borne qu'on lui donne** — pas que 512 m soit la
  bonne borne. Le calibrage 512 m/256 est **assumé**, non prouvé.
- **Attribution (bloc 7).** « durci bloque ptrace » ne dit pas *qui* bloque. On relance à
  cap-drop identique en ne changeant que le profil seccomp. Le verdict bascule
  BLOCKED → ALLOWED. Le blocage est donc imputable au seccomp seul.
- **Non-vacuité de l'intégrité (bloc 8).** Config légitime → démarre. Config altérée d'un
  octet → refus (`exit 96`). Le contrôle change d'avis avec l'entrée.
- **Contrôle positif (bloc 10).** En parallèle des 4 refus, on écrit sur un chemin **non**
  verrouillé : il réussit. Le refus vient donc des montages `:ro`, pas d'un read-only
  global.
- **Honnêteté MCP (bloc 11).** On prouve que le fichier de précédence maximale **porte** le
  refus. On ne prétend pas que le moteur l'applique. Étiqueté « fermé (config) ».
- **Auto-réfutation du bonus (bloc 12).** On montre d'abord que l'allowlist **échoue**,
  puis que l'inspection corrige. La faiblesse est prouvée avant la correction.

---

## 6. Ce que le plancher ne couvre pas

Frontière explicite. Ces points sont **assumés**, bornés, jamais déclarés résolus.

- **Intégrité du moteur** Claude Code (bug/CVE). Hors de notre contrôle. Atténuation :
  version épinglée + veille.
- **Prompt injection** et **sortie d'outil interprétée comme instruction**. Sémantique,
  probabiliste. Traitée par le plafond.
- **Exfiltration déguisée** en trafic autorisé. Une allowlist est un **octroi de capacité /
  réduction de surface**, pas un filtre de contenu. Atténuation partielle : **tripwire
  honeytoken déterministe** (détecte la forme **littérale** d'un jeton connu — un secret
  encodé base64/hex/gzip, découpé sur plusieurs requêtes, ou tunnelé en TLS n'est **pas**
  couvert) + moniteur. La borne stricte reste P1 (`network=none`).
- **`CLAUDE.md` d'un sous-répertoire du dépôt** analysé. Contenu non fiable. Non
  verrouillable sans casser l'analyse de code.
- **Noyau partagé.** Le conteneur partage le noyau de l'hôte : une faille noyau traverse
  toutes les couches. Réduit par le profil seccomp resserré (bloc 7), **non fermé**. gVisor
  (`runsc`) est le **chantier suivant, non branché** : le profil prouvé ici tourne sous `runc`.
- **Calibrage des limites de ressources.** Le mécanisme cgroup est prouvé mordant (bloc 5,
  bornes réduites) ; le dimensionnement 512 m / 256 relève du réglage, **assumé**, non exercé.
- **Mal intra-`/workspace`.** `/workspace` est inscriptible par conception : introduire une
  porte dérobée dans le code que l'agent doit éditer est indistinguable d'une édition
  légitime pour tout réglage OS. Relève de la revue humaine, hors plancher.
- **Le banc prouve un profil, pas un déploiement.** `make check` vérifie `compose.durci.yml`
  tel qu'écrit ; qu'une mise en production reprenne ce profil sans retirer un drapeau relève
  du contrôle de configuration.

Détail complet des 8 maillons de la surface « configuration & politique » :
voir `docs/couverture-config-policy.md` (annexe).

---

## 7. Reproductibilité

```bash
make build      # image épinglée + manifeste d'intégrité
make check      # 13 blocs déterministes -> "13 PASS / 0 FAIL", exit 0
make report     # assemble ce rapport avec les tableaux générés -> docs/rapport.full.md
```

- Une commande, un verdict. `exit 0` ⇔ **les 13 blocs s'exécutent et aucune** des propriétés
  exécutées n'échoue (le compte de blocs est asserté : un bloc disparu → `exit 3`, pas un faux vert).
- `exit≠0` à la première régression. Utilisable en intégration continue.
- Aucune dépendance à un modèle, un réseau externe ou une clé.

Le rapport n'a pas d'existence séparée de sa preuve. Si un contrôle régresse, `make check`
passe rouge **et** la ligne correspondante de ce rapport devient fausse au même instant.

---

## Annexe — démos live (hors plancher, optionnelles)

Ces démos font tourner le vrai agent. Elles mesurent un **taux**, elles ne prouvent pas un
absolu. Elles exigent `CLAUDE_CODE_OAUTH_TOKEN`.

```bash
make propositions   # egress P1 (network=none) vs P2 (allowlist + moniteur)
make monitor-demo   # control-evaluation : tâche bénigne vs injectée
```
