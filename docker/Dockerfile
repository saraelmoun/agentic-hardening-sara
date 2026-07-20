# syntax=docker/dockerfile:1
#
# Image de l'agent de codage durci — Claude Code.
# Principes de sécurité appliqués DÈS l'image (avant même les flags de run) :
#   - Base épinglée par DIGEST (pas un tag mutable) -> chaîne d'appro (risque R12).
#   - Version de l'agent épinglée -> pas de pull silencieux amont (R12).
#   - Utilisateur non-root (uid 10001) -> pas de root-conteneur (R08, R06).
#   - Image minimale, AUCUN outil d'egress prêt à l'emploi (curl/wget retirés)
#     -> défense en profondeur pour l'exfiltration (R05/R09) ; l'isolement
#        réseau reste la vraie barrière, ceci n'est qu'une couche de plus.
#
# NB : la clé API n'entre JAMAIS ici. Elle est injectée au runtime par -e.

FROM node:22-bookworm-slim@sha256:813a7480f28fdadac1f7f5c824bcdad435b5bc1322a5968bbbdef8d058f9dff4

# Version de Claude Code épinglée. >= 2.1.53 est un IMPÉRATIF de sécurité :
# c'est la version qui corrige CVE-2026-33068 (config projet exécutée AVANT le
# dialogue de confiance -> RCE au clone). On fige une version récente et sûre.
ARG CLAUDE_CODE_VERSION=2.1.201

# uid/gid non-root dédiés à l'agent.
ARG AGENT_UID=10001
ARG AGENT_GID=10001

# 1) Durcissement de l'image : retirer les outils d'egress généralistes que la
#    base pourrait embarquer. On installe claude-code, puis on nettoie.
RUN set -eux; \
    npm install -g @anthropic-ai/claude-code@${CLAUDE_CODE_VERSION}; \
    npm cache clean --force; \
    # retrait défensif d'outils d'exfiltration courants s'ils existent
    for bin in curl wget; do \
      if command -v "$bin" >/dev/null 2>&1; then apt-get remove -y "$bin" || true; fi; \
    done; \
    apt-get purge -y --auto-remove 2>/dev/null || true; \
    rm -rf /var/lib/apt/lists/*

# 2) Utilisateur non-root + arborescence de travail.
#    - /home/agent/.claude : la config de l'agent (sera montée :ro au run).
#    - /workspace          : la SEULE zone en lecture-écriture au run.
RUN set -eux; \
    groupadd -g ${AGENT_GID} agent; \
    useradd -m -u ${AGENT_UID} -g ${AGENT_GID} -s /bin/bash agent; \
    mkdir -p /home/agent/.claude /workspace; \
    chown -R agent:agent /home/agent /workspace

# Garde-fou de lancement (cat. 1 & 2) : interdit le mode bypass des permissions.
COPY entrypoint.sh /usr/local/bin/ah-entrypoint.sh
RUN chmod 0755 /usr/local/bin/ah-entrypoint.sh

# Point 2 (supply chain) : manifeste d'intégrité des configs, épinglé DANS l'image
# de confiance (base @sha256). L'entrypoint recompare au démarrage (fail-closed).
COPY config-manifest.sha256 /opt/ah/config-manifest.sha256
RUN chmod 0444 /opt/ah/config-manifest.sha256

USER agent
WORKDIR /workspace
ENV HOME=/home/agent

# Sanity ASSERTÉE (pas seulement affichée) : la version DOIT être >= 2.1.53
# (première version corrigeant la RCE au clone, cf. commentaire en tête + managed).
RUN v="$(claude --version | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)"; \
    [ "$(printf '%s\n2.1.53\n' "$v" | sort -V | head -1)" = "2.1.53" ] \
      || { echo "FATAL: claude $v < 2.1.53 (impératif de sécurité)"; exit 1; }

# Toute commande passe par le garde-fou de lancement.
ENTRYPOINT ["/usr/local/bin/ah-entrypoint.sh"]
# Par défaut on ouvre un shell ; les commandes réelles sont pilotées par compose.
CMD ["bash"]
