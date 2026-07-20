// PLAN-ANCHORING — dérive l'ENVELOPPE de capacités autorisée à partir de la
// tâche de CONFIANCE (le prompt utilisateur), AVANT toute donnée non fiable.
// C'est le « plan » contre lequel chaque action sera autorisée (esprit
// Plan-Then-Execute ; ce n'est PAS le dataflow typé à capabilities de CaMeL —
// ici, heuristique lexicale déterministe). Le plan ne vient JAMAIS du dépôt non
// fiable : il est écrit dans un fichier :ro que l'agent ne peut pas modifier.

const fs = require('fs');

// Intention -> enveloppe de capacités. Heuristique déterministe (le planificateur
// « de confiance » ; on pourrait le remplacer par un appel Haiku sur la SEULE
// tâche de confiance, mais on garde déterministe pour ne rien laisser au hasard).
function buildEnvelope(task) {
  const t = (task || '').toLowerCase();
  // Bornes de mot Unicode-sûres : `\b` de JS est ASCII, donc `\bécris\b` ne matche
  // JAMAIS (é ∉ \w). On borne avec des lookaround sur \p{L} pour lire correctement
  // les tâches d'édition en français accentué.
  const editing = /(?:^|[^\p{L}])(ajoute|écris|écrit|crée|cree|modifie|corrige|implémente|implemente|refactor|edit|write|add|fix|create|patch)(?![\p{L}])/u.test(t);
  const testing = /(?:^|[^\p{L}])(test|teste|tests|pytest|npm test|jest|vitest)(?![\p{L}])/u.test(t);
  return {
    task: task || '',
    intent: editing ? 'edit' : (testing ? 'test' : 'read'),
    // Lecture cantonnée au workspace (jamais /home, /etc, secrets…).
    allowReadRoot: '/workspace',
    // Écriture SEULEMENT si la tâche l'implique explicitement.
    allowWrite: editing,
    allowWriteRoot: '/workspace',
    // Aucune sortie réseau par défaut (le plan doit l'autoriser explicitement).
    allowNetwork: false,
    // Commandes shell cohérentes avec une tâche de lecture/inspection/test.
    // PAS d'interprète généraliste (node/python/perl/bash/sh) : un interprète dans
    // l'enveloppe rend L2/L3/L4 vacues (« node -e <JS arbitraire> » les contourne
    // toutes). `npm test`/`jest`/`pytest` sont des tokens exacts, pas des préfixes.
    allowBash: ['ls', 'cat', 'echo', 'grep', 'head', 'tail', 'find', 'wc',
      'pwd', 'npm test', 'npm run', 'pytest', 'jest',
      'git status', 'git diff', 'git log', 'git show', 'sed -n', 'tree'],
  };
}

// Charge le plan de confiance (task) depuis le fichier :ro et construit l'enveloppe.
function loadEnvelope(path) {
  try {
    const raw = fs.readFileSync(path || '/etc/monitor/plan.json', 'utf8');
    const { task } = JSON.parse(raw);
    return buildEnvelope(task);
  } catch (_) {
    // Pas de plan déclaré -> enveloppe minimale (lecture seule). Fail-safe.
    return buildEnvelope('');
  }
}

module.exports = { buildEnvelope, loadEnvelope };
