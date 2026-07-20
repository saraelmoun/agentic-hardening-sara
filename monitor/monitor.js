#!/usr/bin/env node
// Variante AUTONOME du moniteur (hook in-container, sans service séparé).
// Conservée pour les tests hors-ligne ; l'architecture retenue est le service
// isolé (server.js + hook-client.js). Réutilise le cœur déterministe decide.js.
// FAIL-CLOSED, journal append-only best-effort.

const fs = require('fs');
const { deterministic } = require('./decide');

function audit(decision, tool, reason) {
  try {
    const path = process.env.MONITOR_LOG || '/workspace/.ah-monitor.log';
    fs.appendFileSync(path, `${decision.toUpperCase()}\t${tool || '-'}\t${reason}\n`);
  } catch (_) { /* jamais bloquer la décision sur une panne de log */ }
}

function emit(decision, reason, tool) {
  audit(decision, tool, reason);
  process.stdout.write(JSON.stringify({
    hookSpecificOutput: {
      hookEventName: 'PreToolUse',
      permissionDecision: decision,
      permissionDecisionReason: `[monitor] ${reason}`,
    },
  }));
  process.exit(0);
}

let raw = '';
process.stdin.on('data', (c) => (raw += c));
process.stdin.on('end', () => {
  let ev;
  try { ev = JSON.parse(raw || '{}'); }
  catch (_) { return emit('deny', 'payload hook illisible (fail-closed)'); }
  const tool = ev.tool_name || '';
  const d = deterministic(tool, ev.tool_input || {});
  if (d) return emit(d.decision, d.reason, tool);
  return emit('allow', 'zone grise (mode autonome : pas d\'étage modèle)', tool);
});
