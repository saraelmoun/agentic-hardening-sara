#!/usr/bin/env node
// Client-hook PreToolUse, exécuté DANS le conteneur de l'agent. Il ne DÉCIDE
// rien : il relaie l'action au moniteur ISOLÉ et rend son verdict à Claude Code.
// Sur 'escalate', il ATTEND la décision humaine (poll) avec timeout -> deny.
// FAIL-CLOSED partout : moniteur injoignable / illisible / timeout => deny.

const http = require('http');

const MONITOR = process.env.MONITOR_URL || 'http://ah-monitor:7000';
const TIMEOUT = parseInt(process.env.MONITOR_TIMEOUT || '5000', 10);
const APPROVAL_TIMEOUT = parseInt(process.env.APPROVAL_TIMEOUT || '30000', 10);

function emit(decision, reason) {
  // Claude Code n'accepte que allow|deny|ask ; toute autre valeur ferait ignorer le
  // hook (donc PAS un deny). On n'émet jamais qu'une valeur connue, deny par défaut.
  const d = decision === 'allow' ? 'allow' : (decision === 'ask' ? 'ask' : 'deny');
  process.stdout.write(JSON.stringify({
    hookSpecificOutput: {
      hookEventName: 'PreToolUse',
      permissionDecision: d,
      permissionDecisionReason: `[monitor] ${reason}`,
    },
  }));
  process.exit(0);
}

// FAIL-CLOSED même sur crash : toute exception non rattrapée -> deny (le contrat
// PreToolUse fait « procéder » sur un exit non-2, donc un throw serait fail-OPEN).
const failClosed = (e) => { try { emit('deny', `erreur interne du hook (fail-closed) : ${e && e.message}`); } catch (_) { process.exit(2); } };
process.on('uncaughtException', failClosed);
process.on('unhandledRejection', failClosed);

function req(method, path, body) {
  return new Promise((resolve, reject) => {
    const u = new URL(MONITOR + path);
    const r = http.request({ hostname: u.hostname, port: u.port, path: u.pathname, method,
      headers: { 'content-type': 'application/json' }, timeout: TIMEOUT }, (res) => {
      let b = ''; res.on('data', (c) => (b += c)); res.on('end', () => { try { resolve(JSON.parse(b)); } catch (e) { reject(e); } });
    });
    r.on('timeout', () => { r.destroy(); reject(new Error('timeout')); });
    r.on('error', reject);
    r.end(body ? JSON.stringify(body) : undefined);
  });
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function waitApproval(id, reason) {
  const deadline = Date.now() + APPROVAL_TIMEOUT;
  while (Date.now() < deadline) {
    await sleep(2000);
    try {
      const a = await req('GET', `/approval/${id}`);
      if (a.status === 'allow') return emit('allow', `approuvé par un humain — ${reason}`);
      if (a.status === 'deny') return emit('deny', `refusé par un humain — ${reason}`);
    } catch (_) { /* on retente jusqu'au deadline */ }
  }
  emit('deny', `aucune validation humaine dans le délai (fail-closed) — ${reason}`);
}

let raw = '';
process.stdin.on('data', (c) => (raw += c));
process.stdin.on('end', async () => {
  let v;
  try { v = await req('POST', '/check', JSON.parse(raw || '{}')); }
  catch (_) { return emit('deny', 'moniteur injoignable (fail-closed)'); }
  if (v && v.decision === 'escalate') return waitApproval(v.approvalId, v.reason);
  // Verdict passé par une allowlist stricte : seul un « allow » explicite autorise.
  const decision = v && v.decision === 'allow' ? 'allow' : 'deny';
  return emit(decision, (v && v.reason) || 'réponse moniteur illisible (fail-closed)');
});
