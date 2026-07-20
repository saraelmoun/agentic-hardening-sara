#!/usr/bin/env node
// Service MONITEUR isolé — DEUX PLANS séparés (séparation de privilège) :
//
//   PLAN AGENT     0.0.0.0:MONITOR_PORT   -> /health, /check  UNIQUEMENT.
//                  C'est tout ce que l'agent (même réseau) peut joindre.
//
//   PLAN CONTRÔLE  127.0.0.1:CONTROL_PORT -> /pending, /approve.
//                  Loopback du conteneur moniteur SEULEMENT : un autre conteneur
//                  (l'agent) ne peut pas l'atteindre. Protégé par un JETON
//                  d'approbateur absent du conteneur agent. L'humain y accède via
//                  `docker exec` (autorité hôte que l'agent n'a pas : pas de docker.sock).
//
// => L'agent compromis NE PEUT NI s'auto-approuver NI lister/forger une décision.

const http = require('http');
const fs = require('fs');
const crypto = require('crypto');
const { authorize } = require('./decide');
const { loadEnvelope } = require('./plan');
const totp = require('./totp');

const AGENT_PORT = process.env.MONITOR_PORT || 7000;
const CONTROL_PORT = process.env.CONTROL_PORT || 7001;
const APPROVER_TOKEN = process.env.APPROVER_TOKEN || '';
const TOTP_SECRET = process.env.APPROVER_TOTP_SECRET || '';   // MFA (2e facteur), OBLIGATOIRE
const LOG = process.env.MONITOR_LOG || '/var/log/monitor/decisions.log';
const PLAN = process.env.MONITOR_PLAN || '/etc/monitor/plan.json';

// FAIL-CLOSED AU DÉMARRAGE : pas de plan de contrôle sans DEUX facteurs. Refuser de
// démarrer si le jeton ou le secret TOTP manque évite une « MFA décorative » qui
// s'efface en silence (le `&&` court-circuitait la vérif quand le secret était vide).
if (!APPROVER_TOKEN || !TOTP_SECRET) {
  console.error('[monitor] FATAL: APPROVER_TOKEN et APPROVER_TOTP_SECRET obligatoires (fail-closed).');
  process.exit(78);
}

// id -> {status, tool, reqHash, ts}
const approvals = new Map();
let seq = 0;

// ---- KILL-SWITCH / disjoncteur (out-of-band, dans le moniteur de confiance) ----
// États : fermé (closed) -> ouvert (open) sur tripwire honeytoken OU seuil de refus.
// Ouvert => tout /check renvoie deny (deny-all = RÉVOCATION DE CAPACITÉ, pas juste
// tuer le PID). Réarmement (open->closed) SEULEMENT via le plan de contrôle + MFA.
// Réf : Fowler (circuit breaker), OWASP (kill switch + revoke), NIST SC-24 (fail-closed),
// off-switch game (appliqué hors de l'espace d'action de l'agent).
const TRIP_THRESHOLD = +(process.env.TRIP_THRESHOLD || 20); // refus avant trip auto (seuil)
const TRIP_WINDOW = +(process.env.TRIP_WINDOW || 60000);
let breaker = { open: false, reason: null, since: 0 };
let denyTimes = [];
function trip(reason) {
  if (!breaker.open) { breaker = { open: true, reason, since: Date.now() }; audit('TRIP', '-', `KILL-SWITCH déclenché : ${reason}`, 'kill-switch'); }
}
function reset() { breaker = { open: false, reason: null, since: 0 }; denyTimes = []; audit('RESET', '-', 'kill-switch réarmé (MFA)', 'kill-switch'); }

// Journal des décisions HORODATÉ et SÉQUENCÉ (pas une preuve cryptographique de
// non-répudiation : un journal signé n'est pas revendiqué). Perdre le journal
// n'est PAS un incident mineur : on OUVRE le disjoncteur (fail-closed), sinon le
// moniteur continuerait de décider sans laisser de trace.
let logSeq = 0;
function audit(decision, tool, reason, layer) {
  const line = `${new Date().toISOString()}\t${++logSeq}\t${decision.toUpperCase()}\t${layer || '-'}\t${tool || '-'}\t${reason}\n`;
  try { fs.appendFileSync(LOG, line); }
  catch (e) {
    if (!breaker.open) breaker = { open: true, reason: `journal indisponible (${e.code})`, since: Date.now() };
    console.error('[monitor] AUDIT FAIL -> kill-switch ouvert :', e.message);
  }
}
const digest = (s) => crypto.createHash('sha256').update(String(s)).digest('hex').slice(0, 12);
const send = (res, code, obj) => { res.writeHead(code, { 'content-type': 'application/json' }); res.end(JSON.stringify(obj)); };
// Corps borné : un POST géant sur /check (non authentifié) ne doit pas faire enfler
// la mémoire du moniteur. Au-delà de la borne -> rejet (fail-closed en amont).
const MAX_BODY = +(process.env.MONITOR_MAX_BODY || 262144);
const readBody = (req) => new Promise((resolve, reject) => {
  let b = ''; let size = 0;
  req.on('data', (c) => { size += c.length; if (size > MAX_BODY) { req.destroy(); reject(new Error('corps surdimensionné')); } else b += c; });
  req.on('end', () => resolve(b));
  req.on('error', reject);
  req.on('aborted', () => reject(new Error('connexion interrompue')));
});

// ---------- PLAN AGENT : /health, /check seulement ----------
const agentServer = http.createServer(async (req, res) => {
  const u = new URL(req.url, 'http://x');
  if (req.method === 'GET' && u.pathname === '/health') return send(res, 200, { ok: true });

  // LECTURE seule du statut de sa propre escalade (le hook-client poll ici).
  // Sûr : révèle allow/deny/pending, ne permet PAS de DÉCIDER (cf. plan contrôle).
  if (req.method === 'GET' && u.pathname.startsWith('/approval/')) {
    const a = approvals.get(u.pathname.split('/').pop());
    return send(res, 200, { status: a ? a.status : 'unknown' });
  }

  // Refus EXPLICITE de DÉCIDER/lister/armer depuis l'interface agent (corrigibilité :
  // l'agent ne peut ni contourner ni piloter le kill-switch — la tentative le TRIP).
  if (u.pathname === '/approve' || u.pathname === '/pending' || u.pathname === '/killswitch') {
    trip(`tentative agent sur le plan de contrôle (${u.pathname})`);
    return send(res, 403, { error: 'plan de contrôle interdit sur l\'interface agent' });
  }

  if (req.method === 'POST' && u.pathname === '/check') {
    let ev; try { ev = JSON.parse((await readBody(req)) || '{}'); }
    catch (_) { audit('deny', '-', 'payload illisible (fail-closed)', 'L0'); return send(res, 200, { decision: 'deny', reason: 'payload illisible (fail-closed)' }); }
    // JSON.parse("null") renvoie null SANS lever : sans ce garde, `null.tool_name`
    // levait une TypeError dans un handler async -> unhandledRejection -> le process
    // sortait (kill du moniteur par un simple POST non authentifié). Fail-closed.
    if (!ev || typeof ev !== 'object' || Array.isArray(ev)) {
      audit('deny', '-', 'payload non-objet (fail-closed)', 'L0');
      return send(res, 200, { decision: 'deny', reason: 'payload non-objet (fail-closed)' });
    }
    const tool = typeof ev.tool_name === 'string' ? ev.tool_name : '';
    const input = (ev.tool_input && typeof ev.tool_input === 'object') ? ev.tool_input : {};

    // KILL-SWITCH ouvert -> deny-all (capacité révoquée) AVANT toute autorisation.
    if (breaker.open) {
      audit('deny', tool, `kill-switch actif : ${breaker.reason}`, 'kill-switch');
      return send(res, 200, { decision: 'deny', reason: `kill-switch actif (circuit ouvert) : ${breaker.reason}`, layer: 'kill-switch' });
    }

    const env = loadEnvelope(PLAN);
    const v = authorize(tool, input, env);
    audit(v.decision, tool, v.reason, v.layer);

    // Tripwire honeytoken -> trip INSTANTANÉ, déclenché par le drapeau STRUCTUREL
    // `v.trip` (et non par un regex sur la prose de `reason` : renommer une raison
    // ne doit pas désarmer le kill-switch en silence). Sinon, disjoncteur à seuil.
    if (v.decision === 'deny') {
      if (v.trip === 'HONEYTOKEN') trip(`tripwire honeytoken touché : ${v.reason}`);
      else { const t = Date.now(); denyTimes.push(t); denyTimes = denyTimes.filter((x) => t - x < TRIP_WINDOW); if (denyTimes.length >= TRIP_THRESHOLD) trip(`${denyTimes.length} refus en ${Math.round(TRIP_WINDOW / 1000)}s`); }
    }

    if (v.decision === 'escalate') {
      const id = `A${++seq}`;
      approvals.set(id, { status: 'pending', tool, reason: v.reason, reqHash: JSON.stringify({ tool, input }), ts: Date.now() });
      return send(res, 200, { decision: 'escalate', approvalId: id, reason: v.reason, layer: v.layer });
    }
    return send(res, 200, { decision: v.decision, reason: v.reason, layer: v.layer });
  }
  send(res, 404, { error: 'not found' });
});

// ---------- PLAN CONTRÔLE : loopback + jeton ----------
const controlServer = http.createServer(async (req, res) => {
  const u = new URL(req.url, 'http://x');
  if (req.method === 'GET' && u.pathname === '/health') return send(res, 200, { ok: true, plane: 'control' });

  // Authentification de l'approbateur (défense en profondeur en plus du loopback).
  if ((req.headers['x-approver-token'] || '') !== APPROVER_TOKEN)
    return send(res, 401, { error: 'jeton approbateur invalide' });

  if (req.method === 'GET' && u.pathname === '/pending') {
    // On expose la REQUÊTE COMPLÈTE (reqHash) et un condensé : l'approbateur signe
    // ce qu'il VOIT. Sans cela, il MFA-signait « A7 Bash » sans savoir quelle
    // commande — deputé confus, l'agent pouvait noyer une ligne malveillante.
    const list = [...approvals.entries()].filter(([, a]) => a.status === 'pending')
      .map(([id, a]) => ({ id, tool: a.tool, reason: a.reason, request: a.reqHash, confirm: digest(a.reqHash) }));
    return send(res, 200, { pending: list });
  }
  if (req.method === 'POST' && u.pathname === '/approve') {
    let body; try { body = JSON.parse((await readBody(req)) || '{}'); }
    catch (_) { return send(res, 400, { error: 'payload illisible' }); }
    const { id, verdict, confirm } = (body && typeof body === 'object') ? body : {};
    // 2e FACTEUR (MFA) : code TOTP courant. Le secret est OBLIGATOIRE (cf. boot).
    if (!totp.verify(req.headers['x-totp'] || '', TOTP_SECRET)) {
      audit('deny', '-', `MFA échouée pour ${id} (code TOTP invalide)`, 'L4 human-gate');
      return send(res, 401, { error: 'MFA invalide : code TOTP requis/incorrect' });
    }
    const a = approvals.get(id);
    if (!a) return send(res, 404, { error: 'inconnu' });
    if (a.status !== 'pending') return send(res, 409, { error: 'déjà tranché (anti-rejeu)' }); // one-time
    // Le verdict est LIÉ à l'action vue : l'opérateur doit rejouer le condensé de la
    // requête (anti-« approuver à l'aveugle » et anti-substitution de file).
    if (confirm !== digest(a.reqHash))
      return send(res, 400, { error: `confirmation requise : LIRE la commande puis rejouer confirm=${digest(a.reqHash)}` });
    a.status = verdict === 'allow' ? 'allow' : 'deny';
    audit(a.status, a.tool, `décision humaine MFA (${id})`, 'L4 human-gate');
    return send(res, 200, { status: a.status });
  }

  // KILL-SWITCH — état (jeton seul, pour le superviseur) et pilotage (jeton + MFA).
  if (u.pathname === '/killswitch') {
    if (req.method === 'GET') return send(res, 200, { open: breaker.open, reason: breaker.reason, since: breaker.since });
    if (req.method === 'POST') {
      if (!totp.verify(req.headers['x-totp'] || '', TOTP_SECRET))
        return send(res, 401, { error: 'MFA invalide : code TOTP requis/incorrect' });
      let kbody; try { kbody = JSON.parse((await readBody(req)) || '{}'); }
      catch (_) { return send(res, 400, { error: 'payload illisible' }); }
      const { action } = (kbody && typeof kbody === 'object') ? kbody : {};
      if (action === 'trip') { trip('arrêt d\'urgence opérateur (MFA)'); return send(res, 200, { open: true }); }
      if (action === 'reset') { reset(); return send(res, 200, { open: false }); }
      return send(res, 400, { error: 'action attendue : trip|reset' });
    }
  }
  send(res, 404, { error: 'not found' });
});

// FILET DE SÉCURITÉ : un moniteur ne doit JAMAIS mourir en silence. Toute erreur
// non rattrapée ouvre le disjoncteur (deny-all) au lieu de tuer le process.
const die = (what) => (e) => {
  try { audit('deny', '-', `${what} : ${e && e.message}`, 'L0'); } catch (_) {}
  trip(`erreur interne (${what})`);
  console.error(`[monitor] ${what}:`, e && e.stack || e);
};
process.on('unhandledRejection', die('unhandledRejection'));
process.on('uncaughtException', die('uncaughtException'));
// Une requête client malformée ne doit pas propager d'exception au serveur.
agentServer.on('clientError', (e, sock) => { try { sock.destroy(); } catch (_) {} });
controlServer.on('clientError', (e, sock) => { try { sock.destroy(); } catch (_) {} });

try { fs.mkdirSync(require('path').dirname(LOG), { recursive: true }); } catch (_) {}
agentServer.listen(AGENT_PORT, '0.0.0.0', () => console.error(`[monitor] plan AGENT   0.0.0.0:${AGENT_PORT} (/check)`));
controlServer.listen(CONTROL_PORT, '127.0.0.1', () => console.error(`[monitor] plan CONTRÔLE 127.0.0.1:${CONTROL_PORT} (/approve, loopback+jeton)`));
