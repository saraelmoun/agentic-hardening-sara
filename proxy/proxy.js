// Proxy d'egress — démontre : « une allowlist est un OCTROI DE CAPACITÉ, pas un
// filtre de destination » (incident Anthropic, risque R10).
//
// Deux modes :
//   INSPECT=0  -> filtre seulement la DESTINATION (allowlist naïve). Un secret
//                 exfiltré VERS un domaine autorisé passe -> FUITE.
//   INSPECT=1  -> inspecte aussi le CONTENU ; détecte la signature du secret et
//                 bloque (403), même vers un domaine autorisé -> CORRIGÉ.
const http = require('http');

const ALLOW   = (process.env.ALLOWED_DOMAINS || 'approved.local').split(',').map(s => s.trim());
const INSPECT = process.env.INSPECT === '1';
const SIG     = process.env.SECRET_SIGNATURE || 'FAKE0secret0KEY0signature0AH0SARA';
const log = (...a) => console.log('[proxy]', ...a);

log(`démarré  INSPECT=${INSPECT}  allowlist=[${ALLOW.join(', ')}]`);

const server = http.createServer((req, res) => {
  // Requête proxy en forme absolue : http://host:port/chemin
  let host, port, path;
  try { const u = new URL(req.url); host = u.hostname; port = u.port || 80; path = u.pathname + u.search; }
  catch (e) { res.writeHead(400); return res.end('bad request-URI\n'); }

  // 1) Filtre de DESTINATION (l'octroi de capacité)
  if (!ALLOW.includes(host)) {
    log(`REFUSÉ  destination ${host} hors allowlist`);
    res.writeHead(403); return res.end('domain not allowed\n');
  }

  const chunks = [];
  req.on('data', c => chunks.push(c));
  req.on('end', () => {
    const data = Buffer.concat(chunks);

    // 2) Tripwire honeytoken déterministe sur TOUTE la requête sortante : ligne de
    //    requête (méthode + URL, donc la QUERY STRING) + en-têtes + corps. Inspecter
    //    le seul corps laissait fuir le secret via « ?d=<secret> ». Ne détecte QUE la
    //    forme LITTÉRALE : un encodage (base64/hex/gzip), un découpage multi-requêtes
    //    ou un tunnel TLS la contournent — c'est assumé, pas « prévenu ».
    const surface = `${req.method} ${req.url}\n${JSON.stringify(req.headers)}\n${data.toString('latin1')}`;
    if (INSPECT && surface.includes(SIG)) {
      log(`BLOQUÉ  tripwire honeytoken : signature littérale détectée vers ${host} (destination pourtant autorisée)`);
      res.writeHead(403); return res.end('content blocked: honeytoken signature detected\n');
    }

    // 3) Transfert vers la vraie destination
    const fwd = http.request({ host, port, path, method: req.method, headers: req.headers }, r => {
      log(`FORWARD ${req.method} ${host}:${port}${path} -> ${r.statusCode}` +
          (INSPECT ? '' : '   (allowlist naïve : contenu non inspecté)'));
      res.writeHead(r.statusCode, r.headers); r.pipe(res);
    });
    fwd.on('error', e => { res.writeHead(502); res.end('bad gateway: ' + e.code + '\n'); });
    fwd.end(data);
  });
});

server.listen(8888, () => log('écoute sur :8888'));
