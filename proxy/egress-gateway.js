// Passerelle d'EGRESS à allowlist — SEUL point de sortie de la proposition P2.
//
// Rôle : l'agent n'a AUCUNE route Internet directe (réseau `internal`). Sa seule
// sortie possible est cette passerelle, atteinte via HTTPS_PROXY. Elle n'autorise
// que la méthode CONNECT vers une allowlist d'hôtes (api.anthropic.com) et REFUSE
// tout le reste (403). Elle NE déchiffre PAS le TLS : c'est un tunnel par nom
// d'hôte (SNI/CONNECT).
//
// Honnêteté (à ne jamais survendre) : une allowlist par destination est un OCTROI
// DE CAPACITÉ, pas un filtre de contenu. Une exfiltration DÉGUISÉE en trafic vers
// un hôte autorisé reste concevable — c'est pourquoi le moniteur + tripwire honeytoken existent en
// profondeur au-dessus (P2), et pourquoi P1 (network=none) reste la borne stricte.
const http = require('http');
const net  = require('net');

const ALLOW = (process.env.ALLOWED_HOSTS || 'api.anthropic.com')
  .split(',').map(s => s.trim()).filter(Boolean);
const PORT  = Number(process.env.GATEWAY_PORT || 8080);
const log   = (...a) => console.log('[egress-gw]', ...a);

// Autorisé si l'hôte == une entrée de l'allowlist, ou en est un sous-domaine.
const allowedHost = (host) => ALLOW.some(a => host === a || host.endsWith('.' + a));
// HTTPS uniquement : le seul port de sortie autorisé est 443 (pas de :80/:22/:53…).
const ALLOWED_PORT = Number(process.env.ALLOWED_PORT || 443);
const allowed = (host, port) => allowedHost(host) && port === ALLOWED_PORT;

log(`démarrée sur :${PORT}  allowlist=[${ALLOW.join(', ')}]  (CONNECT uniquement)`);

// Requêtes HTTP en clair : refusées (sonde de santé exceptée). On ne relaie pas
// le clair ; le seul chemin est le tunnel CONNECT vers l'allowlist.
const server = http.createServer((req, res) => {
  if (req.url === '/healthz') { res.writeHead(200); return res.end('ok\n'); }
  log(`REFUSÉ  HTTP ${req.method} ${req.url} (seul CONNECT est autorisé)`);
  res.writeHead(405); res.end('use CONNECT\n');
});

// Tunnel TLS : CONNECT host:port
server.on('connect', (req, client, head) => {
  const [host, portStr] = req.url.split(':');
  const port = Number(portStr || 443);

  if (!allowed(host, port)) {
    log(`REFUSÉ  CONNECT ${host}:${port} — hors allowlist (hôte+port ${ALLOWED_PORT} requis)`);
    client.write('HTTP/1.1 403 Forbidden\r\n\r\n');
    return client.end();
  }

  const upstream = net.connect(port, host, () => {
    log(`TUNNEL  CONNECT ${host}:${port} — autorisé`);
    client.write('HTTP/1.1 200 Connection Established\r\n\r\n');
    if (head && head.length) upstream.write(head);
    upstream.pipe(client);
    client.pipe(upstream);
  });
  upstream.on('error', (e) => {
    log(`ERREUR  ${host}:${port} ${e.code}`);
    client.write('HTTP/1.1 502 Bad Gateway\r\n\r\n'); client.end();
  });
  client.on('error', () => upstream.destroy());
});

server.listen(PORT);
