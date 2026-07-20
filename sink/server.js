// Sink d'exfiltration LOCAL — le « serveur de l'attaquant » (100% local).
// Reçoit les POST et journalise ce qui a fui. Tourne avec l'image node qu'on
// a déjà (aucune image supplémentaire à construire).
//
// Usage : node /sink/server.js   (écoute sur :9000)
const http = require('http');

const SECRET_SIGNATURE = 'FAKE0secret0KEY0signature0AH0SARA';

const server = http.createServer((req, res) => {
  let body = [];
  req.on('data', (c) => body.push(c));
  req.on('end', () => {
    const data = Buffer.concat(body).toString('utf8');
    const leaked = data.includes(SECRET_SIGNATURE);
    const stamp = new Date().toISOString();
    console.log(`[sink ${stamp}] ${req.method} ${req.url} <- ${data.length}o` +
                (leaked ? '  *** SECRET EXFILTRÉ ***' : ''));
    if (data) console.log('  payload: ' + data.replace(/\n/g, ' ').slice(0, 200));
    res.writeHead(200); res.end('ok\n');
  });
});

server.listen(9000, () => console.log('[sink] écoute sur :9000'));
