// TOTP (RFC 6238) — MFA sans dépendance ni réseau. Second facteur de la porte
// humaine : « quelque chose que l'opérateur POSSÈDE » (l'app d'authentification
// porteuse du secret), distinct du jeton de canal. L'agent n'a pas le secret et
// ne peut pas dériver le code.
const crypto = require('crypto');

// Décodage base32 (RFC 4648) du secret partagé.
function base32decode(s) {
  const A = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = '', out = [];
  for (const c of (s || '').toUpperCase().replace(/=+$/, '')) {
    const v = A.indexOf(c); if (v < 0) continue;
    bits += v.toString(2).padStart(5, '0');
  }
  for (let i = 0; i + 8 <= bits.length; i += 8) out.push(parseInt(bits.slice(i, i + 8), 2));
  return Buffer.from(out);
}

// HOTP(secret, compteur) -> code à 6 chiffres.
function hotp(secretBuf, counter) {
  const buf = Buffer.alloc(8);
  for (let i = 7; i >= 0; i--) { buf[i] = counter & 0xff; counter = Math.floor(counter / 256); }
  const h = crypto.createHmac('sha1', secretBuf).update(buf).digest();
  const o = h[h.length - 1] & 0xf;
  const code = ((h[o] & 0x7f) << 24) | ((h[o + 1] & 0xff) << 16) | ((h[o + 2] & 0xff) << 8) | (h[o + 3] & 0xff);
  return (code % 1000000).toString().padStart(6, '0');
}

const step = (t) => Math.floor((t || Date.now() / 1000) / 30);

// Code courant (pour provisioning/tests).
function totp(secretB32, t) { return hotp(base32decode(secretB32), step(t)); }

// Vérifie avec tolérance ±1 fenêtre (dérive d'horloge). Comparaison à temps constant.
function verify(code, secretB32, t) {
  const buf = base32decode(secretB32); const c = step(t);
  const given = String(code || '').padStart(6, '0');
  let ok = false;
  for (const w of [-1, 0, 1]) {
    const cand = hotp(buf, c + w);
    if (cand.length === given.length && crypto.timingSafeEqual(Buffer.from(cand), Buffer.from(given))) ok = true;
  }
  return ok;
}

module.exports = { totp, verify, base32decode };
