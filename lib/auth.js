const crypto = require('crypto');

function secret() {
  const s = process.env.SESSION_SECRET;
  if (!s || s.length < 32) throw new Error('SESSION_SECRET must be set (32+ characters)');
  return s;
}

function hashPassword(pw) {
  const salt = crypto.randomBytes(16);
  const hash = crypto.scryptSync(pw, salt, 64);
  return salt.toString('hex') + ':' + hash.toString('hex');
}

function verifyPassword(pw, stored) {
  const [saltHex, hashHex] = String(stored).split(':');
  const expected = Buffer.from(hashHex, 'hex');
  const actual = crypto.scryptSync(pw, Buffer.from(saltHex, 'hex'), 64);
  return expected.length === actual.length && crypto.timingSafeEqual(actual, expected);
}

const sign = (payload) => crypto.createHmac('sha256', secret()).update(payload).digest('base64url');

function signToken(username) {
  const payload = Buffer.from(JSON.stringify({ u: username, exp: Date.now() + 12 * 36e5 })).toString('base64url');
  return payload + '.' + sign(payload);
}

function verifyToken(token) {
  const [payload, sig] = String(token).split('.');
  if (!payload || !sig) return null;
  const good = Buffer.from(sign(payload));
  const got = Buffer.from(sig);
  if (good.length !== got.length || !crypto.timingSafeEqual(good, got)) return null;
  try {
    const { u, exp } = JSON.parse(Buffer.from(payload, 'base64url').toString());
    return exp > Date.now() ? u : null;
  } catch { return null; }
}

// Returns the logged-in username, or null
function authUser(req) {
  const m = String(req.headers.authorization || '').match(/^Bearer (.+)$/);
  return m ? verifyToken(m[1]) : null;
}

const slug = (s) => String(s || '').toLowerCase().replace(/[^a-z0-9-]/g, '').slice(0, 32);
const cleanUsername = (s) => String(s || '').trim().toLowerCase();
// Timer choices a room can have (milliseconds)
const TIMERS = [60 * 1000, 10 * 60 * 1000, 24 * 60 * 60 * 1000];
const DEFAULT_TIMER = TIMERS[1];

const USERNAME_RE = /^[a-z0-9_]{3,20}$/;

module.exports = { hashPassword, verifyPassword, signToken, authUser, slug, cleanUsername, USERNAME_RE, TIMERS, DEFAULT_TIMER };
