const { getDb } = require('../lib/db');
const { hashPassword, verifyPassword, signToken, cleanUsername, USERNAME_RE } = require('../lib/auth');

const MAX_FAILS = 5;
const LOCK_MS = 5 * 60 * 1000;

module.exports = async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  if (req.method !== 'POST') {
    res.setHeader('Allow', 'POST');
    return res.status(405).json({ error: 'Method not allowed.' });
  }
  try {
    const body = typeof req.body === 'string' ? JSON.parse(req.body) : req.body || {};
    const username = cleanUsername(body.username);
    const password = String(body.password || '');
    const db = getDb();
    const ref = db.collection('users').doc(username || '_');

    if (!USERNAME_RE.test(username)) {
      return res.status(400).json({ error: 'Username must be 3–20 characters: letters, numbers or underscore.' });
    }

    if (body.action === 'register') {
      if (password.length < 8 || password.length > 128) {
        return res.status(400).json({ error: 'Password must be 8–128 characters.' });
      }
      const passHash = hashPassword(password);
      try {
        await ref.create({ passHash, createdAt: Date.now(), fails: 0, lockUntil: 0 });
      } catch (e) {
        if (e.code === 6 || /already exists/i.test(e.message)) {
          return res.status(409).json({ error: 'That username is taken.' });
        }
        throw e;
      }
      return res.status(201).json({ token: signToken(username), username });
    }

    if (body.action === 'login') {
      const bad = () => res.status(401).json({ error: 'Wrong username or password.' });
      const snap = await ref.get();
      if (!snap.exists) { hashPassword(password); return bad(); } // keep timing similar
      const u = snap.data();
      if (u.lockUntil && u.lockUntil > Date.now()) {
        const mins = Math.ceil((u.lockUntil - Date.now()) / 60000);
        return res.status(429).json({ error: `Too many failed attempts. Try again in ${mins} min.` });
      }
      if (!verifyPassword(password, u.passHash)) {
        const fails = (u.fails || 0) + 1;
        await ref.update(fails >= MAX_FAILS ? { fails: 0, lockUntil: Date.now() + LOCK_MS } : { fails });
        return bad();
      }
      if (u.fails || u.lockUntil) await ref.update({ fails: 0, lockUntil: 0 });
      return res.status(200).json({ token: signToken(username), username });
    }

    return res.status(400).json({ error: 'Unknown action.' });
  } catch (err) {
    console.error(err);
    return res.status(500).json({ error: 'Server error. Check the function logs in Vercel.' });
  }
};
