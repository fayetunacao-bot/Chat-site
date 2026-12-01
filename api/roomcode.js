// Room-code check: lets the server refuse people who type a different room code.
// The code itself never reaches the server, only a one-way check value derived in the browser.
const crypto = require('crypto');
const { getDb } = require('../lib/db');
const { authUser, slug } = require('../lib/auth');

const HEX64 = /^[0-9a-f]{64}$/;
const MAX_FAILS = 5;
const LOCK_MS = 5 * 60 * 1000;
const fail = (res, status, error) => res.status(status).json({ error });

const same = (a, b) => {
  const x = Buffer.from(String(a), 'hex'), y = Buffer.from(String(b), 'hex');
  return x.length === y.length && crypto.timingSafeEqual(x, y);
};

module.exports = async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  if (req.method !== 'POST') {
    res.setHeader('Allow', 'POST');
    return fail(res, 405, 'Method not allowed.');
  }
  const user = authUser(req);
  if (!user) return fail(res, 401, 'Log in to continue.');

  try {
    const body = typeof req.body === 'string' ? JSON.parse(req.body) : req.body || {};
    const room = slug(body.room);
    const verifier = String(body.verifier || '');
    if (!room) return fail(res, 400, 'Room name is required.');
    if (!HEX64.test(verifier)) return fail(res, 400, 'Invalid room code check.');

    const ref = getDb().collection('rooms').doc(room);
    const snap = await ref.get();
    if (!snap.exists) return fail(res, 404, 'Room not found.');
    const data = snap.data();
    if (!data.members.includes(user)) return fail(res, 403, 'You are not a member of this room.');
    const owner = data.owner === user;

    // First time: the owner saves the check value for the room's code.
    if (body.action === 'set') {
      if (!owner) return fail(res, 403, 'Only the room owner can set the room code.');
      if (data.codeCheck) return fail(res, 409, 'This room already has a code.');
      await ref.update({ codeCheck: verifier });
      return res.status(200).json({ ok: true });
    }

    // Owner deliberately switches to a new code.
    if (body.action === 'replace') {
      if (!owner) return fail(res, 403, 'Only the room owner can change the room code.');
      await ref.update({ codeCheck: verifier, codeTries: {} });
      return res.status(200).json({ ok: true });
    }

    if (body.action === 'check') {
      if (!data.codeCheck) return res.status(200).json({ ok: true, unset: true });
      const now = Date.now();
      const t = (data.codeTries && data.codeTries[user]) || { n: 0, until: 0 };
      if (t.until && t.until > now) {
        const mins = Math.ceil((t.until - now) / 60000);
        return fail(res, 429, `Too many wrong codes. Try again in ${mins} min.`);
      }
      if (!same(verifier, data.codeCheck)) {
        const n = (t.n || 0) + 1;
        await ref.update({ [`codeTries.${user}`]: n >= MAX_FAILS ? { n: 0, until: now + LOCK_MS } : { n, until: 0 } });
        return fail(res, 403, 'Wrong room code.');
      }
      if (t.n || t.until) await ref.update({ [`codeTries.${user}`]: { n: 0, until: 0 } });
      return res.status(200).json({ ok: true });
    }

    return fail(res, 400, 'Unknown action.');
  } catch (err) {
    console.error(err);
    return fail(res, 500, 'Server error. Check the function logs in Vercel.');
  }
};
