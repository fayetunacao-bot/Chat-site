const admin = require('firebase-admin');
const { getDb } = require('../lib/db');
const { authUser, slug, cleanUsername, TIMERS, DEFAULT_TIMER } = require('../lib/auth');

const fail = (res, status, error) => res.status(status).json({ error });

module.exports = async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  const user = authUser(req);
  if (!user) return fail(res, 401, 'Log in to continue.');

  try {
    const db = getDb();
    const { arrayUnion, arrayRemove } = admin.firestore.FieldValue;

    if (req.method === 'GET') {
      const snap = await db.collection('rooms').where('members', 'array-contains', user).get();
      const rooms = snap.docs
        .map((d) => ({ room: d.id, owner: d.data().owner, members: d.data().members, ttlMs: d.data().ttlMs || DEFAULT_TIMER }))
        .sort((a, b) => a.room.localeCompare(b.room));
      return res.status(200).json({ rooms });
    }

    if (req.method !== 'POST') {
      res.setHeader('Allow', 'GET, POST');
      return fail(res, 405, 'Method not allowed.');
    }

    const body = typeof req.body === 'string' ? JSON.parse(req.body) : req.body || {};
    const room = slug(body.room);
    if (!room) return fail(res, 400, 'Room name is required.');
    const ref = db.collection('rooms').doc(room);

    // Create a room. Every room is invite-only; there is no way to join by name.
    if (body.action === 'create') {
      const data = { owner: user, private: true, members: [user], ttlMs: DEFAULT_TIMER, createdAt: Date.now() };
      try {
        await ref.create(data);
      } catch (e) {
        if (e.code === 6 || /already exists/i.test(e.message)) {
          return fail(res, 409, 'That name is taken. Ask its owner to invite you.');
        }
        throw e;
      }
      return res.status(201).json({ room });
    }

    // Owner changes how long messages stay.
    if (body.action === 'timer') {
      const ttlMs = Number(body.ttlMs);
      if (!TIMERS.includes(ttlMs)) return fail(res, 400, 'Unknown timer.');
      const snap = await ref.get();
      if (!snap.exists) return fail(res, 404, 'Room not found.');
      const data = snap.data();
      if (data.owner !== user) return fail(res, 403, 'Only the room owner can change the timer.');
      const cut = Math.max(data.cut || 0, Date.now() - (data.ttlMs || DEFAULT_TIMER));
      await ref.update({ ttlMs, cut });
      return res.status(200).json({ ok: true, ttlMs });
    }

    // Owner adds someone to the room.
    if (body.action === 'invite') {
      const target = cleanUsername(body.username);
      const snap = await ref.get();
      if (!snap.exists) return fail(res, 404, 'Room not found.');
      if (snap.data().owner !== user) return fail(res, 403, 'Only the room owner can invite people.');
      const u = await db.collection('users').doc(target || '_').get();
      if (!u.exists) return fail(res, 404, 'No user with that username.');
      await ref.update({ members: arrayUnion(target) });
      return res.status(200).json({ ok: true, invited: target });
    }

    if (body.action === 'leave') {
      const snap = await ref.get();
      if (!snap.exists) return fail(res, 404, 'Room not found.');
      if (snap.data().owner === user) return fail(res, 400, "Owners can't leave their own room.");
      await ref.update({ members: arrayRemove(user) });
      return res.status(200).json({ ok: true });
    }

    return fail(res, 400, 'Unknown action.');
  } catch (err) {
    console.error(err);
    return fail(res, 500, 'Server error. Check the function logs in Vercel.');
  }
};
