const { getDb } = require('../lib/db');
const { authUser, slug, DEFAULT_TIMER } = require('../lib/auth');

// Only encrypted messages are accepted: "e1:" + base64(iv + ciphertext)
const SEALED_RE = /^e1:[A-Za-z0-9+/]+={0,2}$/;
const MAX_SEALED = 4100;

module.exports = async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  const user = authUser(req);
  if (!user) return res.status(401).json({ error: 'Log in to continue.' });

  try {
    const db = getDb();

    if (req.method === 'GET') {
      const room = slug(req.query.room);
      if (!room) return res.status(400).json({ error: 'Room name is required.' });
      const access = await checkAccess(db, room, user);
      if (access.error) return res.status(access.status).json({ error: access.error });
      const ttlMs = access.data.ttlMs || DEFAULT_TIMER;

      // The cutoff is applied here, so editing the page or URL can't reveal older messages
      const now = Date.now();
      // `cut` stops a longer timer from bringing back messages that were already hidden
      const floor = Math.max(now - ttlMs, access.data.cut || 0);
      const after = Number(req.query.after) || 0;
      const col = db.collection('rooms').doc(room).collection('messages');

      let snap;
      if (after) {
        // >= so messages sharing a millisecond are never missed; the client dedupes by id
        snap = await col.where('ts', '>=', Math.max(after, floor)).orderBy('ts', 'asc').limit(100).get();
      } else {
        snap = await col.where('ts', '>=', floor).orderBy('ts', 'desc').limit(50).get();
      }
      const messages = snap.docs.map((d) => {
        const { name, text, ts } = d.data();
        return { id: d.id, name, text, ts };
      });
      if (!after) messages.reverse();
      const removed = (access.data.removed || []).map((x) => x.id);
      return res.status(200).json({ messages, removed, now, visibleMs: ttlMs, cut: access.data.cut || 0 });
    }

    if (req.method === 'POST') {
      const body = typeof req.body === 'string' ? JSON.parse(req.body) : req.body || {};
      const room = slug(body.room);
      const text = String(body.text || '');
      if (!room) return res.status(400).json({ error: 'Room name is required.' });
      if (text.length > MAX_SEALED || !SEALED_RE.test(text)) {
        return res.status(400).json({ error: 'Message must be encrypted. Reload the page.' });
      }
      const access = await checkAccess(db, room, user);
      if (access.error) return res.status(access.status).json({ error: access.error });

      // Sender name always comes from the login token, never from the request body
      const msg = { name: user, text, ts: Date.now() };
      // expireAt is what Firestore's TTL policy uses to delete the record
      const expireAt = new Date(msg.ts + (access.data.ttlMs || DEFAULT_TIMER));
      const ref = await db.collection('rooms').doc(room).collection('messages').add({ ...msg, expireAt });
      // Free clean-up: each send also erases this room's expired records
      try {
        const dead = await db.collection('rooms').doc(room).collection('messages')
          .where('expireAt', '<=', new Date(msg.ts)).limit(50).get();
        await Promise.all(dead.docs.map((d) => d.ref.delete()));
      } catch (e) { console.error(e); }
      return res.status(201).json({ message: { id: ref.id, ...msg } });
    }

    // Delete for everyone: only the sender can remove a message
    if (req.method === 'DELETE') {
      const room = slug(req.query.room);
      const id = String(req.query.id || '');
      if (!room || !/^[A-Za-z0-9]{1,64}$/.test(id)) return res.status(400).json({ error: 'Room and message are required.' });
      const access = await checkAccess(db, room, user);
      if (access.error) return res.status(access.status).json({ error: access.error });

      const roomRef = db.collection('rooms').doc(room);
      const msgRef = roomRef.collection('messages').doc(id);
      const result = await db.runTransaction(async (t) => {
        const [r, m] = [await t.get(roomRef), await t.get(msgRef)];
        if (!m.exists) return 'gone';
        if (m.data().name !== user) return 'denied';
        // remember the id for a day so other open screens remove it too
        const now = Date.now();
        const removed = (r.data().removed || []).filter((x) => x.at > now - 864e5).slice(-199);
        t.delete(msgRef);
        t.update(roomRef, { removed: [...removed, { id, at: now }] });
        return 'ok';
      });
      if (result === 'denied') return res.status(403).json({ error: 'You can only delete your own messages.' });
      return res.status(200).json({ ok: true });
    }

    res.setHeader('Allow', 'GET, POST, DELETE');
    return res.status(405).json({ error: 'Method not allowed.' });
  } catch (err) {
    console.error(err);
    return res.status(500).json({ error: 'Server error. Check the function logs in Vercel.' });
  }
};

async function checkAccess(db, room, user) {
  const snap = await db.collection('rooms').doc(room).get();
  if (!snap.exists) return { status: 404, error: 'Room not found. Join it first.' };
  if (!snap.data().members.includes(user)) return { status: 403, error: 'You are not a member of this room.' };
  return { data: snap.data() };
}
