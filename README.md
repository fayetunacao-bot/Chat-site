# Postbox – messaging site for Vercel

Static frontend (`public/`) + serverless API (`api/`) + Firestore.
Messages refresh by polling every 2 seconds (Vercel functions can't hold WebSockets).

## Features
- Accounts: username + password (scrypt-hashed), 12-hour signed login token, 5-strike / 5-minute lockout.
- Every room is invite-only. The owner invites people by username; the invited person opens it by typing its name. People already in an older public room stay in it.
- Only room members can read or post. Sender names come from the login token and can't be spoofed.

## Secrecy
- **Disappearing messages.** The owner sets each room's timer: 1 minute, 10 minutes (default) or 1 day. The API stops returning messages after that.
- **Real deletion.** Each new message also erases that room's expired records. Optional TTL below covers quiet rooms.
- **Delete for everyone.** Senders can delete their own messages.
- **Replies.** "Reply" under a message quotes it above your new message; click the quote to jump to the original if it is still on screen. The quoted text travels inside the encrypted message, so the server never sees it. A quote outlives the original: deleting or expiring the original does not remove it from replies already sent.
- **Room names and codes.** A room name can only exist once (names are case-insensitive). The owner sets the room code the first time they open the room; after that, anyone typing a different code is refused (5 wrong tries = 5-minute lockout). Only a one-way check value is stored, never the code. The owner can replace the code on purpose; old messages then stay locked. Rooms made before this update get their code set the next time the owner opens them, and members wait until then.
- **Export to PDF.** The "Export PDF" button (shown once a room is unlocked) opens the print dialog with a clean copy of the messages currently on screen; choose "Save as PDF". It is built in the browser from already-decrypted text, so nothing extra reaches the server. A saved PDF is outside the app's disappearing-message protection.
- **Disguise.** The tab and page are labelled "Notes" with a document icon.
- **End-to-end encryption.** Each room needs a shared code (8+ characters), typed in the browser and never sent to the server. The database stores only ciphertext. A lost code cannot be recovered.
- **Auto-lock.** The screen blurs when you switch away. Room codes are forgotten after 1 minute away or on Esc / Hide. After 3 minutes idle the page logs you out.
- **Short logins.** Closing the tab forgets the login on that device; tokens expire after 12 hours.

Not hidden: usernames, room names, membership, and message times and sizes. Nothing stops a member from taking a screenshot or copying text.

## Deploy
1. Firebase console -> Project settings -> Service accounts -> Generate new private key.
2. Push this folder to a Git repo and import it in Vercel (no framework, no build command).
3. Add two environment variables, then redeploy:
   - `FIREBASE_SERVICE_ACCOUNT` = entire contents of the key JSON
   - `SESSION_SECRET` = a random string of 32+ characters (e.g. `openssl rand -hex 32`)

Changing `SESSION_SECRET` logs everyone out.

## Optional: Firestore auto-delete (requires billing)
TTL deletes have no free quota, so billing must be enabled on the project.

In Google Cloud console -> Firestore -> your database -> Time-to-live -> Create policy:
collection group `messages`, timestamp field `expireAt`.

Firestore typically deletes within 24 hours after expiry, not instantly. Deletion time is fixed when a message is sent, so a later timer change doesn't move it. Messages saved before this version have no `expireAt`; delete those by hand.

## Data layout
- `users/{username}` -> `{ passHash, fails, lockUntil, createdAt }`
- `rooms/{room}` -> `{ owner, private, members[], ttlMs, cut, removed[], createdAt, codeCheck, codeTries }`
- `rooms/{room}/messages/{id}` -> `{ name, text (encrypted), ts, expireAt }`
