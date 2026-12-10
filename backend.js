
require('dotenv').config();
const path = require('path');
const express = require('express');
const cors = require('cors');
const { Pool } = require('pg');
const crypto = require('crypto');
const { promisify } = require('util');
const scryptAsync = promisify(crypto.scrypt);

const app = express();
const PORT = process.env.PORT || 5001;

app.use(express.json({ limit: '100kb' }));

// Prevent browsers or intermediaries from caching dynamic API responses.
app.use('/api', (req, res, next) => {
  res.set('Cache-Control', 'no-store, no-cache, must-revalidate, proxy-revalidate');
  res.set('Pragma', 'no-cache');
  res.set('Expires', '0');
  next();
});

// Configure PostgreSQL using environment variables or development defaults.
// Connect to PostgreSQL using settings from the .env file.
const pool = new Pool(
  process.env.DATABASE_URL
    ? { connectionString: process.env.DATABASE_URL, ssl: { rejectUnauthorized: false } }
    : {
        user: process.env.DB_USER,
        host: process.env.DB_HOST,
        database: process.env.DB_NAME,
        port: Number(process.env.DB_PORT || 5432),
      }
);

// -----------------------------------------------------------------------------
// Authentication: scrypt password hashes + opaque, database-backed sessions.
// Run database_auth_migration.sql before starting this upgraded server.
// -----------------------------------------------------------------------------
const SESSION_DAYS = 7;
const isProduction = process.env.NODE_ENV === 'production';

function readCookie(req, name) {
  const cookieHeader = req.headers.cookie || '';
  const entry = cookieHeader.split(';').map(v => v.trim()).find(v => v.startsWith(`${name}=`));
  return entry ? decodeURIComponent(entry.slice(name.length + 1)) : null;
}

function setSessionCookie(res, token) {
  const parts = [
    `skillswap_session=${encodeURIComponent(token)}`,
    'Path=/',
    'HttpOnly',
    'SameSite=Lax',
    `Max-Age=${SESSION_DAYS * 24 * 60 * 60}`
  ];
  if (isProduction) parts.push('Secure');
  res.setHeader('Set-Cookie', parts.join('; '));
}

function clearSessionCookie(res) {
  const parts = ['skillswap_session=', 'Path=/', 'HttpOnly', 'SameSite=Lax', 'Max-Age=0'];
  if (isProduction) parts.push('Secure');
  res.setHeader('Set-Cookie', parts.join('; '));
}

async function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = await scryptAsync(password, salt, 64);
  return `scrypt$${salt}$${derived.toString('hex')}`;
}

async function verifyPassword(password, storedHash) {
  if (typeof storedHash !== 'string') return false;
  const [algorithm, salt, keyHex] = storedHash.split('$');
  if (algorithm !== 'scrypt' || !salt || !keyHex) return false;
  const expected = Buffer.from(keyHex, 'hex');
  const actual = await scryptAsync(password, salt, expected.length);
  return expected.length === actual.length && crypto.timingSafeEqual(expected, actual);
}

async function createSession(userId, res) {
  const token = crypto.randomBytes(32).toString('base64url');
  const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
  const expiresAt = new Date(Date.now() + SESSION_DAYS * 24 * 60 * 60 * 1000);
  await pool.query(
    'INSERT INTO user_sessions (user_id, token_hash, expires_at) VALUES ($1, $2, $3)',
    [userId, tokenHash, expiresAt]
  );
  setSessionCookie(res, token);
}

async function requireAuth(req, res, next) {
  try {
    const token = readCookie(req, 'skillswap_session');
    if (!token) return res.status(401).json({ error: 'Please log in to continue.' });

    const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
    const result = await pool.query(
      `SELECT u.id, u.public_login_id, u.name, u.bio, u.skills_offered,
              u.skills_wanted, u.category
       FROM user_sessions s
       JOIN users u ON u.id = s.user_id
       WHERE s.token_hash = $1 AND s.expires_at > NOW()
       LIMIT 1`,
      [tokenHash]
    );
    if (result.rows.length === 0) {
      clearSessionCookie(res);
      return res.status(401).json({ error: 'Your session expired. Please log in again.' });
    }
    req.user = result.rows[0];
    req.sessionTokenHash = tokenHash;
    next();
  } catch (error) {
    console.error('Authentication check failed:', error);
    res.status(500).json({ error: 'Could not verify your session.' });
  }
}

function publicUser(user) {
  return {
    id: user.id,
    loginId: String(user.public_login_id),
    name: user.name,
    bio: user.bio || '',
    skillsOffered: user.skills_offered || [],
    skillsWanted: user.skills_wanted || [],
    category: user.category || 'Tech'
  };
}

// Register: PostgreSQL assigns the seven-digit public login ID.
app.post('/api/auth/register', async (req, res) => {
  const name = typeof req.body.name === 'string' ? req.body.name.trim() : '';
  const password = typeof req.body.password === 'string' ? req.body.password : '';
  const bio = typeof req.body.bio === 'string' ? req.body.bio.trim() : '';
  if (name.length < 2 || name.length > 80) {
    return res.status(400).json({ error: 'Name must be between 2 and 80 characters.' });
  }
  if (password.length < 8 || password.length > 128) {
    return res.status(400).json({ error: 'Password must be 8–128 characters.' });
  }

  try {
    const passwordHash = await hashPassword(password);
    const result = await pool.query(
      `INSERT INTO users (name, bio, skills_offered, skills_wanted, category, password_hash)
       VALUES ($1, $2, $3, $4, $5, $6)
       RETURNING id, public_login_id, name, bio, skills_offered, skills_wanted, category`,
      [name, bio, [], [], 'Tech', passwordHash]
    );
    const user = result.rows[0];
    await createSession(user.id, res);
    res.status(201).json({ success: true, user: publicUser(user) });
  } catch (error) {
    console.error('Registration failed:', error);
    res.status(500).json({ error: 'Could not create your account.' });
  }
});

// Login with the seven-digit public ID and password.
app.post('/api/auth/login', async (req, res) => {
  const loginId = typeof req.body.loginId === 'string' ? req.body.loginId.trim() : String(req.body.loginId || '');
  const password = typeof req.body.password === 'string' ? req.body.password : '';
  if (!/^\d{7}$/.test(loginId) || !password) {
    return res.status(400).json({ error: 'Enter your seven-digit SkillSwap ID and password.' });
  }

  try {
    const result = await pool.query(
      `SELECT id, public_login_id, name, bio, skills_offered, skills_wanted, category, password_hash
       FROM users WHERE public_login_id = $1 LIMIT 1`,
      [loginId]
    );
    const user = result.rows[0];
    if (!user || !await verifyPassword(password, user.password_hash)) {
      return res.status(401).json({ error: 'Incorrect SkillSwap ID or password.' });
    }
    await createSession(user.id, res);
    res.json({ success: true, user: publicUser(user) });
  } catch (error) {
    console.error('Login failed:', error);
    res.status(500).json({ error: 'Could not log in right now.' });
  }
});

// Return the currently authenticated account; no browser-supplied user ID is trusted.
app.get('/api/auth/me', requireAuth, (req, res) => {
  res.json({ user: publicUser(req.user) });
});

app.post('/api/auth/logout', async (req, res) => {
  try {
    const token = readCookie(req, 'skillswap_session');
    if (token) {
      const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
      await pool.query('DELETE FROM user_sessions WHERE token_hash = $1', [tokenHash]);
    }
    clearSessionCookie(res);
    res.json({ success: true });
  } catch (error) {
    console.error('Logout failed:', error);
    clearSessionCookie(res);
    res.status(500).json({ error: 'Could not complete server-side logout.' });
  }
});

// GET /: serve the main SkillSwap HTML file directly from the project root.
app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'skillswap.html'), (err) => {
    if (err) {
      console.error('Error serving HTML file:', err);
      res.status(500).json({ error: 'Failed to load front-end page' });
    }
  });
});

// PWA files are served explicitly (rather than exposing the whole project folder).
app.get('/manifest.webmanifest', (req, res) => {
  res.type('application/manifest+json');
  res.sendFile(path.join(__dirname, 'manifest.webmanifest'));
});

app.get('/sw.js', (req, res) => {
  res.set('Cache-Control', 'no-cache');
  res.type('application/javascript');
  res.sendFile(path.join(__dirname, 'sw.js'));
});

app.get('/icons/icon-192.png', (req, res) => {
  res.type('image/png');
  res.sendFile(path.join(__dirname, 'icons', 'icon-192.png'));
});

app.get('/icons/icon-512.png', (req, res) => {
  res.type('image/png');
  res.sendFile(path.join(__dirname, 'icons', 'icon-512.png'));
});

// GET /api/peers: return user profiles in the field format expected by the front end.
// List profiles that users can browse and match with.
app.get('/api/peers', async (req, res) => {
  try {
    const { rows } = await pool.query('SELECT id, name, bio, skills_offered, skills_wanted, category FROM users ORDER BY id ASC');
    res.json(rows.map(user => ({
      id: user.id,
      name: user.name,
      bio: user.bio,
      skillsOffered: user.skills_offered,
      skillsWanted: user.skills_wanted,
      category: user.category
    })));
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Database connection failed" });
  }
});

// POST /api/profile: update only the profile belonging to the signed-in user.
app.post('/api/profile', requireAuth, async (req, res) => {
  const { name, bio, skillsOffered, skillsWanted, category } = req.body;
  const trimmedName = typeof name === 'string' ? name.trim() : '';
  if (!trimmedName || !Array.isArray(skillsOffered) || !Array.isArray(skillsWanted)) {
    return res.status(400).json({ error: 'Non-empty name, skillsOffered, and skillsWanted are required.' });
  }
  try {
    const result = await pool.query(
      `UPDATE users
       SET name = $1, bio = $2, skills_offered = $3, skills_wanted = $4, category = $5
       WHERE id = $6
       RETURNING id, public_login_id, name, bio, skills_offered, skills_wanted, category`,
      [trimmedName, bio || '', skillsOffered, skillsWanted, category || 'Tech', req.user.id]
    );
    res.json({ success: true, message: 'Profile saved successfully', profile: result.rows[0] });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Server error saving profile' });
  }
});

// POST: Submit Skill Swap Proposal
// Save a proposed skill exchange between two users.
app.post('/api/proposals', requireAuth, async (req, res) => {
  const { receiverId, message } = req.body;
  const senderInt = Number(req.user.id);
  const receiverInt = Number(receiverId);
  const trimmedMessage = typeof message === 'string' ? message.trim() : '';

  if (!Number.isInteger(senderInt) || senderInt <= 0 || !Number.isInteger(receiverInt) || receiverInt <= 0 || !trimmedMessage) {
    return res.status(400).json({ error: "Valid integer senderId, receiverId, and non-empty message are required" });
  }

  if (senderInt === receiverInt) {
    return res.status(400).json({ error: "You cannot send a proposal to yourself" });
  }

  let client;
  let transactionStarted = false;
  try {
    client = await pool.connect();
    await client.query('BEGIN');
    transactionStarted = true;

    // Serialize concurrent proposal operations for this unordered user pair
    const pairMin = Math.min(senderInt, receiverInt);
    const pairMax = Math.max(senderInt, receiverInt);
    await client.query('SELECT pg_advisory_xact_lock($1, $2)', [pairMin, pairMax]);

    // Verify both referenced user IDs exist in PostgreSQL before inserting
    const userCheck = await client.query(
      'SELECT id FROM users WHERE id = ANY($1::int[])',
      [[senderInt, receiverInt]]
    );
    const existingIds = new Set(userCheck.rows.map(r => r.id));

    if (!existingIds.has(senderInt) || !existingIds.has(receiverInt)) {
      await client.query('ROLLBACK');
      transactionStarted = false;
      return res.status(404).json({ error: "Sender or receiver user ID does not exist in users table" });
    }

    // Block duplicate PENDING proposals or new proposals when already ACCEPTED
    const activeCheck = await client.query(
      `SELECT id, sender_id, status
       FROM proposals
       WHERE ((sender_id = $1 AND receiver_id = $2) OR (sender_id = $2 AND receiver_id = $1))
         AND status IN ('PENDING', 'ACCEPTED')
       LIMIT 1`,
      [senderInt, receiverInt]
    );

    if (activeCheck.rows.length > 0) {
      await client.query('ROLLBACK');
      transactionStarted = false;
      const existing = activeCheck.rows[0];
      if (existing.status === 'ACCEPTED') {
        return res.status(409).json({ error: "You already have an active connection with this user" });
      }
      const conflictMsg = existing.sender_id === senderInt
        ? "You already have a pending proposal sent to this user"
        : "This user has already sent you a pending proposal. Accept or reject it in Connections & Chats.";
      return res.status(409).json({ error: conflictMsg });
    }

    const result = await client.query(
      'INSERT INTO proposals (sender_id, receiver_id, message, status) VALUES ($1, $2, $3, $4) RETURNING *',
      [senderInt, receiverInt, trimmedMessage, 'PENDING']
    );

    await client.query('COMMIT');
    transactionStarted = false;
    res.status(201).json({ success: true, message: "Proposal delivered!", proposal: result.rows[0] });
  } catch (err) {
    if (client && transactionStarted) {
      try {
        await client.query('ROLLBACK');
      } catch (rollbackErr) {
        console.error('Rollback failed in POST /api/proposals:', rollbackErr);
      }
    }
    if (err.code === '23505') {
      return res.status(409).json({ error: "A pending proposal already exists between these two users" });
    }
    console.error(err);
    res.status(500).json({ error: "Error sending proposal" });
  } finally {
    if (client) {
      client.release();
    }
  }
});

// GET /api/proposals/:userId: retrieve incoming and outgoing proposals for a user.
app.get('/api/proposals/:userId', requireAuth, async (req, res) => {
  const userId = Number(req.params.userId);
  if (userId !== req.user.id) return res.status(403).json({ error: 'You can only view your own proposals.' });

  try {
    const incomingResult = await pool.query(
      `SELECT p.id,
              p.sender_id,
              p.receiver_id,
              COALESCE(s.name, 'Unknown User') AS sender_name,
              s.category AS sender_category,
              p.message,
              p.status,
              p.created_at
       FROM proposals p
       LEFT JOIN users s ON p.sender_id = s.id
       WHERE p.receiver_id = $1
       ORDER BY
         CASE WHEN p.status = 'PENDING' THEN 0 ELSE 1 END,
         p.created_at DESC,
         p.id DESC`,
      [userId]
    );

    const outgoingResult = await pool.query(
      `SELECT p.id,
              p.sender_id,
              p.receiver_id,
              COALESCE(r.name, 'Unknown User') AS receiver_name,
              r.category AS receiver_category,
              p.message,
              p.status,
              p.created_at
       FROM proposals p
       LEFT JOIN users r ON p.receiver_id = r.id
       WHERE p.sender_id = $1
       ORDER BY p.created_at DESC, p.id DESC`,
      [userId]
    );

    res.json({
      incoming: incomingResult.rows.map(row => ({
        id: row.id,
        senderId: row.sender_id,
        receiverId: row.receiver_id,
        senderName: row.sender_name,
        senderCategory: row.sender_category || 'Tech',
        message: row.message,
        status: row.status,
        createdAt: row.created_at
      })),
      outgoing: outgoingResult.rows.map(row => ({
        id: row.id,
        senderId: row.sender_id,
        receiverId: row.receiver_id,
        receiverName: row.receiver_name,
        receiverCategory: row.receiver_category || 'Tech',
        message: row.message,
        status: row.status,
        createdAt: row.created_at
      }))
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Error fetching proposals" });
  }
});

// PATCH /api/proposals/:proposalId/accept: verify receiver & PENDING status, then accept in PostgreSQL.
app.patch('/api/proposals/:proposalId/accept', requireAuth, async (req, res) => {
  const proposalId = Number(req.params.proposalId);
  const receiverUserId = Number(req.user.id);

  if (!Number.isInteger(proposalId) || proposalId <= 0) {
    return res.status(400).json({ error: "Valid integer proposalId is required" });
  }
  let client;
  let transactionStarted = false;
  try {
    client = await pool.connect();
    await client.query('BEGIN');
    transactionStarted = true;

    // Step 1: Read without row lock to obtain sender_id and receiver_id
    const initial = await client.query(
      'SELECT id, sender_id, receiver_id FROM proposals WHERE id = $1',
      [proposalId]
    );

    if (initial.rows.length === 0) {
      await client.query('ROLLBACK');
      transactionStarted = false;
      return res.status(404).json({ error: "Proposal not found" });
    }

    // Step 2: Acquire pair-level advisory lock BEFORE acquiring any FOR UPDATE row locks
    const pairMin = Math.min(initial.rows[0].sender_id, initial.rows[0].receiver_id);
    const pairMax = Math.max(initial.rows[0].sender_id, initial.rows[0].receiver_id);
    await client.query('SELECT pg_advisory_xact_lock($1, $2)', [pairMin, pairMax]);

    // Step 3: Re-read target proposal with FOR UPDATE under the pair lock
    const lockedRes = await client.query(
      'SELECT id, sender_id, receiver_id, message, status, created_at FROM proposals WHERE id = $1 FOR UPDATE',
      [proposalId]
    );

    if (lockedRes.rows.length === 0) {
      await client.query('ROLLBACK');
      transactionStarted = false;
      return res.status(404).json({ error: "Proposal not found" });
    }

    const proposal = lockedRes.rows[0];

    // Step 4: Authorization and status checks
    if (proposal.receiver_id !== receiverUserId) {
      await client.query('ROLLBACK');
      transactionStarted = false;
      return res.status(403).json({ error: "Unauthorized: only the intended receiver can accept this proposal" });
    }

    if (proposal.status !== 'PENDING') {
      await client.query('ROLLBACK');
      transactionStarted = false;
      return res.status(400).json({ error: `Cannot accept proposal with status ${proposal.status}` });
    }

    // Step 5: Check if an ACCEPTED connection already exists between this unordered pair
    const existingConnection = await client.query(
      `SELECT id FROM proposals
       WHERE ((sender_id = $1 AND receiver_id = $2) OR (sender_id = $2 AND receiver_id = $1))
         AND status = 'ACCEPTED'
       LIMIT 1`,
      [proposal.sender_id, proposal.receiver_id]
    );

    let resultProposal;
    let alreadyConnected = false;

    if (existingConnection.rows.length > 0) {
      alreadyConnected = true;
      const closedTarget = await client.query(
        `UPDATE proposals
         SET status = 'REJECTED'
         WHERE id = $1 AND receiver_id = $2 AND status = 'PENDING'
         RETURNING *`,
        [proposalId, receiverUserId]
      );
      resultProposal = closedTarget.rows[0];
    } else {
      const updated = await client.query(
        `UPDATE proposals
         SET status = 'ACCEPTED'
         WHERE id = $1 AND receiver_id = $2 AND status = 'PENDING'
         RETURNING *`,
        [proposalId, receiverUserId]
      );
      resultProposal = updated.rows[0];
    }

    // Step 6: Close all other PENDING proposals between the same unordered pair
    await client.query(
      `UPDATE proposals
       SET status = 'REJECTED'
       WHERE id <> $1
         AND ((sender_id = $2 AND receiver_id = $3) OR (sender_id = $3 AND receiver_id = $2))
         AND status = 'PENDING'`,
      [proposalId, proposal.sender_id, proposal.receiver_id]
    );

    await client.query('COMMIT');
    transactionStarted = false;

    if (alreadyConnected) {
      return res.json({
        success: true,
        alreadyConnected: true,
        message: "An active connection already exists between these users; this duplicate proposal was closed.",
        proposal: resultProposal
      });
    }

    res.json({
      success: true,
      message: "Proposal accepted! Connection established.",
      proposal: resultProposal
    });
  } catch (err) {
    if (client && transactionStarted) {
      try {
        await client.query('ROLLBACK');
      } catch (rollbackErr) {
        console.error('Rollback failed in PATCH /api/proposals/:proposalId/accept:', rollbackErr);
      }
    }
    console.error(err);
    res.status(500).json({ error: "Error accepting proposal" });
  } finally {
    if (client) {
      client.release();
    }
  }
});

// PATCH /api/proposals/:proposalId/reject: verify receiver & PENDING status, then reject in PostgreSQL.
app.patch('/api/proposals/:proposalId/reject', requireAuth, async (req, res) => {
  const proposalId = Number(req.params.proposalId);
  const receiverUserId = Number(req.user.id);

  if (!Number.isInteger(proposalId) || proposalId <= 0) {
    return res.status(400).json({ error: "Valid integer proposalId is required" });
  }
  let client;
  let transactionStarted = false;
  try {
    client = await pool.connect();
    await client.query('BEGIN');
    transactionStarted = true;

    // Step 1: Read without row lock to obtain sender_id and receiver_id
    const initial = await client.query(
      'SELECT id, sender_id, receiver_id FROM proposals WHERE id = $1',
      [proposalId]
    );

    if (initial.rows.length === 0) {
      await client.query('ROLLBACK');
      transactionStarted = false;
      return res.status(404).json({ error: "Proposal not found" });
    }

    // Step 2: Acquire pair-level advisory lock BEFORE acquiring any FOR UPDATE row locks
    const pairMin = Math.min(initial.rows[0].sender_id, initial.rows[0].receiver_id);
    const pairMax = Math.max(initial.rows[0].sender_id, initial.rows[0].receiver_id);
    await client.query('SELECT pg_advisory_xact_lock($1, $2)', [pairMin, pairMax]);

    // Step 3: Re-read target proposal with FOR UPDATE under the pair lock
    const lockedRes = await client.query(
      'SELECT id, sender_id, receiver_id, message, status, created_at FROM proposals WHERE id = $1 FOR UPDATE',
      [proposalId]
    );

    if (lockedRes.rows.length === 0) {
      await client.query('ROLLBACK');
      transactionStarted = false;
      return res.status(404).json({ error: "Proposal not found" });
    }

    const proposal = lockedRes.rows[0];

    // Step 4: Authorization and status checks
    if (proposal.receiver_id !== receiverUserId) {
      await client.query('ROLLBACK');
      transactionStarted = false;
      return res.status(403).json({ error: "Unauthorized: only the intended receiver can reject this proposal" });
    }

    if (proposal.status !== 'PENDING') {
      await client.query('ROLLBACK');
      transactionStarted = false;
      return res.status(400).json({ error: `Cannot reject proposal with status ${proposal.status}` });
    }

    // Step 5: Reject target proposal
    const updated = await client.query(
      `UPDATE proposals
       SET status = 'REJECTED'
       WHERE id = $1 AND receiver_id = $2 AND status = 'PENDING'
       RETURNING *`,
      [proposalId, receiverUserId]
    );

    // Step 6: Close all other PENDING proposals between the same unordered pair
    await client.query(
      `UPDATE proposals
       SET status = 'REJECTED'
       WHERE id <> $1
         AND ((sender_id = $2 AND receiver_id = $3) OR (sender_id = $3 AND receiver_id = $2))
         AND status = 'PENDING'`,
      [proposalId, proposal.sender_id, proposal.receiver_id]
    );

    await client.query('COMMIT');
    transactionStarted = false;

    res.json({
      success: true,
      message: "Proposal rejected.",
      proposal: updated.rows[0]
    });
  } catch (err) {
    if (client && transactionStarted) {
      try {
        await client.query('ROLLBACK');
      } catch (rollbackErr) {
        console.error('Rollback failed in PATCH /api/proposals/:proposalId/reject:', rollbackErr);
      }
    }
    console.error(err);
    res.status(500).json({ error: "Error rejecting proposal" });
  } finally {
    if (client) {
      client.release();
    }
  }
});

// GET /api/connections/:userId: return unique peers connected via ACCEPTED proposals.
app.get('/api/connections/:userId', requireAuth, async (req, res) => {
  const userId = Number(req.params.userId);
  if (userId !== req.user.id) return res.status(403).json({ error: 'You can only view your own connections.' });

  try {
    const { rows } = await pool.query(
      `SELECT DISTINCT u.id,
              u.name,
              u.bio,
              u.skills_offered,
              u.skills_wanted,
              u.category
       FROM users u
       INNER JOIN proposals p
         ON (
           (p.sender_id = $1 AND p.receiver_id = u.id)
           OR
           (p.receiver_id = $1 AND p.sender_id = u.id)
         )
       WHERE p.status = 'ACCEPTED'
         AND u.id <> $1
       ORDER BY u.name ASC`,
      [userId]
    );

    res.json(rows.map(user => ({
      id: user.id,
      name: user.name,
      bio: user.bio,
      skillsOffered: user.skills_offered || [],
      skillsWanted: user.skills_wanted || [],
      category: user.category || 'Tech'
    })));
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Error fetching active connections" });
  }
});

// GET /api/requests: retrieve community swap requests joined with author names.
app.get('/api/requests', async (req, res) => {
  try {
    const { rows } = await pool.query(
      `SELECT cr.id,
              cr.user_id,
              COALESCE(u.name, 'Community Member') AS author_name,
              u.category,
              cr.title,
              cr.description,
              cr.skills_offered,
              cr.skills_wanted,
              cr.created_at
       FROM community_requests cr
       LEFT JOIN users u ON cr.user_id = u.id
       ORDER BY cr.created_at DESC, cr.id DESC`
    );

    res.json(rows.map(r => ({
      id: r.id,
      userId: r.user_id,
      authorName: r.author_name,
      category: r.category || 'Tech',
      title: r.title,
      description: r.description,
      skillsOffered: r.skills_offered,
      skillsWanted: r.skills_wanted,
      createdAt: r.created_at
    })));
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Error fetching community requests" });
  }
});

// POST /api/requests: create a new request in the community_requests table.
app.post('/api/requests', requireAuth, async (req, res) => {
  const { title, description, skillsOffered, skillsWanted } = req.body;
  const trimmedTitle = typeof title === 'string' ? title.trim() : '';
  const trimmedDescription = typeof description === 'string' ? description.trim() : '';

  if (!trimmedTitle || !trimmedDescription || !Array.isArray(skillsOffered) || !Array.isArray(skillsWanted)) {
    return res.status(400).json({ error: "Non-empty title, description, skillsOffered, and skillsWanted are required" });
  }

  try {
    const validUserId = req.user.id;

    const result = await pool.query(
      `INSERT INTO community_requests (user_id, title, description, skills_offered, skills_wanted)
       VALUES ($1, $2, $3, $4, $5)
       RETURNING *`,
      [validUserId, trimmedTitle, trimmedDescription, skillsOffered, skillsWanted]
    );

    res.status(201).json({
      success: true,
      message: "Community request created",
      request: result.rows[0]
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Error creating community request" });
  }
});

// ==========================================
// SKILLSWAP MESSAGING API (AUTHENTICATED)
// ==========================================

// Send a message between accepted connections
app.post('/api/messages', requireAuth, async (req, res) => {
  try {
    const senderId = Number(req.user.id);
    const receiverId = Number(req.body.receiverId);
    const messageText = typeof req.body.messageText === 'string' ? req.body.messageText.trim() : '';

    if (!Number.isInteger(senderId) || senderId <= 0 ||
        !Number.isInteger(receiverId) || receiverId <= 0 ||
        senderId === receiverId || !messageText || messageText.length > 4000) {
      return res.status(400).json({ error: 'Invalid message details. Messages must be 1–4000 characters.' });
    }

    const result = await pool.query(
      `INSERT INTO messages (sender_id, receiver_id, message_text)
       SELECT $1, $2, $3
       WHERE EXISTS (
         SELECT 1 FROM proposals
         WHERE status = 'ACCEPTED'
           AND ((sender_id = $1 AND receiver_id = $2) OR (sender_id = $2 AND receiver_id = $1))
       )
       RETURNING id, sender_id AS "senderId", receiver_id AS "receiverId",
                 message_text AS "messageText", created_at AS "createdAt", is_read AS "isRead"`,
      [senderId, receiverId, messageText]
    );

    if (result.rows.length === 0) {
      return res.status(403).json({ error: 'Messaging is available only between accepted connections.' });
    }
    res.status(201).json({ message: result.rows[0] });
  } catch (error) {
    console.error('Send message error:', error);
    res.status(500).json({ error: 'Failed to send message' });
  }
});

// Retrieve messages between two accepted connections
app.get('/api/messages/:userId/:otherUserId', requireAuth, async (req, res) => {
  try {
    const userId = Number(req.params.userId);
    const otherUserId = Number(req.params.otherUserId);

    if (userId !== Number(req.user.id)) {
      return res.status(403).json({ error: 'You can only view your own conversations.' });
    }
    if (!Number.isInteger(otherUserId) || otherUserId <= 0 || userId === otherUserId) {
      return res.status(400).json({ error: 'Invalid conversation user ID.' });
    }

    const result = await pool.query(
      `SELECT id, sender_id AS "senderId", receiver_id AS "receiverId",
              message_text AS "messageText", created_at AS "createdAt", is_read AS "isRead"
       FROM messages
       WHERE ((sender_id = $1 AND receiver_id = $2)
          OR (sender_id = $2 AND receiver_id = $1))
         AND EXISTS (
           SELECT 1 FROM proposals
           WHERE status = 'ACCEPTED'
             AND ((sender_id = $1 AND receiver_id = $2) OR (sender_id = $2 AND receiver_id = $1))
         )
       ORDER BY created_at ASC, id ASC`,
      [userId, otherUserId]
    );

    // Mark incoming unread messages in this conversation as read
    await pool.query(
      `UPDATE messages
       SET is_read = TRUE
       WHERE sender_id = $1 AND receiver_id = $2 AND is_read = FALSE`,
      [otherUserId, userId]
    );

    res.json({ messages: result.rows });
  } catch (error) {
    console.error('Retrieve messages error:', error);
    res.status(500).json({ error: 'Failed to retrieve messages' });
  }
});

app.listen(PORT, () => {
  console.log(`Server running on http://localhost:${PORT}`);
});