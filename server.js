const express = require('express');
const mongoose = require('mongoose');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const PORT = process.env.PORT || 3000;
const SECRET = process.env.TOKEN_SECRET;
const UPLOADS = path.join(__dirname, 'uploads');
const MAX_VIDEO = 50 * 1024 * 1024; // 50 MB

if (!SECRET) {
  console.error('Add TOKEN_SECRET to your .env file');
  process.exit(1);
}
fs.mkdirSync(UPLOADS, { recursive: true });

/* ---------- Database models ---------- */
const model = (name, fields, options) =>
  mongoose.model(name, new mongoose.Schema(fields, options));

const User = model('User', {
  username: { type: String, unique: true, required: true },
  name: String,
  salt: String,
  hash: String
});
const Progress = model('Progress',
  { u: String, data: mongoose.Schema.Types.Mixed },
  { minimize: false });
const Workout = model('Workout', {
  id: String, u: String, kind: String, sec: String, day: String,
  date: String, name: String, sub: String, reps: String, time: String, video: String
});
const Video = model('Video', { u: String, itemId: String, url: String, file: String });

/* ---------- Passwords and login tokens ---------- */
const hashPassword = (password, salt) =>
  crypto.scryptSync(password, salt, 64).toString('hex');

const sign = text => crypto.createHmac('sha256', SECRET).update(text).digest('base64url');

function makeToken(u) {
  const body = Buffer.from(JSON.stringify({ u, exp: Date.now() + 7 * 864e5 })).toString('base64url');
  return body + '.' + sign(body);
}

function auth(req, res, next) {
  const [body, sig] = (req.headers.authorization || '').replace('Bearer ', '').split('.');
  if (body && sig && sig === sign(body)) {
    const info = JSON.parse(Buffer.from(body, 'base64url'));
    if (info.exp > Date.now()) {
      req.u = info.u;
      return next();
    }
  }
  res.status(401).json({ error: 'Please log in again.' });
}

const session = user => ({ u: user.username, name: user.name, token: makeToken(user.username) });

/* ---------- App ---------- */
const app = express();

// lets the page work when opened from another port or as a file (local development only)
app.use((req, res, next) => {
  res.set({
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization',
    'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE'
  });
  if (req.method === 'OPTIONS') return res.sendStatus(204);
  next();
});
app.use(express.json({ limit: '1mb' }));
app.use(express.static(path.join(__dirname, 'public')));
app.use('/uploads', express.static(UPLOADS));

app.get('/api/health', (req, res) => {
  res.json({ ok: mongoose.connection.readyState === 1 });
});

/* ---------- Sign up and login ---------- */
app.post('/api/auth/signup', async (req, res) => {
  const username = String(req.body.username || '').trim().toLowerCase();
  const password = String(req.body.password || '');
  const name = String(req.body.name || '').trim();

  if (!username || !name || password.length < 6) {
    return res.status(400).json({ error: 'Enter a name, username and password (6+ characters).' });
  }
  if (await User.findOne({ username })) {
    return res.status(409).json({ error: 'That username is already taken.' });
  }
  const salt = crypto.randomBytes(16).toString('hex');
  const user = await User.create({ username, name, salt, hash: hashPassword(password, salt) });
  res.status(201).json(session(user));
});

app.post('/api/auth/login', async (req, res) => {
  const username = String(req.body.username || '').trim().toLowerCase();
  const user = await User.findOne({ username });
  if (!user || hashPassword(String(req.body.password || ''), user.salt) !== user.hash) {
    return res.status(401).json({ error: 'Wrong username or password.' });
  }
  res.json(session(user));
});

/* ---------- Progress ---------- */
app.get('/api/progress', auth, async (req, res) => {
  const p = await Progress.findOne({ u: req.u });
  res.json({ data: p ? p.data : {} });
});

app.put('/api/progress', auth, async (req, res) => {
  await Progress.updateOne({ u: req.u }, { data: req.body.data || {} }, { upsert: true });
  res.json({ ok: true });
});

/* ---------- Custom workouts and routine items ---------- */
app.get('/api/workouts', auth, async (req, res) => {
  res.json(await Workout.find({ u: req.u }));
});

app.post('/api/workouts', auth, async (req, res) => {
  await Workout.create({ ...req.body, u: req.u });
  res.status(201).json({ ok: true });
});

app.delete('/api/workouts/:id', auth, async (req, res) => {
  await Workout.deleteOne({ u: req.u, id: req.params.id });
  res.json({ ok: true });
});

/* ---------- Tutorial videos ---------- */
function removeFile(video) {
  if (video && video.file) fs.rmSync(path.join(UPLOADS, video.file), { force: true });
}

async function saveVideo(u, itemId, values) {
  const key = { u, itemId };
  removeFile(await Video.findOne(key));
  await Video.updateOne(key, values, { upsert: true });
}

app.get('/api/videos/:id', auth, async (req, res) => {
  const v = await Video.findOne({ u: req.u, itemId: req.params.id });
  if (!v) return res.status(404).json({ error: 'No video' });
  if (v.file) return res.json({ type: 'file', fileUrl: '/uploads/' + v.file });
  res.json({ type: 'url', url: v.url });
});

app.put('/api/videos/:id', auth, async (req, res) => {
  const url = String(req.body.url || '');
  if (!/^https?:\/\//i.test(url)) return res.status(400).json({ error: 'Invalid link.' });
  await saveVideo(req.u, req.params.id, { url, file: '' });
  res.json({ ok: true });
});

app.post('/api/videos/:id/file', auth, async (req, res) => {
  if (Number(req.headers['content-length']) > MAX_VIDEO) {
    return res.status(413).json({ error: 'Video must be 50 MB or smaller.' });
  }
  // Node can read uploaded forms by itself, so no extra package is needed
  const form = await new Response(req, {
    headers: { 'content-type': req.headers['content-type'] }
  }).formData();
  const video = form.get('video');
  const types = { 'video/mp4': '.mp4', 'video/webm': '.webm', 'video/ogg': '.ogv', 'video/quicktime': '.mov' };
  if (!video || !types[video.type]) {
    return res.status(400).json({ error: 'Please upload an MP4, WebM, OGG or MOV video.' });
  }
  const file = crypto.randomUUID() + types[video.type];
  fs.writeFileSync(path.join(UPLOADS, file), Buffer.from(await video.arrayBuffer()));
  await saveVideo(req.u, req.params.id, { file, url: '' });
  res.status(201).json({ ok: true });
});

app.delete('/api/videos/:id', auth, async (req, res) => {
  const key = { u: req.u, itemId: req.params.id };
  removeFile(await Video.findOne(key));
  await Video.deleteOne(key);
  res.json({ ok: true });
});

/* ---------- Start ---------- */
mongoose.connect(process.env.MONGO_URI)
  .then(() => {
    console.log('MongoDB connected');
    app.listen(PORT, () => console.log(`Open http://localhost:${PORT}`));
  })
  .catch(err => console.error('Connection failed:', err.message));
