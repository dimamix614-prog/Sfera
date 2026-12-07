// TikTok Black — single-file server. Requires Node.js 18+. No npm install needed.
// Run: node server.js   then open http://localhost:3000
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = process.env.PORT || 3000;
const DIR = __dirname;
const DATA_FILE = path.join(DIR, 'data.json');
const UPLOADS = path.join(DIR, 'uploads');
const PAGE = path.join(DIR, 'tiktok-black.html');
const MAX_VIDEO = 50 * 1024 * 1024;
const VIDEO_TYPES = { 'video/mp4': '.mp4', 'video/webm': '.webm', 'video/quicktime': '.mov' };
const MEDIA_TYPES = { '.mp4': 'video/mp4', '.webm': 'video/webm', '.mov': 'video/quicktime' };

fs.mkdirSync(UPLOADS, { recursive: true });

// ---------- storage (JSON file, written atomically) ----------
let db = fs.existsSync(DATA_FILE)
  ? JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'))
  : { users: [], videos: [], likes: [], comments: [], follows: [], sessions: [] };

function save() {
  const tmp = DATA_FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(db));
  fs.renameSync(tmp, DATA_FILE);
}

// ---------- helpers ----------
const newId = () => crypto.randomBytes(9).toString('hex');
const hashPassword = (pw, salt) => crypto.scryptSync(pw, salt, 64).toString('hex');
const send = (res, code, body, headers = {}) => {
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', ...headers });
  res.end(body === undefined ? '' : JSON.stringify(body));
};
const fail = (res, code, error) => send(res, code, { error });

function readBody(req, limit) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (c) => {
      size += c.length;
      if (size > limit) { reject(Object.assign(new Error('too large'), { status: 413 })); req.destroy(); return; }
      chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

async function readJson(req) {
  const buf = await readBody(req, 100 * 1024);
  try { return JSON.parse(buf.toString() || '{}'); }
  catch { throw Object.assign(new Error('bad json'), { status: 400 }); }
}

function currentUser(req) {
  const h = req.headers.authorization || '';
  const token = h.startsWith('Bearer ') ? h.slice(7) : null;
  if (!token) return null;
  const s = db.sessions.find((x) => x.token === token);
  return s ? db.users.find((u) => u.id === s.userId) || null : null;
}

const publicUser = (u) => ({ id: u.id, username: u.username, displayName: u.displayName, bio: u.bio, privateAccount: !!u.privateAccount });

function videoView(v, me) {
  const author = db.users.find((u) => u.id === v.userId);
  return {
    id: v.id,
    caption: v.caption,
    url: '/media/' + v.file,
    createdAt: v.createdAt,
    author: author ? publicUser(author) : null,
    likeCount: db.likes.filter((l) => l.videoId === v.id).length,
    commentCount: db.comments.filter((c) => c.videoId === v.id).length,
    liked: !!me && db.likes.some((l) => l.videoId === v.id && l.userId === me.id),
    following: !!me && !!author && db.follows.some((f) => f.followerId === me.id && f.followingId === author.id),
  };
}

// ---------- media (supports Range requests so video can seek) ----------
function serveMedia(req, res, name) {
  const file = path.join(UPLOADS, path.basename(name));
  fs.stat(file, (err, stat) => {
    if (err) return fail(res, 404, 'Файл не найден');
    const type = MEDIA_TYPES[path.extname(file).toLowerCase()] || 'application/octet-stream';
    const range = req.headers.range;
    if (range) {
      const m = /bytes=(\d*)-(\d*)/.exec(range);
      const start = m && m[1] ? parseInt(m[1], 10) : 0;
      const end = m && m[2] ? Math.min(parseInt(m[2], 10), stat.size - 1) : stat.size - 1;
      res.writeHead(206, {
        'Content-Type': type,
        'Content-Length': end - start + 1,
        'Content-Range': `bytes ${start}-${end}/${stat.size}`,
        'Accept-Ranges': 'bytes',
      });
      fs.createReadStream(file, { start, end }).pipe(res);
    } else {
      res.writeHead(200, { 'Content-Type': type, 'Content-Length': stat.size, 'Accept-Ranges': 'bytes' });
      fs.createReadStream(file).pipe(res);
    }
  });
}

// ---------- API ----------
async function api(req, res, url) {
  const me = currentUser(req);
  const p = url.pathname;
  const m = req.method;

  // Auth
  if (p === '/api/register' && m === 'POST') {
    const b = await readJson(req);
    const username = String(b.username || '').trim().toLowerCase();
    const email = String(b.email || '').trim().toLowerCase();
    const password = String(b.password || '');
    if (!/^[a-z0-9_.]{3,24}$/.test(username)) return fail(res, 400, 'Имя: 3–24 символа (a–z, 0–9, _ .)');
    if (!/^\S+@\S+\.\S+$/.test(email)) return fail(res, 400, 'Некорректный email');
    if (password.length < 8) return fail(res, 400, 'Пароль минимум 8 символов');
    if (db.users.some((u) => u.username === username || u.email === email)) return fail(res, 409, 'Такой пользователь уже есть');
    const salt = crypto.randomBytes(16).toString('hex');
    const user = {
      id: newId(), username, email, salt,
      passHash: hashPassword(password, salt),
      displayName: String(b.displayName || username).trim().slice(0, 50) || username,
      bio: '', createdAt: Date.now(),
    };
    db.users.push(user);
    const token = crypto.randomBytes(32).toString('hex');
    db.sessions.push({ token, userId: user.id, createdAt: Date.now() });
    save();
    return send(res, 201, { token, user: publicUser(user) });
  }

  if (p === '/api/login' && m === 'POST') {
    const b = await readJson(req);
    const login = String(b.login || '').trim().toLowerCase();
    const user = db.users.find((u) => u.username === login || u.email === login);
    if (!user || hashPassword(String(b.password || ''), user.salt) !== user.passHash) {
      return fail(res, 401, 'Неверный логин или пароль');
    }
    const token = crypto.randomBytes(32).toString('hex');
    db.sessions.push({ token, userId: user.id, createdAt: Date.now() });
    save();
    return send(res, 200, { token, user: publicUser(user) });
  }

  if (p === '/api/logout' && m === 'POST') {
    const h = req.headers.authorization || '';
    db.sessions = db.sessions.filter((s) => s.token !== h.slice(7));
    save();
    return send(res, 200, { ok: true });
  }

  if (p === '/api/me' && m === 'GET') {
    if (!me) return fail(res, 401, 'Требуется вход');
    return send(res, 200, { user: publicUser(me) });
  }

  if (p === '/api/me' && m === 'PUT') {
    if (!me) return fail(res, 401, 'Требуется вход');
    const b = await readJson(req);
    if (typeof b.displayName === 'string') {
      const d = b.displayName.trim().slice(0, 50);
      if (!d) return fail(res, 400, 'Имя не может быть пустым');
      me.displayName = d;
    }
    if (typeof b.bio === 'string') me.bio = b.bio.slice(0, 160);
    if (typeof b.privateAccount === 'boolean') me.privateAccount = b.privateAccount;
    if (typeof b.username === 'string') {
      const u = b.username.trim().toLowerCase();
      if (!/^[a-z0-9_.]{3,24}$/.test(u)) return fail(res, 400, 'Имя: 3–24 символа (a–z, 0–9, _ .)');
      if (db.users.some((x) => x.username === u && x.id !== me.id)) return fail(res, 409, 'Имя уже занято');
      me.username = u;
    }
    save();
    return send(res, 200, { user: publicUser(me) });
  }

  if (p === '/api/me/password' && m === 'PUT') {
    if (!me) return fail(res, 401, 'Требуется вход');
    const b = await readJson(req);
    if (hashPassword(String(b.current || ''), me.salt) !== me.passHash) return fail(res, 403, 'Текущий пароль неверен');
    const next = String(b.next || '');
    if (next.length < 8) return fail(res, 400, 'Новый пароль минимум 8 символов');
    me.salt = crypto.randomBytes(16).toString('hex');
    me.passHash = hashPassword(next, me.salt);
    save();
    return send(res, 200, { ok: true });
  }

  // Feed
  if (p === '/api/feed' && m === 'GET') {
    const tab = url.searchParams.get('tab') || 'fy';
    let list = [...db.videos].sort((a, b) => b.createdAt - a.createdAt);
    if (tab === 'follow') {
      if (!me) return send(res, 200, { videos: [] });
      const ids = db.follows.filter((f) => f.followerId === me.id).map((f) => f.followingId);
      list = list.filter((v) => ids.includes(v.userId));
    }
    return send(res, 200, { videos: list.slice(0, 50).map((v) => videoView(v, me)) });
  }

  // Upload: raw video body, caption in X-Caption header (URI-encoded)
  if (p === '/api/videos' && m === 'POST') {
    if (!me) return fail(res, 401, 'Требуется вход');
    const type = (req.headers['content-type'] || '').split(';')[0];
    const ext = VIDEO_TYPES[type];
    if (!ext) return fail(res, 400, 'Формат: mp4, webm или mov');
    let buf;
    try { buf = await readBody(req, MAX_VIDEO); }
    catch (e) { return fail(res, e.status || 400, e.status === 413 ? 'Файл больше 50 МБ' : 'Ошибка загрузки'); }
    const file = newId() + ext;
    fs.writeFileSync(path.join(UPLOADS, file), buf);
    let caption = '';
    try { caption = decodeURIComponent(req.headers['x-caption'] || ''); } catch {}
    const video = { id: newId(), userId: me.id, caption: caption.slice(0, 300), file, createdAt: Date.now() };
    db.videos.push(video);
    save();
    return send(res, 201, { video: videoView(video, me) });
  }

  let mm;
  if ((mm = /^\/api\/videos\/([^/]+)\/like$/.exec(p)) && m === 'POST') {
    if (!me) return fail(res, 401, 'Требуется вход');
    const vid = mm[1];
    if (!db.videos.some((v) => v.id === vid)) return fail(res, 404, 'Видео не найдено');
    const i = db.likes.findIndex((l) => l.videoId === vid && l.userId === me.id);
    if (i >= 0) db.likes.splice(i, 1); else db.likes.push({ videoId: vid, userId: me.id });
    save();
    return send(res, 200, {
      liked: i < 0,
      likeCount: db.likes.filter((l) => l.videoId === vid).length,
    });
  }

  if ((mm = /^\/api\/videos\/([^/]+)\/comments$/.exec(p))) {
    const vid = mm[1];
    if (!db.videos.some((v) => v.id === vid)) return fail(res, 404, 'Видео не найдено');
    if (m === 'GET') {
      const comments = db.comments
        .filter((c) => c.videoId === vid)
        .sort((a, b) => b.createdAt - a.createdAt)
        .slice(0, 200)
        .map((c) => ({ id: c.id, text: c.text, createdAt: c.createdAt, author: publicUser(db.users.find((u) => u.id === c.userId) || { id: '', username: 'unknown', displayName: '', bio: '' }) }));
      return send(res, 200, { comments });
    }
    if (m === 'POST') {
      if (!me) return fail(res, 401, 'Требуется вход');
      const b = await readJson(req);
      const text = String(b.text || '').trim();
      if (!text || text.length > 500) return fail(res, 400, 'Комментарий: от 1 до 500 символов');
      const c = { id: newId(), videoId: vid, userId: me.id, text, createdAt: Date.now() };
      db.comments.push(c);
      save();
      return send(res, 201, { comment: { ...c, author: publicUser(me) } });
    }
  }

  if ((mm = /^\/api\/users\/([^/]+)\/follow$/.exec(p)) && m === 'POST') {
    if (!me) return fail(res, 401, 'Требуется вход');
    const target = db.users.find((u) => u.id === mm[1]);
    if (!target) return fail(res, 404, 'Пользователь не найден');
    if (target.id === me.id) return fail(res, 400, 'Нельзя подписаться на себя');
    const i = db.follows.findIndex((f) => f.followerId === me.id && f.followingId === target.id);
    if (i >= 0) db.follows.splice(i, 1); else db.follows.push({ followerId: me.id, followingId: target.id });
    save();
    return send(res, 200, { following: i < 0 });
  }

  if ((mm = /^\/api\/users\/([^/]+)$/.exec(p)) && m === 'GET') {
    const u = db.users.find((x) => x.username === decodeURIComponent(mm[1]).toLowerCase());
    if (!u) return fail(res, 404, 'Пользователь не найден');
    const videos = db.videos.filter((v) => v.userId === u.id).sort((a, b) => b.createdAt - a.createdAt);
    const totalLikes = videos.reduce((s, v) => s + db.likes.filter((l) => l.videoId === v.id).length, 0);
    return send(res, 200, {
      user: publicUser(u),
      isMe: !!me && me.id === u.id,
      following: !!me && db.follows.some((f) => f.followerId === me.id && f.followingId === u.id),
      stats: {
        videos: videos.length,
        followers: db.follows.filter((f) => f.followingId === u.id).length,
        following: db.follows.filter((f) => f.followerId === u.id).length,
        likes: totalLikes,
      },
      videos: videos.map((v) => videoView(v, me)),
    });
  }

  return fail(res, 404, 'Маршрут не найден');
}

// ---------- HTTP ----------
const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  try {
    if (url.pathname.startsWith('/api/')) return await api(req, res, url);
    if (url.pathname.startsWith('/media/') && req.method === 'GET') return serveMedia(req, res, url.pathname.slice(7));
    const STATIC = {
      '/manifest.json': ['manifest.json', 'application/manifest+json; charset=utf-8'],
      '/sw.js': ['sw.js', 'text/javascript; charset=utf-8'],
      '/icon.svg': ['icon.svg', 'image/svg+xml'],
    };
    if (STATIC[url.pathname]) {
      const [file, type] = STATIC[url.pathname];
      res.writeHead(200, { 'Content-Type': type, 'Cache-Control': 'no-cache' });
      return res.end(fs.readFileSync(path.join(DIR, file)));
    }
    if (url.pathname === '/' || url.pathname === '/index.html') {
      const html = fs.readFileSync(PAGE);
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      return res.end(html);
    }
    fail(res, 404, 'Не найдено');
  } catch (err) {
    console.error(err);
    if (!res.headersSent) fail(res, err.status || 500, err.status ? err.message : 'Внутренняя ошибка сервера');
  }
});

server.listen(PORT, () => console.log(`TikTok Black: http://localhost:${PORT}`));
