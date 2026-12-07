// TikTok Black — single-file server. Node.js 18+, no npm packages required.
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
const MAX_NOTIFS = 300;
const VIDEO_TYPES = { 'video/mp4': '.mp4', 'video/webm': '.webm', 'video/quicktime': '.mov' };
const MEDIA_TYPES = { '.mp4': 'video/mp4', '.webm': 'video/webm', '.mov': 'video/quicktime' };

fs.mkdirSync(UPLOADS, { recursive: true });

const EMPTY = { users: [], videos: [], likes: [], saves: [], comments: [], follows: [], notifications: [], sessions: [] };
const db = fs.existsSync(DATA_FILE) ? { ...EMPTY, ...JSON.parse(fs.readFileSync(DATA_FILE, 'utf8')) } : { ...EMPTY };

function save() {
  const tmp = DATA_FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(db));
  fs.renameSync(tmp, DATA_FILE);
}

// ---------- helpers ----------
const newId = () => crypto.randomBytes(9).toString('hex');
const hashPassword = (pw, salt) => crypto.scryptSync(pw, salt, 64).toString('hex');
const send = (res, code, body) => {
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8' });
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

const userOf = (id) => db.users.find((u) => u.id === id);
const pub = (u) => ({ id: u.id, username: u.username, displayName: u.displayName, bio: u.bio, privateAccount: !!u.privateAccount });
const tagsOf = (caption) => [...new Set((caption.match(/#[\p{L}\p{N}_]+/gu) || []).map((t) => t.slice(1).toLowerCase()))];

function videoView(v, me) {
  const author = userOf(v.userId);
  return {
    id: v.id,
    caption: v.caption,
    tags: tagsOf(v.caption),
    url: '/media/' + v.file,
    views: v.views || 0,
    createdAt: v.createdAt,
    author: author ? pub(author) : null,
    likeCount: db.likes.filter((l) => l.videoId === v.id).length,
    commentCount: db.comments.filter((c) => c.videoId === v.id).length,
    liked: !!me && db.likes.some((l) => l.videoId === v.id && l.userId === me.id),
    saved: !!me && db.saves.some((s) => s.videoId === v.id && s.userId === me.id),
    following: !!me && !!author && db.follows.some((f) => f.followerId === me.id && f.followingId === author.id),
    mine: !!me && !!author && author.id === me.id,
  };
}

function notify(userId, type, actor, videoId) {
  if (userId === actor.id) return;
  db.notifications.push({ id: newId(), userId, type, actorId: actor.id, videoId: videoId || null, createdAt: Date.now(), read: false });
  const mine = db.notifications.filter((n) => n.userId === userId);
  if (mine.length > MAX_NOTIFS) {
    const drop = new Set(mine.slice(0, mine.length - MAX_NOTIFS).map((n) => n.id));
    db.notifications = db.notifications.filter((n) => !drop.has(n.id));
  }
}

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
  let mm;

  // ----- auth -----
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
    return send(res, 201, { token, user: pub(user) });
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
    return send(res, 200, { token, user: pub(user) });
  }

  if (p === '/api/logout' && m === 'POST') {
    const t = (req.headers.authorization || '').slice(7);
    db.sessions = db.sessions.filter((s) => s.token !== t);
    save();
    return send(res, 200, { ok: true });
  }

  // ----- own account -----
  if (p === '/api/me' && m === 'GET') {
    if (!me) return fail(res, 401, 'Требуется вход');
    return send(res, 200, { user: pub(me) });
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
    return send(res, 200, { user: pub(me) });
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

  // ----- feed, search, hashtags -----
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

  if (p === '/api/search' && m === 'GET') {
    const raw = (url.searchParams.get('q') || '').trim().toLowerCase();
    const q = raw.replace(/^[@#]/, '');
    if (!q) return send(res, 200, { users: [], videos: [], tags: [] });
    const users = db.users.filter((u) => u.username.includes(q) || u.displayName.toLowerCase().includes(q)).slice(0, 20).map(pub);
    const videos = db.videos
      .filter((v) => v.caption.toLowerCase().includes(q))
      .sort((a, b) => b.createdAt - a.createdAt).slice(0, 30).map((v) => videoView(v, me));
    return send(res, 200, { users, videos, tags: topTags(q) });
  }

  if (p === '/api/tags/popular' && m === 'GET') {
    return send(res, 200, { tags: topTags('') });
  }

  if ((mm = /^\/api\/tags\/([^/]+)$/.exec(p)) && m === 'GET') {
    const tag = decodeURIComponent(mm[1]).toLowerCase().replace(/^#/, '');
    const videos = db.videos
      .filter((v) => tagsOf(v.caption).includes(tag))
      .sort((a, b) => b.createdAt - a.createdAt).slice(0, 60).map((v) => videoView(v, me));
    return send(res, 200, { tag, count: videos.length, videos });
  }

  // ----- videos -----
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
    const video = { id: newId(), userId: me.id, caption: caption.slice(0, 300), file, views: 0, createdAt: Date.now() };
    db.videos.push(video);
    save();
    return send(res, 201, { video: videoView(video, me) });
  }

  if ((mm = /^\/api\/videos\/([^/]+)$/.exec(p))) {
    const v = db.videos.find((x) => x.id === mm[1]);
    if (!v) return fail(res, 404, 'Видео не найдено');
    if (m === 'GET') return send(res, 200, { video: videoView(v, me) });
    if (m === 'DELETE') {
      if (!me) return fail(res, 401, 'Требуется вход');
      if (v.userId !== me.id) return fail(res, 403, 'Нельзя удалить чужое видео');
      db.videos = db.videos.filter((x) => x.id !== v.id);
      db.likes = db.likes.filter((l) => l.videoId !== v.id);
      db.saves = db.saves.filter((s) => s.videoId !== v.id);
      db.comments = db.comments.filter((c) => c.videoId !== v.id);
      db.notifications = db.notifications.filter((n) => n.videoId !== v.id);
      fs.unlink(path.join(UPLOADS, path.basename(v.file)), () => {});
      save();
      return send(res, 200, { ok: true });
    }
  }

  if ((mm = /^\/api\/videos\/([^/]+)\/view$/.exec(p)) && m === 'POST') {
    const v = db.videos.find((x) => x.id === mm[1]);
    if (!v) return fail(res, 404, 'Видео не найдено');
    v.views = (v.views || 0) + 1;
    save();
    return send(res, 200, { views: v.views });
  }

  if ((mm = /^\/api\/videos\/([^/]+)\/like$/.exec(p)) && m === 'POST') {
    if (!me) return fail(res, 401, 'Требуется вход');
    const v = db.videos.find((x) => x.id === mm[1]);
    if (!v) return fail(res, 404, 'Видео не найдено');
    const i = db.likes.findIndex((l) => l.videoId === v.id && l.userId === me.id);
    if (i >= 0) db.likes.splice(i, 1);
    else { db.likes.push({ videoId: v.id, userId: me.id }); notify(v.userId, 'like', me, v.id); }
    save();
    return send(res, 200, { liked: i < 0, likeCount: db.likes.filter((l) => l.videoId === v.id).length });
  }

  if ((mm = /^\/api\/videos\/([^/]+)\/save$/.exec(p)) && m === 'POST') {
    if (!me) return fail(res, 401, 'Требуется вход');
    const v = db.videos.find((x) => x.id === mm[1]);
    if (!v) return fail(res, 404, 'Видео не найдено');
    const i = db.saves.findIndex((s) => s.videoId === v.id && s.userId === me.id);
    if (i >= 0) db.saves.splice(i, 1); else db.saves.push({ videoId: v.id, userId: me.id });
    save();
    return send(res, 200, { saved: i < 0 });
  }

  if ((mm = /^\/api\/videos\/([^/]+)\/comments$/.exec(p))) {
    const v = db.videos.find((x) => x.id === mm[1]);
    if (!v) return fail(res, 404, 'Видео не найдено');
    if (m === 'GET') {
      const comments = db.comments
        .filter((c) => c.videoId === v.id)
        .sort((a, b) => b.createdAt - a.createdAt)
        .slice(0, 200)
        .map((c) => commentView(c, me, v));
      return send(res, 200, { comments });
    }
    if (m === 'POST') {
      if (!me) return fail(res, 401, 'Требуется вход');
      const b = await readJson(req);
      const text = String(b.text || '').trim();
      if (!text || text.length > 500) return fail(res, 400, 'Комментарий: от 1 до 500 символов');
      const c = { id: newId(), videoId: v.id, userId: me.id, text, createdAt: Date.now() };
      db.comments.push(c);
      notify(v.userId, 'comment', me, v.id);
      save();
      return send(res, 201, { comment: commentView(c, me, v) });
    }
  }

  if ((mm = /^\/api\/comments\/([^/]+)$/.exec(p)) && m === 'DELETE') {
    if (!me) return fail(res, 401, 'Требуется вход');
    const c = db.comments.find((x) => x.id === mm[1]);
    if (!c) return fail(res, 404, 'Комментарий не найден');
    const v = db.videos.find((x) => x.id === c.videoId);
    if (c.userId !== me.id && !(v && v.userId === me.id)) return fail(res, 403, 'Нельзя удалить этот комментарий');
    db.comments = db.comments.filter((x) => x.id !== c.id);
    save();
    return send(res, 200, { ok: true });
  }

  // ----- users -----
  if ((mm = /^\/api\/users\/([^/]+)\/follow$/.exec(p)) && m === 'POST') {
    if (!me) return fail(res, 401, 'Требуется вход');
    const target = userOf(mm[1]);
    if (!target) return fail(res, 404, 'Пользователь не найден');
    if (target.id === me.id) return fail(res, 400, 'Нельзя подписаться на себя');
    const i = db.follows.findIndex((f) => f.followerId === me.id && f.followingId === target.id);
    if (i >= 0) db.follows.splice(i, 1);
    else { db.follows.push({ followerId: me.id, followingId: target.id }); notify(target.id, 'follow', me, null); }
    save();
    return send(res, 200, { following: i < 0 });
  }

  if ((mm = /^\/api\/users\/([^/]+)$/.exec(p)) && m === 'GET') {
    const u = db.users.find((x) => x.username === decodeURIComponent(mm[1]).toLowerCase());
    if (!u) return fail(res, 404, 'Пользователь не найден');
    const isMe = !!me && me.id === u.id;
    const tab = url.searchParams.get('tab') || 'videos';
    const newest = (arr) => arr.filter(Boolean).sort((a, b) => b.createdAt - a.createdAt);
    const mine = db.videos.filter((v) => v.userId === u.id);
    let list;
    if (tab === 'liked' && isMe) list = newest(db.likes.filter((l) => l.userId === u.id).map((l) => db.videos.find((v) => v.id === l.videoId)));
    else if (tab === 'saved' && isMe) list = newest(db.saves.filter((s) => s.userId === u.id).map((s) => db.videos.find((v) => v.id === s.videoId)));
    else list = newest(mine);
    return send(res, 200, {
      user: pub(u),
      isMe,
      tab: list === undefined ? 'videos' : (isMe && (tab === 'liked' || tab === 'saved') ? tab : 'videos'),
      following: !!me && db.follows.some((f) => f.followerId === me.id && f.followingId === u.id),
      stats: {
        videos: mine.length,
        followers: db.follows.filter((f) => f.followingId === u.id).length,
        following: db.follows.filter((f) => f.followerId === u.id).length,
        likes: mine.reduce((s, v) => s + db.likes.filter((l) => l.videoId === v.id).length, 0),
      },
      videos: list.map((v) => videoView(v, me)),
    });
  }

  // ----- notifications -----
  if (p === '/api/notifications' && m === 'GET') {
    if (!me) return fail(res, 401, 'Требуется вход');
    const items = db.notifications
      .filter((n) => n.userId === me.id)
      .sort((a, b) => b.createdAt - a.createdAt)
      .slice(0, 100)
      .map((n) => {
        const actor = userOf(n.actorId);
        const v = n.videoId ? db.videos.find((x) => x.id === n.videoId) : null;
        return { id: n.id, type: n.type, createdAt: n.createdAt, read: n.read,
          actor: actor ? pub(actor) : null,
          videoId: v ? v.id : null };
      });
    return send(res, 200, { notifications: items, unread: db.notifications.filter((n) => n.userId === me.id && !n.read).length });
  }

  if (p === '/api/notifications/read' && m === 'POST') {
    if (!me) return fail(res, 401, 'Требуется вход');
    db.notifications.forEach((n) => { if (n.userId === me.id) n.read = true; });
    save();
    return send(res, 200, { ok: true });
  }

  return fail(res, 404, 'Маршрут не найден');
}

function commentView(c, me, video) {
  const author = userOf(c.userId);
  return {
    id: c.id,
    text: c.text,
    createdAt: c.createdAt,
    author: author ? pub(author) : { id: '', username: 'unknown', displayName: '', bio: '' },
    canDelete: !!me && (me.id === c.userId || me.id === video.userId),
  };
}

// Most used hashtags, optionally filtered by a prefix
function topTags(prefix) {
  const count = {};
  db.videos.forEach((v) => tagsOf(v.caption).forEach((t) => {
    if (t.includes(prefix)) count[t] = (count[t] || 0) + 1;
  }));
  return Object.entries(count).sort((a, b) => b[1] - a[1]).slice(0, 20).map(([tag, n]) => ({ tag, count: n }));
}

// ---------- HTTP ----------
const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  try {
    if (url.pathname.startsWith('/api/')) return await api(req, res, url);
    if (url.pathname.startsWith('/media/') && req.method === 'GET') return serveMedia(req, res, url.pathname.slice(7));
    if (url.pathname === '/' || url.pathname === '/index.html') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      return res.end(fs.readFileSync(PAGE));
    }
    fail(res, 404, 'Не найдено');
  } catch (err) {
    console.error(err);
    if (!res.headersSent) fail(res, err.status || 500, err.status ? err.message : 'Внутренняя ошибка сервера');
  }
});

server.listen(PORT, () => console.log(`TikTok Black: http://localhost:${PORT}`));
