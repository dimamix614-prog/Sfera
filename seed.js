// Adds sample videos from random authors to the app. Safe to run more than once.
// Usage (from the folder with server.js):  node seed.js
// Stop the server first, run this, then start the server again.
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const DIR = __dirname;
const DATA_FILE = path.join(DIR, 'data.json');
const UPLOADS = path.join(DIR, 'uploads');
const SRC = path.join(DIR, 'seed-videos');

fs.mkdirSync(UPLOADS, { recursive: true });
const db = fs.existsSync(DATA_FILE)
  ? JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'))
  : { users: [], videos: [], likes: [], saves: [], comments: [], follows: [], notifications: [], sessions: [] };
for (const k of ['users', 'videos', 'likes', 'saves', 'comments', 'follows', 'notifications', 'sessions']) db[k] = db[k] || [];

const newId = () => crypto.randomBytes(9).toString('hex');

// Two random authors. Their passwords are random and unknown, so nobody can log in as them.
const AUTHORS = [
  { username: 'lunar.fox_23', displayName: 'Lunar Fox', bio: 'Случайный автор' },
  { username: 'quiet_river', displayName: 'Quiet River', bio: 'Случайный автор' },
];

const SAMPLES = [
  { file: '1000092011.mp4', author: 0, caption: 'Короткое видео #тест #black' },
  { file: '1000092010.mp4', author: 1, caption: 'Ещё одно видео #тест #новое' },
];

function ensureUser(a) {
  let u = db.users.find((x) => x.username === a.username);
  if (u) return u;
  const salt = crypto.randomBytes(16).toString('hex');
  const secret = crypto.randomBytes(24).toString('hex');
  u = {
    id: newId(),
    username: a.username,
    email: a.username + '@seed.invalid',
    salt,
    passHash: crypto.scryptSync(secret, salt, 64).toString('hex'),
    displayName: a.displayName,
    bio: a.bio,
    createdAt: Date.now(),
  };
  db.users.push(u);
  return u;
}

let added = 0;
for (const s of SAMPLES) {
  const src = path.join(SRC, s.file);
  if (!fs.existsSync(src)) { console.log('Файл не найден, пропускаю:', s.file); continue; }
  const author = ensureUser(AUTHORS[s.author]);
  // Skip if this sample was already added (matched by the original file name)
  if (db.videos.some((v) => v.seedFrom === s.file)) { console.log('Уже добавлено:', s.file); continue; }

  const ext = path.extname(s.file).toLowerCase();
  const file = newId() + ext;
  fs.copyFileSync(src, path.join(UPLOADS, file));
  db.videos.push({
    id: newId(),
    userId: author.id,
    caption: s.caption,
    file,
    views: 0,
    createdAt: Date.now() - (SAMPLES.length - added) * 60000,
    seedFrom: s.file,
  });
  added++;
  console.log('Добавлено:', s.file, '→ автор @' + author.username);
}

const tmp = DATA_FILE + '.tmp';
fs.writeFileSync(tmp, JSON.stringify(db));
fs.renameSync(tmp, DATA_FILE);
console.log(added ? 'Готово. Запустите server.js и обновите страницу.' : 'Новых видео не добавлено.');
