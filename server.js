const express = require('express');
const http = require('http');
const helmet = require('helmet');
const session = require('express-session');
const bcrypt = require('bcryptjs');
const { rateLimit } = require('express-rate-limit');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { Server } = require('socket.io');

const app = express();
const server = http.createServer(app);
const io = new Server(server);
app.set('trust proxy', 1);

const PORT = process.env.PORT || 3000;
const oldDataDir = path.join(__dirname, 'migration', 'old-data');
const dataDir = process.env.DATA_DIR || (
  fs.existsSync(oldDataDir) ? oldDataDir : path.join(__dirname, 'data')
);
fs.mkdirSync(dataDir, { recursive: true });

const usersFile = path.join(dataDir, 'users.json');
const messagesFile = path.join(dataDir, 'messages.json');
const secretFile = path.join(dataDir, '.session-secret');

if (!fs.existsSync(usersFile)) {
  fs.writeFileSync(usersFile, '[]', { mode: 0o600 });
}
if (!fs.existsSync(messagesFile)) {
  fs.writeFileSync(messagesFile, JSON.stringify({
    chat: { boys: [], girls: [] },
    challenges: []
  }, null, 2), { mode: 0o600 });
}

const secret = process.env.SESSION_SECRET ||
  (fs.existsSync(secretFile)
    ? fs.readFileSync(secretFile, 'utf8').trim()
    : crypto.randomBytes(32).toString('hex'));

function readJSON(file) {
  return JSON.parse(fs.readFileSync(file, 'utf8'));
}

function saveJSON(file, data) {
  const temp = file + '.tmp';
  fs.writeFileSync(temp, JSON.stringify(data, null, 2), { mode: 0o600 });
  fs.renameSync(temp, file);
}

function readUsers() {
  return readJSON(usersFile);
}

function publicUser(user) {
  return {
    id: user.id,
    username: user.username,
    role: user.role,
    team: user.team,
    status: user.status,
    pendingTeam: user.pendingTeam || null,
    points: Number(user.points || 0)
  };
}

const sessionMiddleware = session({
  name: 'battle.sid',
  secret,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: 'lax',
    secure: process.env.NODE_ENV === 'production',
    maxAge: 24 * 60 * 60 * 1000
  }
});

app.use(helmet({
  contentSecurityPolicy: false
}));
app.use(express.json({ limit: '20kb' }));
app.use(sessionMiddleware);
io.engine.use(sessionMiddleware);

function requireLogin(req, res, next) {
  if (!req.session.user) {
    return res.status(401).json({ error: 'سجل الدخول أولاً' });
  }

  const user = readUsers().find(u => u.id === req.session.user.id);
  if (!user) return res.status(401).json({ error: 'الحساب غير موجود' });

  req.currentUser = user;
  next();
}

function requireAdmin(req, res, next) {
  if (req.currentUser.role !== 'admin') {
    return res.status(403).json({ error: 'صلاحية المدير العام فقط' });
  }
  next();
}

function requireModerator(req, res, next) {
  if (!['admin', 'moderator'].includes(req.currentUser.role)) {
    return res.status(403).json({ error: 'صلاحية المشرف مطلوبة' });
  }
  next();
}

function requireApprovedTeam(req, res, next) {
  if (req.currentUser.role !== 'admin' &&
      (req.currentUser.status !== 'approved' ||
       !['boys', 'girls'].includes(req.currentUser.team))) {
    return res.status(403).json({ error: 'حسابك لم ينضم لفريق بعد' });
  }
  next();
}

app.get('/health', (req, res) => {
  res.json({
    status: 'ok',
    platform: 'BATTLE ARENA PRO V2',
    database: 'legacy-json',
    realtime: true
  });
});

app.get('/api/me', requireLogin, (req, res) => {
  res.json({ user: publicUser(req.currentUser) });
});

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: 'draft-8',
  legacyHeaders: false,
  message: { error: 'محاولات كثيرة. حاول بعد 15 دقيقة.' }
});

const registerLimiter = rateLimit({
  windowMs: 60 * 60 * 1000,
  limit: 5,
  standardHeaders: 'draft-8',
  legacyHeaders: false,
  message: { error: 'طلبات تسجيل كثيرة. حاول لاحقاً.' }
});

app.post('/api/login', loginLimiter, async (req, res) => {
  try {
    const username = String(req.body.username || '').trim();
    const password = String(req.body.password || '');
    const user = readUsers().find(
      u => u.username.toLowerCase() === username.toLowerCase()
    );

    if (!user || !await bcrypt.compare(password, user.passwordHash)) {
      return res.status(401).json({ error: 'بيانات الدخول غير صحيحة' });
    }

    req.session.regenerate(err => {
      if (err) return res.status(500).json({ error: 'تعذر بدء الجلسة' });
      req.session.user = publicUser(user);
      req.session.save(saveErr => {
        if (saveErr) return res.status(500).json({ error: 'تعذر حفظ الجلسة' });
        res.json({ success: true, user: publicUser(user) });
      });
    });
  } catch {
    res.status(500).json({ error: 'حدث خطأ داخلي' });
  }
});

app.post('/api/logout', requireLogin, (req, res) => {
  req.session.destroy(() => {
    res.clearCookie('battle.sid');
    res.json({ success: true });
  });
});

app.get('/api/chat', requireLogin, requireApprovedTeam, (req, res) => {
  const data = readJSON(messagesFile);
  res.json({ messages: data.chat[req.currentUser.team] || [] });
});

app.get('/api/challenges', requireLogin, requireApprovedTeam, (req, res) => {
  const data = readJSON(messagesFile);
  res.json({ challenges: data.challenges || [] });
});


// ===== BATTLE ARENA V2: RESTORED LEGACY FEATURES =====

function getMessages() {
  const data = readJSON(messagesFile);
  if (!data.chat) data.chat = { boys: [], girls: [] };
  if (!data.challenges) data.challenges = [];
  return data;
}

// التسجيل
app.post('/api/register', registerLimiter, async (req, res) => {
  try {
    const username = String(req.body.username || '').trim();
    const password = String(req.body.password || '');
    const team = req.body.team;

    if (!/^[\p{L}\p{N}_]{3,20}$/u.test(username))
      return res.status(400).json({ error: 'اسم المستخدم من 3 إلى 20 حرفًا أو رقمًا' });

    if (password.length < 8 || password.length > 72)
      return res.status(400).json({ error: 'كلمة المرور يجب أن تكون 8 أحرف على الأقل' });

    if (!['boys', 'girls'].includes(team))
      return res.status(400).json({ error: 'اختيار الفريق غير صحيح' });

    const users = readUsers();

    if (users.some(u => u.username.toLowerCase() === username.toLowerCase()))
      return res.status(409).json({ error: 'اسم المستخدم مستخدم بالفعل' });

    const user = {
      id: crypto.randomUUID(),
      username,
      passwordHash: await bcrypt.hash(password, 12),
      role: 'member',
      team: null,
      pendingTeam: team,
      status: 'pending',
      createdAt: new Date().toISOString()
    };

    users.push(user);
    saveJSON(usersFile, users);

    res.status(201).json({
      message: 'تم إنشاء الحساب. طلبك ينتظر موافقة مشرف الفريق.',
      user: publicUser(user)
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'حدث خطأ في التسجيل' });
  }
});

// حسابات الإدارة
app.get('/api/admin/users', requireLogin, requireAdmin, (req, res) => {
  res.json({ users: readUsers().map(publicUser) });
});

// تعيين مشرف
app.post('/api/admin/moderators', requireLogin, requireAdmin, (req, res) => {
  const username = String(req.body.username || '').trim();
  const team = req.body.team;

  if (!['boys', 'girls'].includes(team))
    return res.status(400).json({ error: 'الفريق غير صحيح' });

  const users = readUsers();
  const target = users.find(u =>
    u.username.toLowerCase() === username.toLowerCase()
  );

  if (!target) return res.status(404).json({ error: 'الحساب غير موجود' });
  if (target.status !== 'approved')
    return res.status(400).json({ error: 'الحساب غير معتمد بعد' });

  target.role = 'moderator';
  target.team = team;
  target.pendingTeam = null;
  saveJSON(usersFile, users);

  res.json({ message: 'تم تعيين مشرف الفريق', user: publicUser(target) });
});

// طلبات الانضمام
app.get('/api/moderation/requests', requireLogin, requireModerator, (req, res) => {
  const team = req.currentUser.role === 'admin'
    ? req.query.team
    : req.currentUser.team;

  if (!['boys', 'girls'].includes(team))
    return res.status(400).json({ error: 'حدد فريقًا صحيحًا' });

  if (req.currentUser.role !== 'admin' && team !== req.currentUser.team)
    return res.status(403).json({ error: 'لا يمكنك مراجعة طلبات الفريق الآخر' });

  const requests = readUsers()
    .filter(u => u.status === 'pending' && u.pendingTeam === team)
    .map(u => ({ id: u.id, username: u.username, createdAt: u.createdAt }));

  res.json({ requests });
});

// قبول طلب
app.post('/api/moderation/requests/:id/approve', requireLogin, requireModerator, (req, res) => {
  const users = readUsers();
  const target = users.find(u => u.id === req.params.id);

  if (!target || target.status !== 'pending')
    return res.status(404).json({ error: 'الطلب غير موجود أو تمت مراجعته' });

  if (req.currentUser.role !== 'admin' &&
      target.pendingTeam !== req.currentUser.team)
    return res.status(403).json({ error: 'لا يمكنك قبول طلب الفريق الآخر' });

  target.team = target.pendingTeam;
  target.pendingTeam = null;
  target.status = 'approved';
  saveJSON(usersFile, users);

  res.json({ message: 'تم قبول العضو', user: publicUser(target) });
});

// رفض طلب
app.post('/api/moderation/requests/:id/reject', requireLogin, requireModerator, (req, res) => {
  const users = readUsers();
  const target = users.find(u => u.id === req.params.id);

  if (!target || target.status !== 'pending')
    return res.status(404).json({ error: 'الطلب غير موجود أو تمت مراجعته' });

  if (req.currentUser.role !== 'admin' &&
      target.pendingTeam !== req.currentUser.team)
    return res.status(403).json({ error: 'لا يمكنك رفض طلب الفريق الآخر' });

  target.status = 'rejected';
  target.pendingTeam = null;
  saveJSON(usersFile, users);

  res.json({ message: 'تم رفض الطلب' });
});

// طرد عضو
app.post('/api/moderation/members/:id/kick', requireLogin, requireModerator, (req, res) => {
  const users = readUsers();
  const target = users.find(u => u.id === req.params.id);

  if (!target || target.status !== 'approved')
    return res.status(404).json({ error: 'العضو غير موجود' });

  if (target.role === 'admin' || target.role === 'moderator')
    return res.status(403).json({ error: 'لا يمكن طرد مدير أو مشرف بهذه الصلاحية' });

  if (req.currentUser.role !== 'admin' &&
      target.team !== req.currentUser.team)
    return res.status(403).json({ error: 'يمكنك طرد أعضاء فريقك فقط' });

  target.status = 'kicked';
  target.team = null;
  target.pendingTeam = null;
  saveJSON(usersFile, users);

  res.json({ message: 'تم طرد العضو' });
});

// إرسال رسالة للفريق
app.post('/api/chat', requireLogin, requireApprovedTeam, (req, res) => {
  const text = String(req.body.text || '').trim();

  if (!text || text.length > 500)
    return res.status(400).json({ error: 'الرسالة مطلوبة وبحد أقصى 500 حرف' });

  const team = req.currentUser.role === 'admin'
    ? req.body.team
    : req.currentUser.team;

  if (!['boys', 'girls'].includes(team))
    return res.status(400).json({ error: 'اختر فريقًا صحيحًا' });

  const data = getMessages();
  const message = {
    id: crypto.randomUUID(),
    username: req.currentUser.username,
    text,
    createdAt: new Date().toISOString()
  };

  data.chat[team] = [...(data.chat[team] || []), message].slice(-500);
  saveJSON(messagesFile, data);

  io.to(team).emit('chat:message', message);
  res.status(201).json({ message: 'تم إرسال الرسالة' });
});

// إرسال تحدٍ للفريق المنافس
app.post('/api/challenges', requireLogin, requireApprovedTeam, (req, res) => {
  const text = String(req.body.text || '').trim();

  if (!text || text.length > 500)
    return res.status(400).json({ error: 'اكتب التحدي بحد أقصى 500 حرف' });

  const from = req.currentUser.team;
  if (!['boys', 'girls'].includes(from))
    return res.status(403).json({ error: 'يجب أن تكون عضوًا في فريق' });

  const to = from === 'boys' ? 'girls' : 'boys';
  const data = getMessages();

  const challenge = {
    id: crypto.randomUUID(),
    from, to, text,
    sender: req.currentUser.username,
    createdAt: new Date().toISOString(),
    answer: null,
    answeredBy: null,
    answeredAt: null
  };

  data.challenges.push(challenge);
  data.challenges = data.challenges.slice(-500);
  saveJSON(messagesFile, data);

  io.to(to).emit('challenge:new', challenge);
  res.status(201).json({ message: 'وصل التحدي للفريق المنافس', challenge });
});

// الرد على التحدي
app.post('/api/challenges/:id/answer', requireLogin, requireApprovedTeam, (req, res) => {
  const text = String(req.body.text || '').trim();

  if (!text || text.length > 500)
    return res.status(400).json({ error: 'اكتبوا إجابة بحد أقصى 500 حرف' });

  const data = getMessages();
  const item = data.challenges.find(x => x.id === req.params.id);

  if (!item) return res.status(404).json({ error: 'التحدي غير موجود' });
  if (item.to !== req.currentUser.team)
    return res.status(403).json({ error: 'هذا التحدي ليس لفريقك' });
  if (item.answer)
    return res.status(409).json({ error: 'تم الرد على هذا التحدي بالفعل' });

  item.answer = text;
  item.answeredBy = req.currentUser.username;
  item.answeredAt = new Date().toISOString();
  saveJSON(messagesFile, data);

  io.to(item.from).emit('challenge:answered', item);
  res.json({ message: 'تم إرسال إجابة الفريق' });
});

// ===== END RESTORED FEATURES =====



// ===== BATTLE_SERVER_POINTS_V1 =====

const quizQuestions = [
  ['ما عاصمة مصر؟', ['القاهرة', 'الإسكندرية', 'أسوان'], 0],
  ['كم عدد أيام الأسبوع؟', ['5', '7', '10'], 1],
  ['ما الكوكب الأحمر؟', ['المريخ', 'الزهرة', 'زحل'], 0],
  ['ناتج 9 × 8؟', ['63', '72', '81'], 1],
  ['ما أكبر محيط؟', ['الهندي', 'الأطلسي', 'الهادئ'], 2],
  ['كم ضلعًا للمثلث؟', ['3', '4', '5'], 0],
  ['ما الحيوان المعروف بملك الغابة؟', ['الفيل', 'الأسد', 'الحصان'], 1],
  ['ما لغة بناء صفحات الويب؟', ['HTML', 'Python', 'SQL'], 0],
  ['كم دقيقة في الساعة؟', ['30', '60', '100'], 1],
  ['ما أقرب نجم للأرض؟', ['الشمس', 'سيريوس', 'النجم القطبي'], 0],
  ['ما ناتج 12 + 15؟', ['25', '27', '29'], 1],
  ['أي عضو يضخ الدم؟', ['الرئة', 'القلب', 'الكبد'], 1]
];

app.get('/api/points/me', requireLogin, requireApprovedTeam, (req, res) => {
  res.json({ points: Number(req.currentUser.points || 0) });
});

app.get('/api/leaderboard', requireLogin, requireApprovedTeam, (req, res) => {
  const users = readUsers().filter(u =>
    u.status === 'approved' && ['boys', 'girls'].includes(u.team)
  );

  const teams = {
    boys: users.filter(u => u.team === 'boys').reduce((n, u) => n + Number(u.points || 0), 0),
    girls: users.filter(u => u.team === 'girls').reduce((n, u) => n + Number(u.points || 0), 0)
  };

  const members = users
    .map(u => ({
      username: u.username,
      team: u.team,
      points: Number(u.points || 0)
    }))
    .sort((a, b) => b.points - a.points)
    .slice(0, 20);

  res.json({ teams, members });
});

app.post('/api/quiz/start', requireLogin, requireApprovedTeam, (req, res) => {
  if (!['boys', 'girls'].includes(req.currentUser.team)) {
    return res.status(403).json({ error: 'يجب الانضمام لفريق أولاً' });
  }

  const selected = [...quizQuestions]
    .sort(() => Math.random() - 0.5)
    .slice(0, 5)
    .map((q, i) => ({
      id: crypto.randomUUID(),
      text: q[0],
      options: q[1],
      correct: q[2]
    }));

  req.session.quiz = {
    questions: selected,
    index: 0,
    answered: false
  };

  res.json({
    questions: selected.map(({ id, text, options }) => ({ id, text, options }))
  });
});

app.post('/api/quiz/answer', requireLogin, requireApprovedTeam, (req, res) => {
  const quiz = req.session.quiz;
  if (!quiz || !quiz.questions) {
    return res.status(400).json({ error: 'ابدأ تحديًا جديدًا أولاً' });
  }

  if (quiz.answered) {
    return res.status(409).json({ error: 'تمت الإجابة عن هذا السؤال بالفعل' });
  }

  const question = quiz.questions[quiz.index];
  const questionId = String(req.body.questionId || '');
  const answerIndex = Number(req.body.answerIndex);

  if (!question || question.id !== questionId ||
      !Number.isInteger(answerIndex) ||
      answerIndex < 0 || answerIndex >= question.options.length) {
    return res.status(400).json({ error: 'بيانات الإجابة غير صحيحة' });
  }

  quiz.answered = true;
  const correct = answerIndex === question.correct;
  let awarded = 0;

  if (correct) {
    const users = readUsers();
    const user = users.find(u => u.id === req.currentUser.id);

    if (!user || user.status !== 'approved' || user.team !== req.currentUser.team) {
      return res.status(403).json({ error: 'الحساب غير مؤهل للحصول على النقاط' });
    }

    user.points = Number(user.points || 0) + 10;
    awarded = 10;
    saveJSON(usersFile, users);
  }

  quiz.index += 1;
  const finished = quiz.index >= quiz.questions.length;

  res.json({
    correct,
    points: awarded,
    totalPoints: Number(readUsers().find(u => u.id === req.currentUser.id)?.points || 0),
    finished
  });
});

// ===== END BATTLE_SERVER_POINTS_V1 =====


app.use(express.static(path.join(__dirname, 'public')));

io.on('connection', socket => {
  const userId = socket.request.session?.user?.id;
  const user = readUsers().find(u => u.id === userId);

  if (!user || user.status !== 'approved' ||
      !['boys', 'girls'].includes(user.team)) {
    return socket.disconnect(true);
  }

  socket.join(user.team);
});

async function bootstrapAdmin() {
  const username = String(process.env.ADMIN_USERNAME || '').trim();
  const password = String(process.env.ADMIN_PASSWORD || '');

  if (!username || password.length < 12) {
    console.log('Admin bootstrap skipped: set ADMIN_USERNAME and ADMIN_PASSWORD');
    return;
  }

  if (!/^[A-Za-z0-9_]{3,20}$/.test(username)) {
    throw new Error('Invalid ADMIN_USERNAME');
  }

  const users = readUsers();

  if (users.some(u => u.role === 'admin')) {
    console.log('Admin already exists; bootstrap skipped');
    return;
  }

  let admin = users.find(
    u => u.username.toLowerCase() === username.toLowerCase()
  );

  if (admin) {
    admin.role = 'admin';
    admin.status = 'approved';
    admin.team = null;
    admin.pendingTeam = null;
  } else {
    admin = {
      id: crypto.randomUUID(),
      username,
      role: 'admin',
      team: null,
      pendingTeam: null,
      status: 'approved',
      points: 0,
      createdAt: new Date().toISOString()
    };
    users.push(admin);
  }

  admin.passwordHash = await bcrypt.hash(password, 12);
  saveJSON(usersFile, users);
  console.log('Initial admin account created successfully');
}

bootstrapAdmin()
  .then(() => {
    server.listen(PORT, '0.0.0.0', () => {
      console.log(`BATTLE ARENA PRO V2 running on port ${PORT}`);
    });
  })
  .catch(err => {
    console.error('Admin initialization failed:', err.message);
    process.exit(1);
  });
