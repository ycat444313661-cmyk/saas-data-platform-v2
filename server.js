const express    = require('express');
const sqlite3    = require('sqlite3').verbose();
const session    = require('express-session');
const multer     = require('multer');
const XLSX       = require('xlsx');
const bcrypt     = require('bcryptjs');
const rateLimit  = require('express-rate-limit');
const helmet     = require('helmet');
const morgan     = require('morgan');
const compression= require('compression');
const path       = require('path');

const app = express();

// ─── Middleware ───────────────────────────────────────────────────────────────
app.use(helmet({ contentSecurityPolicy: false }));
app.use(compression());
app.use(morgan('dev'));
app.use(express.json({ limit: '50mb' }));
app.use(express.urlencoded({ extended: true, limit: '50mb' }));
app.use(express.static(path.join(__dirname, 'public')));

// ─── Session ──────────────────────────────────────────────────────────────────
app.use(session({
  secret: process.env.SESSION_SECRET || 'saas-secret-2024-xyz',
  resave: false,
  saveUninitialized: false,
  cookie: { secure: false, httpOnly: true, maxAge: 24 * 60 * 60 * 1000 }
}));

// ─── Rate Limiting ────────────────────────────────────────────────────────────
const loginLimiter    = rateLimit({ windowMs: 15*60*1000, max: 10,  message: { success:false, message:'محاولات كثيرة، حاول بعد 15 دقيقة' } });
const registerLimiter = rateLimit({ windowMs: 60*60*1000, max: 5,   message: { success:false, message:'تم الوصول للحد الأقصى للتسجيل' } });
const apiLimiter      = rateLimit({ windowMs: 60*1000,    max: 200 });

// ─── File Upload ──────────────────────────────────────────────────────────────
const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 20 * 1024 * 1024 }, // 20MB
  fileFilter: (req, file, cb) => {
    if (file.originalname.match(/\.(xlsx|xls|csv)$/i)) cb(null, true);
    else cb(new Error('فقط Excel أو CSV'));
  }
});

// ─── Database ─────────────────────────────────────────────────────────────────
const db = new sqlite3.Database('./data.db', (err) => {
  if (err) console.error('DB Error:', err);
  else     console.log('✅ Connected to SQLite');
});

db.serialize(() => {
  db.run(`PRAGMA journal_mode=WAL`);
  db.run(`PRAGMA foreign_keys=ON`);

  db.run(`CREATE TABLE IF NOT EXISTS users (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    username   TEXT UNIQUE NOT NULL,
    password   TEXT NOT NULL,
    role       TEXT DEFAULT 'user',
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  )`);

  db.run(`CREATE TABLE IF NOT EXISTS logs (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id     INTEGER NOT NULL,
    data_id     TEXT,
    action      TEXT,
    user        TEXT,
    timestamp   TEXT,
    notes       TEXT,
    raw_data    TEXT,
    uploaded_by TEXT,
    created_at  DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(user_id) REFERENCES users(id)
  )`);

  db.run(`CREATE TABLE IF NOT EXISTS upload_history (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id        INTEGER NOT NULL,
    filename       TEXT,
    rows_count     INTEGER,
    columns        TEXT,
    column_mapping TEXT,
    uploaded_by    TEXT,
    uploaded_at    DATETIME DEFAULT CURRENT_TIMESTAMP,
    status         TEXT DEFAULT 'success',
    FOREIGN KEY(user_id) REFERENCES users(id)
  )`);

  db.run(`CREATE TABLE IF NOT EXISTS activity_log (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER,
    user       TEXT,
    action     TEXT,
    details    TEXT,
    ip         TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  )`);

  const adminHash = bcrypt.hashSync('admin123', 10);
  db.run(`INSERT OR IGNORE INTO users (username, password, role) VALUES (?,?,?)`, ['admin', adminHash, 'admin']);
});

// ─── Helpers ──────────────────────────────────────────────────────────────────
const requireAuth  = (req, res, next) => { if (!req.session.user)  return res.status(401).json({ success:false, message:'غير مسجل الدخول' });        next(); };
const requireAdmin = (req, res, next) => { if (!req.session.user || req.session.role !== 'admin') return res.status(403).json({ success:false, message:'صلاحية المسؤول مطلوبة' }); next(); };
const logActivity  = (uid, user, action, details, ip) => db.run(`INSERT INTO activity_log (user_id,user,action,details,ip) VALUES (?,?,?,?,?)`, [uid, user, action, details, ip]);

// ─── Auth ─────────────────────────────────────────────────────────────────────
app.post('/api/register', registerLimiter, (req, res) => {
  const { username, password } = req.body;
  if (!username || !password || username.length < 3 || password.length < 6)
    return res.status(400).json({ success:false, message:'اسم المستخدم 3 أحرف على الأقل وكلمة المرور 6 أحرف' });
  const hash = bcrypt.hashSync(password, 10);
  db.run(`INSERT INTO users (username, password, role) VALUES (?,?,'user')`, [username, hash], function(err) {
    if (err) return res.status(409).json({ success:false, message:'اسم المستخدم موجود مسبقاً' });
    logActivity(this.lastID, username, 'REGISTER', 'تسجيل حساب جديد', req.ip);
    res.json({ success:true, message:'تم إنشاء الحساب بنجاح' });
  });
});

app.post('/api/login', loginLimiter, (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) return res.status(400).json({ success:false, message:'أدخل اسم المستخدم وكلمة المرور' });
  db.get('SELECT * FROM users WHERE username = ?', [username], (err, user) => {
    if (err)  return res.status(500).json({ success:false });
    if (!user || !bcrypt.compareSync(password, user.password))
      return res.status(401).json({ success:false, message:'اسم المستخدم أو كلمة المرور خاطئة' });
    req.session.user   = user.username;
    req.session.role   = user.role;
    req.session.userId = user.id;
    logActivity(user.id, user.username, 'LOGIN', 'تسجيل دخول', req.ip);
    res.json({ success:true, username:user.username, role:user.role });
  });
});

app.get('/api/check', (req, res) =>
  res.json({ logged:!!req.session.user, username:req.session.user||null, role:req.session.role||null })
);

app.post('/api/logout', requireAuth, (req, res) => {
  logActivity(req.session.userId, req.session.user, 'LOGOUT', 'تسجيل خروج', req.ip);
  req.session.destroy();
  res.json({ success:true });
});

// ─── PREVIEW: reads file, returns columns + sample. No storage. ───────────────
app.post('/api/preview', requireAuth, upload.single('file'), (req, res) => {
  try {
    if (!req.file) return res.status(400).json({ success:false, message:'لم يتم رفع أي ملف' });

    const wb   = XLSX.read(req.file.buffer, { type:'buffer', cellDates:true });
    const ws   = wb.Sheets[wb.SheetNames[0]];
    const data = XLSX.utils.sheet_to_json(ws, { defval:'' });

    if (!data.length) return res.status(400).json({ success:false, message:'الملف فارغ أو لا يحتوي على بيانات' });

    const columns = Object.keys(data[0]);
    const sample  = data.slice(0, 5);

    // ✅ Return base64 so frontend keeps the file, no session needed
    res.json({
      success:   true,
      columns,
      sample,
      totalRows: data.length,
      filename:  req.file.originalname,
      fileData:  req.file.buffer.toString('base64')  // client holds it
    });
  } catch (err) {
    res.status(500).json({ success:false, message:'خطأ في قراءة الملف: ' + err.message });
  }
});

// ─── UPLOAD: receives file + mapping together (no session dependency) ─────────
app.post('/api/upload', requireAuth, upload.single('file'), (req, res) => {
  try {
    if (!req.file) return res.status(400).json({ success:false, message:'لم يتم رفع أي ملف' });

    let map = {};
    try { map = JSON.parse(req.body.mapping || '{}'); } catch(e) {}

    const wb   = XLSX.read(req.file.buffer, { type:'buffer', cellDates:true });
    const data = XLSX.utils.sheet_to_json(wb.Sheets[wb.SheetNames[0]], { defval:'' });

    if (!data.length) return res.status(400).json({ success:false, message:'الملف فارغ' });

    const actionMap = {
      'إنشاء':'CREATE','تحديث':'UPDATE','حذف':'DELETE',
      'ADD':'CREATE','EDIT':'UPDATE','REMOVE':'DELETE','INSERT':'CREATE','MODIFY':'UPDATE'
    };
    const validFinal = ['CREATE','UPDATE','DELETE'];

    const stmt = db.prepare(`INSERT INTO logs (user_id,data_id,action,user,timestamp,notes,raw_data,uploaded_by) VALUES (?,?,?,?,?,?,?,?)`);
    let inserted = 0;

    data.forEach((row, idx) => {
      const get = (key, ...fallbacks) => {
        if (map[key]) return row[map[key]];
        for (const f of fallbacks) { if (row[f] !== undefined && row[f] !== '') return row[f]; }
        return null;
      };

      const dataId   = get('data_id',  'data_id','Data_id','Data ID','id','ID','رقم','معرف','مسلسل','serial','code','كود','رقم البيانات') ?? (idx + 1);
      const actionRaw= get('action',   'action','Action','الإجراء','operation','Operation','type','Type','نوع','عملية') ?? 'CREATE';
      const userVal  = get('user',     'user','User','username','Username','مستخدم','اسم','المستخدم','name','Name','موظف','employee') ?? 'unknown';
      const tsVal    = get('timestamp','timestamp','Timestamp','date','Date','تاريخ','وقت','يوم','time','Time') ?? new Date().toISOString();
      const notesVal = get('notes',    'notes','Notes','ملاحظات','comment','Comment','description','Description','وصف','تعليق') ?? '';

      const aUp        = String(actionRaw).toUpperCase().trim();
      const finalAction= actionMap[String(actionRaw).trim()] || (validFinal.includes(aUp) ? aUp : 'CREATE');

      stmt.run([req.session.userId, String(dataId), finalAction, String(userVal), String(tsVal), String(notesVal), JSON.stringify(row), req.session.user]);
      inserted++;
    });

    stmt.finalize();

    db.run(
      `INSERT INTO upload_history (user_id,filename,rows_count,columns,column_mapping,uploaded_by) VALUES (?,?,?,?,?,?)`,
      [req.session.userId, req.file.originalname, inserted, Object.keys(data[0]).join(','), JSON.stringify(map), req.session.user]
    );

    logActivity(req.session.userId, req.session.user, 'UPLOAD', `رفع ${inserted} سجل من ${req.file.originalname}`, req.ip);
    res.json({ success:true, inserted, skipped:0, total:data.length });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success:false, message:'خطأ: ' + err.message });
  }
});

// ─── Data ─────────────────────────────────────────────────────────────────────
app.get('/api/data', requireAuth, apiLimiter, (req, res) => {
  const { page=1, limit=50, action, search } = req.query;
  const offset  = (page-1)*limit;
  const isAdmin = req.session.role==='admin' && req.query.all==='true';
  let where=[], params=[];
  if (!isAdmin)  { where.push('user_id=?');   params.push(req.session.userId); }
  if (action)    { where.push('action=?');     params.push(action); }
  if (search)    { where.push('(user LIKE ? OR CAST(data_id AS TEXT) LIKE ? OR notes LIKE ?)'); params.push(`%${search}%`,`%${search}%`,`%${search}%`); }
  const w = where.length ? 'WHERE '+where.join(' AND ') : '';
  db.get(`SELECT COUNT(*) as total FROM logs ${w}`, params, (err, count) => {
    if (err) return res.status(500).json({ success:false });
    db.all(`SELECT * FROM logs ${w} ORDER BY id DESC LIMIT ? OFFSET ?`, [...params, parseInt(limit), parseInt(offset)], (err, rows) => {
      if (err) return res.status(500).json({ success:false });
      res.json({ success:true, data:rows, total:count.total, page:parseInt(page), pages:Math.ceil(count.total/limit) });
    });
  });
});

app.get('/api/stats', requireAuth, (req, res) => {
  const isAdmin = req.session.role==='admin' && req.query.all==='true';
  const w = isAdmin ? '' : 'WHERE user_id=?';
  const p = isAdmin ? [] : [req.session.userId];
  db.all(`SELECT COUNT(*) as total,
    SUM(CASE WHEN action='CREATE' THEN 1 ELSE 0 END) as creates,
    SUM(CASE WHEN action='UPDATE' THEN 1 ELSE 0 END) as updates,
    SUM(CASE WHEN action='DELETE' THEN 1 ELSE 0 END) as deletes,
    COUNT(DISTINCT data_id) as unique_items,
    COUNT(DISTINCT user) as unique_users
    FROM logs ${w}`, p, (err, rows) => {
    if (err) return res.status(500).json({ success:false });
    const w2 = isAdmin ? "WHERE action!='DELETE'" : "WHERE user_id=? AND action!='DELETE'";
    const p2 = isAdmin ? [] : [req.session.userId];
    db.get(`SELECT COUNT(*) as active FROM logs ${w2}`, p2, (err2, activeRow) => {
      db.all(`SELECT date(created_at) as day, action, COUNT(*) as count FROM logs ${w} GROUP BY day,action ORDER BY day DESC LIMIT 90`, p, (err3, timeline) => {
        res.json({ success:true, stats:{ ...rows[0], active:activeRow?.active||0, deleted:rows[0]?.deletes||0 }, timeline:timeline||[] });
      });
    });
  });
});

app.get('/api/upload-history', requireAuth, (req, res) => {
  const isAdmin = req.session.role==='admin' && req.query.all==='true';
  const w = isAdmin ? '' : 'WHERE user_id=?';
  const p = isAdmin ? [] : [req.session.userId];
  db.all(`SELECT * FROM upload_history ${w} ORDER BY uploaded_at DESC LIMIT 20`, p, (err, rows) => {
    if (err) return res.status(500).json({ success:false });
    res.json({ success:true, data:rows });
  });
});

app.get('/api/export', requireAuth, (req, res) => {
  const isAdmin = req.session.role==='admin' && req.query.all==='true';
  const w = isAdmin ? '' : 'WHERE user_id=?';
  const p = isAdmin ? [] : [req.session.userId];
  db.all(`SELECT id,data_id,action,user,timestamp,notes,uploaded_by,created_at FROM logs ${w} ORDER BY id`, p, (err, rows) => {
    if (err) return res.status(500).json({ success:false });
    const wb  = XLSX.utils.book_new();
    XLSX.utils.book_append_sheet(wb, XLSX.utils.json_to_sheet(rows), 'Logs');
    const buf = XLSX.write(wb, { type:'buffer', bookType:'xlsx' });
    res.setHeader('Content-Disposition', 'attachment; filename=export.xlsx');
    res.setHeader('Content-Type', 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet');
    res.send(buf);
  });
});

app.get('/api/users-activity', requireAuth, (req, res) => {
  const isAdmin = req.session.role==='admin' && req.query.all==='true';
  const w = isAdmin ? '' : 'WHERE user_id=?';
  const p = isAdmin ? [] : [req.session.userId];
  db.all(`SELECT user, COUNT(*) as total,
    SUM(CASE WHEN action='CREATE' THEN 1 ELSE 0 END) as creates,
    SUM(CASE WHEN action='UPDATE' THEN 1 ELSE 0 END) as updates,
    SUM(CASE WHEN action='DELETE' THEN 1 ELSE 0 END) as deletes
    FROM logs ${w} GROUP BY user ORDER BY total DESC LIMIT 20`, p, (err, rows) => {
    if (err) return res.status(500).json({ success:false });
    res.json({ success:true, data:rows });
  });
});

// ─── Admin ────────────────────────────────────────────────────────────────────
app.get('/api/admin/users', requireAdmin, (req, res) => {
  db.all(`SELECT id, username, role, created_at,
    (SELECT COUNT(*) FROM logs WHERE user_id=users.id) as records_count,
    (SELECT COUNT(*) FROM upload_history WHERE user_id=users.id) as uploads_count
    FROM users ORDER BY created_at DESC`, (err, rows) => {
    if (err) return res.status(500).json({ success:false });
    res.json({ success:true, data:rows });
  });
});

app.delete('/api/admin/users/:id', requireAdmin, (req, res) => {
  if (req.params.id == req.session.userId)
    return res.status(400).json({ success:false, message:'لا يمكنك حذف حسابك' });
  db.run('DELETE FROM users WHERE id=?', [req.params.id], (err) => {
    if (err) return res.status(500).json({ success:false });
    logActivity(req.session.userId, req.session.user, 'DELETE_USER', `حذف مستخدم ${req.params.id}`, req.ip);
    res.json({ success:true });
  });
});

app.delete('/api/data/clear', requireAdmin, (req, res) => {
  const uid = req.query.userId;
  const sql = uid ? 'DELETE FROM logs WHERE user_id=?' : 'DELETE FROM logs';
  const p   = uid ? [uid] : [];
  db.run(sql, p, (err) => {
    if (err) return res.status(500).json({ success:false });
    if (!uid) logActivity(req.session.userId, req.session.user, 'CLEAR_ALL', 'حذف جميع السجلات', req.ip);
    res.json({ success:true, message: uid ? 'تم حذف بيانات المستخدم' : 'تم حذف جميع السجلات' });
  });
});

app.post('/api/change-password', requireAuth, (req, res) => {
  const { oldPassword, newPassword } = req.body;
  if (!oldPassword || !newPassword || newPassword.length < 6)
    return res.status(400).json({ success:false, message:'كلمة المرور الجديدة 6 أحرف على الأقل' });
  db.get('SELECT * FROM users WHERE username=?', [req.session.user], (err, user) => {
    if (!user || !bcrypt.compareSync(oldPassword, user.password))
      return res.status(401).json({ success:false, message:'كلمة المرور القديمة خاطئة' });
    db.run('UPDATE users SET password=? WHERE username=?', [bcrypt.hashSync(newPassword, 10), req.session.user], () => {
      res.json({ success:true, message:'تم تغيير كلمة المرور' });
    });
  });
});

// ─── Error handlers ───────────────────────────────────────────────────────────
app.use((err, req, res, next) => {
  console.error(err.stack);
  res.status(500).json({ success:false, message: err.message || 'خطأ في الخادم' });
});
app.use((req, res) => res.status(404).json({ success:false, message:'الصفحة غير موجودة' }));

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`✅ Server running on port ${PORT}`);
  console.log(`🔑 Admin: admin / admin123`);
});
