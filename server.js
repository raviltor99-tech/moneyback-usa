require('dotenv').config();
const express = require('express');
const session = require('express-session');
const SQLiteStore = require('connect-sqlite3')(session);
const Database = require('better-sqlite3');
const bcrypt = require('bcryptjs');
const helmet = require('helmet');
const { rateLimit } = require('express-rate-limit');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;
const isProd = process.env.NODE_ENV === 'production';
if (isProd && (!process.env.SESSION_SECRET || !process.env.OWNER_SETUP_CODE)) {
  console.error('SESSION_SECRET and OWNER_SETUP_CODE must be set in production.'); process.exit(1);
}
app.set('trust proxy', 1);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({limit:'30kb'}));
app.use(express.urlencoded({extended:false, limit:'30kb'}));
app.use(session({
  store: new SQLiteStore({ db: 'sessions.sqlite', dir: process.env.DATA_DIR || './data', table: 'sessions' }),
  secret: process.env.SESSION_SECRET || 'local-development-secret-change-this-before-deploying',
  resave: false, saveUninitialized: false,
  cookie: { httpOnly:true, sameSite:'lax', secure:isProd, maxAge: 7*24*60*60*1000 }
}));
const dbDir = process.env.DATA_DIR || './data';
require('fs').mkdirSync(dbDir,{recursive:true});
const db = new Database(path.join(dbDir,'moneyback.sqlite'));
db.pragma('journal_mode = WAL');
db.exec(`
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, email TEXT NOT NULL UNIQUE,
 password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'customer', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS requests (
 id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, full_name TEXT NOT NULL,
 email TEXT NOT NULL, state TEXT NOT NULL, details TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'New',
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY(user_id) REFERENCES users(id)
);
`);
const ownerCount = () => db.prepare("SELECT COUNT(*) n FROM users WHERE role='owner'").get().n;
const authLimiter = rateLimit({windowMs:15*60*1000,limit:12,standardHeaders:true,legacyHeaders:false,message:{error:'Too many attempts. Please try again later.'}});
const clean = v => String(v||'').trim();
const safeUser = u => ({id:u.id,name:u.name,email:u.email,role:u.role});
function requireAuth(req,res,next){ if(!req.session.user) return res.status(401).json({error:'Please sign in first.'}); next(); }
function requireOwner(req,res,next){ if(!req.session.user || req.session.user.role!=='owner') return res.status(403).json({error:'Owner access only.'}); next(); }
app.use(express.static(path.join(__dirname,'public')));
app.get('/api/status',(req,res)=>res.json({ownerRegistered:ownerCount()>0, user:req.session.user||null}));
app.post('/api/register',authLimiter,async(req,res)=>{
 const name=clean(req.body.name), email=clean(req.body.email).toLowerCase(), password=String(req.body.password||''), ownerCode=String(req.body.ownerCode||'');
 if(name.length<2 || name.length>80) return res.status(400).json({error:'Enter your name (2–80 characters).'});
 if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length>190) return res.status(400).json({error:'Enter a valid email address.'});
 if(password.length<10 || password.length>100) return res.status(400).json({error:'Password must be at least 10 characters.'});
 const wantsOwner=ownerCode.length>0;
 if(wantsOwner && (ownerCount()>0 || ownerCode!==process.env.OWNER_SETUP_CODE)) return res.status(403).json({error:'Owner setup code is invalid or owner registration is already closed.'});
 if(!wantsOwner && ownerCount()===0) return res.status(409).json({error:'The owner must complete the first setup before customer registration opens.'});
 try{
  const hash=await bcrypt.hash(password,12); const role=wantsOwner?'owner':'customer';
  const info=db.prepare('INSERT INTO users(name,email,password_hash,role) VALUES(?,?,?,?)').run(name,email,hash,role);
  const user={id:Number(info.lastInsertRowid),name,email,role}; req.session.user=user; res.json({user:safeUser(user)});
 }catch(e){ if(String(e.code).includes('SQLITE_CONSTRAINT')) return res.status(409).json({error:'An account with this email already exists.'}); console.error(e); res.status(500).json({error:'Could not create account.'}); }
});
app.post('/api/login',authLimiter,async(req,res)=>{
 const email=clean(req.body.email).toLowerCase(), password=String(req.body.password||'');
 const u=db.prepare('SELECT * FROM users WHERE email=?').get(email);
 if(!u || !(await bcrypt.compare(password,u.password_hash))) return res.status(401).json({error:'Email or password is incorrect.'});
 req.session.regenerate(err=>{if(err)return res.status(500).json({error:'Could not start session.'});req.session.user=safeUser(u);res.json({user:safeUser(u)});});
});
app.post('/api/logout',(req,res)=>req.session.destroy(()=>res.json({ok:true})));
app.post('/api/requests',requireAuth,(req,res)=>{
 const full_name=clean(req.body.fullName), email=clean(req.body.email).toLowerCase(), state=clean(req.body.state), details=clean(req.body.details);
 if(full_name.length<2||full_name.length>100||!/^\S+@\S+\.\S+$/.test(email)||state.length>80||details.length<10||details.length>1500) return res.status(400).json({error:'Please complete all fields. Details must be 10–1,500 characters.'});
 const info=db.prepare('INSERT INTO requests(user_id,full_name,email,state,details) VALUES(?,?,?,?,?)').run(req.session.user.id,full_name,email,state,details);
 res.json({ok:true,id:Number(info.lastInsertRowid)});
});
app.get('/api/my-requests',requireAuth,(req,res)=>{
 const rows=db.prepare('SELECT id,state,details,status,created_at FROM requests WHERE user_id=? ORDER BY id DESC').all(req.session.user.id);res.json({requests:rows});
});
app.get('/api/owner/summary',requireOwner,(req,res)=>{
 const total=db.prepare('SELECT COUNT(*) n FROM requests').get().n;
 const customers=db.prepare("SELECT COUNT(*) n FROM users WHERE role='customer'").get().n;
 const rows=db.prepare(`SELECT r.id,r.full_name,r.email,r.state,r.details,r.status,r.created_at,u.name AS account_name FROM requests r JOIN users u ON u.id=r.user_id ORDER BY r.id DESC LIMIT 100`).all();
 res.json({total,customers,requests:rows});
});
app.patch('/api/owner/requests/:id',requireOwner,(req,res)=>{
 const status=clean(req.body.status); if(!['New','In review','Completed','Closed'].includes(status)) return res.status(400).json({error:'Invalid status.'});
 const result=db.prepare('UPDATE requests SET status=? WHERE id=?').run(status,Number(req.params.id)); if(!result.changes)return res.status(404).json({error:'Request not found.'});res.json({ok:true});
});
app.get('*',(req,res)=>res.sendFile(path.join(__dirname,'public','index.html')));
app.listen(PORT,()=>console.log(`MoneyBack USA running on port ${PORT}`));
