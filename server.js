require("dotenv").config?.();
const express = require("express");
const session = require("express-session");
const helmet = require("helmet");
const bcrypt = require("bcryptjs");
const Database = require("better-sqlite3");
const path = require("path");
const fs = require("fs");

const app = express();
const PORT = process.env.PORT || 3000;
const dataDir = path.join(__dirname, "data");
fs.mkdirSync(dataDir, { recursive: true });
const db = new Database(path.join(dataDir, "nexa.sqlite"));
db.pragma("journal_mode = WAL");

db.exec(`
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, mobile TEXT NOT NULL,
 email TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'customer',
 wallet REAL NOT NULL DEFAULT 0, blocked INTEGER NOT NULL DEFAULT 0, created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS packages (
 id INTEGER PRIMARY KEY AUTOINCREMENT, category TEXT NOT NULL, title TEXT NOT NULL,
 diamonds TEXT NOT NULL, price REAL NOT NULL, active INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS orders (
 id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, package_id INTEGER NOT NULL,
 player_uid TEXT NOT NULL, payment_method TEXT NOT NULL, transaction_id TEXT NOT NULL,
 amount REAL NOT NULL, status TEXT NOT NULL DEFAULT 'Pending', created_at TEXT DEFAULT CURRENT_TIMESTAMP,
 FOREIGN KEY(user_id) REFERENCES users(id), FOREIGN KEY(package_id) REFERENCES packages(id)
);
CREATE TABLE IF NOT EXISTS deposits (
 id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, method TEXT NOT NULL,
 amount REAL NOT NULL, transaction_id TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'Pending',
 created_at TEXT DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY(user_id) REFERENCES users(id)
);
CREATE TABLE IF NOT EXISTS payments (
 id INTEGER PRIMARY KEY AUTOINCREMENT, method TEXT NOT NULL, number TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS reviews (
 id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, body TEXT NOT NULL,
 approved INTEGER NOT NULL DEFAULT 0, created_at TEXT DEFAULT CURRENT_TIMESTAMP,
 FOREIGN KEY(user_id) REFERENCES users(id)
);
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
`);

const count = db.prepare("SELECT COUNT(*) n FROM packages").get().n;
if (!count) {
  const ins = db.prepare("INSERT INTO packages(category,title,diamonds,price) VALUES(?,?,?,?)");
  [
    ["UID TOP-UP","100 Diamonds","100",85],["UID TOP-UP","210 Diamonds","210",165],
    ["UID TOP-UP","530 Diamonds","530",410],["UID TOP-UP","1080 Diamonds","1080",810],
    ["WEEKLY + MONTHLY","Weekly Membership","Weekly",160],
    ["WEEKLY + MONTHLY","Monthly Membership","Monthly",780]
  ].forEach(x => ins.run(...x));
}
const settingDefaults = {
  telegram_support: process.env.TELEGRAM_SUPPORT_URL || "",
  telegram_channel: process.env.TELEGRAM_CHANNEL_URL || "",
  whatsapp: process.env.WHATSAPP_URL || "",
  tiktok: process.env.TIKTOK_URL || ""
};
for (const [k,v] of Object.entries(settingDefaults))
  db.prepare("INSERT OR IGNORE INTO settings(key,value) VALUES(?,?)").run(k,v);

app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json());
app.use(express.urlencoded({extended:false}));
app.use(session({
  secret: process.env.SESSION_SECRET || "development-only-change-this-secret",
  resave: false, saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: "lax", secure: process.env.NODE_ENV === "production", maxAge: 86400000 }
}));
app.use(express.static(path.join(__dirname, "public")));

const userById = id => db.prepare("SELECT id,name,mobile,email,role,wallet,blocked FROM users WHERE id=?").get(id);
const auth = (req,res,next) => {
  if (!req.session.userId) return res.status(401).json({error:"লগইন করুন"});
  const u = userById(req.session.userId);
  if (!u || u.blocked) return res.status(403).json({error:"অ্যাকাউন্ট বন্ধ আছে"});
  req.user = u; next();
};
const admin = (req,res,next) => {
  if (!req.user || req.user.role !== "admin") return res.status(403).json({error:"অনুমতি নেই"});
  next();
};
const clean = s => String(s || "").trim();

app.post("/api/register", async (req,res) => {
  const {name,mobile,email,password,confirmPassword} = req.body;
  if (!name || !mobile || !email || !password || password.length < 8)
    return res.status(400).json({error:"সব তথ্য দিন; পাসওয়ার্ড কমপক্ষে ৮ অক্ষরের হতে হবে"});
  if (password !== confirmPassword) return res.status(400).json({error:"পাসওয়ার্ড মিলছে না"});
  try {
    const hash = await bcrypt.hash(password, 12);
    const result = db.prepare("INSERT INTO users(name,mobile,email,password_hash) VALUES(?,?,?,?)")
      .run(clean(name),clean(mobile),clean(email).toLowerCase(),hash);
    req.session.userId = result.lastInsertRowid;
    res.json({ok:true,user:userById(result.lastInsertRowid)});
  } catch { res.status(409).json({error:"এই Gmail দিয়ে অ্যাকাউন্ট আছে"}); }
});
app.post("/api/login", async (req,res) => {
  const email = clean(req.body.email).toLowerCase();
  const u = db.prepare("SELECT * FROM users WHERE email=?").get(email);
  if (!u || u.blocked || !(await bcrypt.compare(req.body.password || "",u.password_hash)))
    return res.status(401).json({error:"Gmail বা Password সঠিক নয়"});
  req.session.userId = u.id;
  res.json({ok:true,user:userById(u.id)});
});
app.post("/api/logout",(req,res)=>req.session.destroy(()=>res.json({ok:true})));
app.get("/api/me",auth,(req,res)=>res.json({user:req.user}));
app.get("/api/packages",(req,res)=>res.json(db.prepare("SELECT id,category,title,diamonds,price FROM packages WHERE active=1 ORDER BY id").all()));
app.get("/api/payments",(req,res)=>res.json(db.prepare("SELECT method,number FROM payments WHERE active=1 ORDER BY id").all()));
app.get("/api/social",(req,res)=>{
 const rows=db.prepare("SELECT key,value FROM settings").all();
 res.json(Object.fromEntries(rows.map(r=>[r.key,r.value])));
});
app.get("/api/my/orders",auth,(req,res)=>res.json(db.prepare("SELECT o.*,p.title package_title FROM orders o JOIN packages p ON p.id=o.package_id WHERE user_id=? ORDER BY o.id DESC").all(req.user.id)));
app.get("/api/my/deposits",auth,(req,res)=>res.json(db.prepare("SELECT * FROM deposits WHERE user_id=? ORDER BY id DESC").all(req.user.id)));
app.post("/api/orders",auth,(req,res)=>{
 const p=db.prepare("SELECT * FROM packages WHERE id=? AND active=1").get(Number(req.body.packageId));
 const uid=clean(req.body.playerUid), method=clean(req.body.paymentMethod), tx=clean(req.body.transactionId);
 if(!p || !uid || !method || !tx) return res.status(400).json({error:"সব তথ্য পূরণ করুন"});
 const result=db.prepare("INSERT INTO orders(user_id,package_id,player_uid,payment_method,transaction_id,amount) VALUES(?,?,?,?,?,?)")
 .run(req.user.id,p.id,uid,method,tx,p.price);
 res.json({ok:true,orderId:result.lastInsertRowid});
});
app.post("/api/deposits",auth,(req,res)=>{
 const amount=Number(req.body.amount), method=clean(req.body.method), tx=clean(req.body.transactionId);
 if(!Number.isFinite(amount)||amount<10||amount>100000||!method||!tx) return res.status(400).json({error:"সঠিক পরিমাণ ও তথ্য দিন"});
 const duplicate=db.prepare("SELECT id FROM deposits WHERE transaction_id=? UNION SELECT id FROM orders WHERE transaction_id=?").get(tx,tx);
 if(duplicate) return res.status(409).json({error:"এই Transaction ID আগে ব্যবহার হয়েছে"});
 const r=db.prepare("INSERT INTO deposits(user_id,method,amount,transaction_id) VALUES(?,?,?,?)").run(req.user.id,method,amount,tx);
 res.json({ok:true,depositId:r.lastInsertRowid});
});
app.post("/api/reviews",auth,(req,res)=>{
 const body=clean(req.body.body);
 if(body.length<5||body.length>300) return res.status(400).json({error:"রিভিউ ৫-৩০০ অক্ষরের মধ্যে লিখুন"});
 const delivered=db.prepare("SELECT id FROM orders WHERE user_id=? AND status='Completed' LIMIT 1").get(req.user.id);
 if(!delivered) return res.status(403).json({error:"অর্ডার সম্পন্ন হওয়ার পর রিভিউ দিতে পারবেন"});
 db.prepare("INSERT INTO reviews(user_id,body) VALUES(?,?)").run(req.user.id,body);
 res.json({ok:true,message:"রিভিউ যাচাইয়ের জন্য জমা হয়েছে"});
});
app.get("/api/reviews",(req,res)=>res.json(db.prepare("SELECT r.body, 'NX***'||substr(u.id,-2) AS customer_id FROM reviews r JOIN users u ON u.id=r.user_id WHERE r.approved=1 ORDER BY r.id DESC LIMIT 100").all()));

app.get("/api/admin/summary",auth,admin,(req,res)=>{
 res.json({
 users:db.prepare("SELECT COUNT(*) n FROM users WHERE role='customer'").get().n,
 orders:db.prepare("SELECT COUNT(*) n FROM orders").get().n,
 pendingOrders:db.prepare("SELECT COUNT(*) n FROM orders WHERE status='Pending'").get().n,
 pendingDeposits:db.prepare("SELECT COUNT(*) n FROM deposits WHERE status='Pending'").get().n
 });
});
app.get("/api/admin/orders",auth,admin,(req,res)=>res.json(db.prepare("SELECT o.*,u.name,u.email,p.title package_title FROM orders o JOIN users u ON u.id=o.user_id JOIN packages p ON p.id=o.package_id ORDER BY o.id DESC").all()));
app.patch("/api/admin/orders/:id",auth,admin,(req,res)=>{
 const allowed=["Pending","Processing","Completed","Rejected"], status=req.body.status;
 if(!allowed.includes(status)) return res.status(400).json({error:"ভুল Status"});
 const r=db.prepare("UPDATE orders SET status=? WHERE id=?").run(status,req.params.id);
 res.json({ok:r.changes>0});
});
app.get("/api/admin/deposits",auth,admin,(req,res)=>res.json(db.prepare("SELECT d.*,u.name,u.email FROM deposits d JOIN users u ON u.id=d.user_id ORDER BY d.id DESC").all()));
app.patch("/api/admin/deposits/:id",auth,admin,(req,res)=>{
 const status=req.body.status;
 if(!["Approved","Rejected"].includes(status)) return res.status(400).json({error:"ভুল Status"});
 const deposit=db.prepare("SELECT * FROM deposits WHERE id=?").get(req.params.id);
 if(!deposit) return res.status(404).json({error:"Request পাওয়া যায়নি"});
 if(deposit.status!=="Pending") return res.status(409).json({error:"এই Request আগেই প্রসেস হয়েছে"});
 const tx=db.transaction(()=>{
  db.prepare("UPDATE deposits SET status=? WHERE id=?").run(status,deposit.id);
  if(status==="Approved") db.prepare("UPDATE users SET wallet=wallet+? WHERE id=?").run(deposit.amount,deposit.user_id);
 });
 tx(); res.json({ok:true});
});
app.get("/api/admin/packages",auth,admin,(req,res)=>res.json(db.prepare("SELECT * FROM packages ORDER BY id").all()));
app.post("/api/admin/packages",auth,admin,(req,res)=>{
 const {category,title,diamonds,price}=req.body;
 if(!category||!title||!diamonds||!Number.isFinite(Number(price))||Number(price)<0) return res.status(400).json({error:"সঠিক তথ্য দিন"});
 const r=db.prepare("INSERT INTO packages(category,title,diamonds,price) VALUES(?,?,?,?)").run(category,title,diamonds,Number(price));
 res.json({ok:true,id:r.lastInsertRowid});
});
app.patch("/api/admin/packages/:id",auth,admin,(req,res)=>{
 const {title,diamonds,price,active,category}=req.body;
 db.prepare("UPDATE packages SET title=COALESCE(?,title),diamonds=COALESCE(?,diamonds),price=COALESCE(?,price),active=COALESCE(?,active),category=COALESCE(?,category) WHERE id=?")
 .run(title??null,diamonds??null,price==null?null:Number(price),active==null?null:(active?1:0),category??null,req.params.id);
 res.json({ok:true});
});
app.delete("/api/admin/packages/:id",auth,admin,(req,res)=>{db.prepare("UPDATE packages SET active=0 WHERE id=?").run(req.params.id);res.json({ok:true});});
app.get("/api/admin/payments",auth,admin,(req,res)=>res.json(db.prepare("SELECT * FROM payments ORDER BY id DESC").all()));
app.post("/api/admin/payments",auth,admin,(req,res)=>{
 const {method,number}=req.body;if(!method||!number)return res.status(400).json({error:"Method ও Number দিন"});
 const r=db.prepare("INSERT INTO payments(method,number) VALUES(?,?)").run(method,number);res.json({ok:true,id:r.lastInsertRowid});
});
app.patch("/api/admin/payments/:id",auth,admin,(req,res)=>{
 const {method,number,active}=req.body;
 db.prepare("UPDATE payments SET method=COALESCE(?,method),number=COALESCE(?,number),active=COALESCE(?,active) WHERE id=?")
 .run(method??null,number??null,active==null?null:(active?1:0),req.params.id);res.json({ok:true});
});
app.delete("/api/admin/payments/:id",auth,admin,(req,res)=>{db.prepare("DELETE FROM payments WHERE id=?").run(req.params.id);res.json({ok:true});});
app.get("/api/admin/users",auth,admin,(req,res)=>res.json(db.prepare("SELECT id,name,mobile,email,wallet,blocked,created_at FROM users ORDER BY id DESC").all()));
app.patch("/api/admin/users/:id",auth,admin,(req,res)=>{
 db.prepare("UPDATE users SET blocked=? WHERE id=?").run(req.body.blocked?1:0,req.params.id);res.json({ok:true});
});
app.get("/api/admin/reviews",auth,admin,(req,res)=>res.json(db.prepare("SELECT r.*,u.email FROM reviews r JOIN users u ON u.id=r.user_id ORDER BY r.id DESC").all()));
app.patch("/api/admin/reviews/:id",auth,admin,(req,res)=>{
 db.prepare("UPDATE reviews SET approved=? WHERE id=?").run(req.body.approved?1:0,req.params.id);res.json({ok:true});
});
app.put("/api/admin/social",auth,admin,(req,res)=>{
 const allowed=["telegram_support","telegram_channel","whatsapp","tiktok"];
 const up=db.prepare("INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value");
 for(const k of allowed) if(typeof req.body[k]==="string") up.run(k,req.body[k]);
 res.json({ok:true});
});

async function seedAdmin(){
 const email=process.env.ADMIN_EMAIL, password=process.env.ADMIN_PASSWORD;
 if(!email||!password){console.warn("Admin not created: set ADMIN_EMAIL and ADMIN_PASSWORD in .env");return;}
 const existing=db.prepare("SELECT id FROM users WHERE email=?").get(email.toLowerCase());
 if(!existing){
  const hash=await bcrypt.hash(password,12);
  db.prepare("INSERT INTO users(name,mobile,email,password_hash,role) VALUES(?,?,?,?, 'admin')").run("NEXA Admin","",email.toLowerCase(),hash);
  console.log("Admin account created from environment settings.");
 }
}
seedAdmin().then(()=>app.listen(PORT,()=>console.log(`NEXA TOPUP running on http://localhost:${PORT}`)));
