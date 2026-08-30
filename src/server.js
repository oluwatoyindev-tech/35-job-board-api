"use strict";
// Job Board API — employers post jobs, seekers apply. Role-based permissions.
const express = require("express");
const cors = require("cors");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { db, seed } = require("./db");

seed();
const app = express();
app.use(cors());
app.use(express.json());

const PORT = process.env.PORT || 5005;
const SECRET = process.env.JWT_SECRET || "dev-jobs-secret";
const asyncH = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
const token = (u) => jwt.sign({ sub: u.id, role: u.role }, SECRET, { expiresIn: "7d" });
const publicUser = (u) => ({ id: u.id, name: u.name, email: u.email, role: u.role });

function requireAuth(req, res, next) {
  const h = req.headers.authorization || "";
  const t = h.startsWith("Bearer ") ? h.slice(7) : null;
  if (!t) return res.status(401).json({ error: "Authentication required." });
  try { const p = jwt.verify(t, SECRET); const u = db.prepare("SELECT id, name, email, role FROM users WHERE id = ?").get(p.sub);
    if (!u) return res.status(401).json({ error: "User not found." }); req.user = u; next();
  } catch { return res.status(401).json({ error: "Invalid or expired token." }); }
}
const requireRole = (role) => (req, res, next) =>
  req.user.role === role ? next() : res.status(403).json({ error: `Only ${role}s can do that.` });

app.get("/health", (req, res) => res.json({ ok: true, service: "job-board-api" }));

// Auth (role chosen at registration: employer | seeker)
app.post("/api/auth/register", asyncH((req, res) => {
  const { name, email, password, role = "seeker" } = req.body || {};
  if (!name || !email || !password) return res.status(400).json({ error: "name, email and password are required." });
  if (!["employer", "seeker"].includes(role)) return res.status(400).json({ error: "role must be employer or seeker." });
  if (db.prepare("SELECT id FROM users WHERE email = ?").get(email.toLowerCase())) return res.status(409).json({ error: "email taken." });
  const info = db.prepare("INSERT INTO users (name, email, password_hash, role) VALUES (?,?,?,?)").run(name, email.toLowerCase(), bcrypt.hashSync(password, 10), role);
  const u = db.prepare("SELECT * FROM users WHERE id = ?").get(Number(info.lastInsertRowid));
  res.status(201).json({ user: publicUser(u), token: token(u) });
}));
app.post("/api/auth/login", asyncH((req, res) => {
  const u = db.prepare("SELECT * FROM users WHERE email = ?").get(String(req.body?.email || "").toLowerCase());
  if (!u || !bcrypt.compareSync(req.body?.password || "", u.password_hash)) return res.status(401).json({ error: "invalid credentials." });
  res.json({ user: publicUser(u), token: token(u) });
}));

// Jobs (public read)
app.get("/api/jobs", asyncH((req, res) => {
  const { category = "", type = "", search = "" } = req.query;
  const where = [], params = {};
  if (category) { where.push("category = $c"); params.c = category; }
  if (type) { where.push("type = $t"); params.t = type; }
  if (search) { where.push("(title LIKE $q OR company LIKE $q)"); params.q = `%${search}%`; }
  const w = where.length ? "WHERE " + where.join(" AND ") : "";
  res.json(db.prepare(`SELECT * FROM jobs ${w} ORDER BY created_at DESC`).all(params));
}));
app.get("/api/jobs/:id", asyncH((req, res) => {
  const job = db.prepare("SELECT * FROM jobs WHERE id = ?").get(Number(req.params.id));
  if (!job) return res.status(404).json({ error: "Job not found." });
  job.applicants = db.prepare("SELECT COUNT(*) AS c FROM applications WHERE job_id = ?").get(job.id).c;
  res.json(job);
}));

// Employers manage jobs
app.post("/api/jobs", requireAuth, requireRole("employer"), asyncH((req, res) => {
  const { title, company, location = "Remote", type = "Full-time", category = "General", description = "" } = req.body || {};
  if (!title || !company) return res.status(400).json({ error: "title and company are required." });
  const info = db.prepare("INSERT INTO jobs (employer_id, title, company, location, type, category, description) VALUES (?,?,?,?,?,?,?)")
    .run(req.user.id, title, company, location, type, category, description);
  res.status(201).json(db.prepare("SELECT * FROM jobs WHERE id = ?").get(Number(info.lastInsertRowid)));
}));
function ownJob(req, res, next) {
  const job = db.prepare("SELECT * FROM jobs WHERE id = ?").get(Number(req.params.id));
  if (!job) return res.status(404).json({ error: "Job not found." });
  if (job.employer_id !== req.user.id) return res.status(403).json({ error: "Not your job posting." });
  req.job = job; next();
}
app.delete("/api/jobs/:id", requireAuth, requireRole("employer"), ownJob, asyncH((req, res) => {
  db.prepare("DELETE FROM jobs WHERE id = ?").run(req.job.id);
  res.json({ ok: true });
}));
// Employer views applicants to their job
app.get("/api/jobs/:id/applications", requireAuth, requireRole("employer"), ownJob, asyncH((req, res) => {
  res.json(db.prepare(
    "SELECT a.id, a.cover, a.status, a.created_at, u.name AS applicant, u.email FROM applications a JOIN users u ON u.id = a.seeker_id WHERE a.job_id = ? ORDER BY a.created_at DESC"
  ).all(req.job.id));
}));

// Seekers apply and view their applications
app.post("/api/jobs/:id/apply", requireAuth, requireRole("seeker"), asyncH((req, res) => {
  const job = db.prepare("SELECT id FROM jobs WHERE id = ?").get(Number(req.params.id));
  if (!job) return res.status(404).json({ error: "Job not found." });
  if (db.prepare("SELECT id FROM applications WHERE job_id = ? AND seeker_id = ?").get(job.id, req.user.id))
    return res.status(409).json({ error: "You already applied to this job." });
  db.prepare("INSERT INTO applications (job_id, seeker_id, cover) VALUES (?,?,?)").run(job.id, req.user.id, String(req.body?.cover || ""));
  res.status(201).json({ ok: true });
}));
app.get("/api/my/applications", requireAuth, requireRole("seeker"), asyncH((req, res) => {
  res.json(db.prepare(
    "SELECT a.id, a.status, a.created_at, j.title, j.company FROM applications a JOIN jobs j ON j.id = a.job_id WHERE a.seeker_id = ? ORDER BY a.created_at DESC"
  ).all(req.user.id));
}));

app.use("/api", (req, res) => res.status(404).json({ error: "Not found." }));
app.use((err, req, res, _next) => { console.error(err); res.status(500).json({ error: "Server error." }); });

app.listen(PORT, () => console.log(`Job Board API on http://localhost:${PORT}`));
