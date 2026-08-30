"use strict";
const { DatabaseSync } = require("node:sqlite");
const bcrypt = require("bcryptjs");
const path = require("path");

const db = new DatabaseSync(path.join(__dirname, "..", "jobs.db"));
db.exec("PRAGMA foreign_keys = ON");
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL, email TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'seeker',   -- 'employer' | 'seeker'
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );
  CREATE TABLE IF NOT EXISTS jobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    employer_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    title TEXT NOT NULL, company TEXT NOT NULL, location TEXT DEFAULT 'Remote',
    type TEXT DEFAULT 'Full-time', category TEXT DEFAULT 'General',
    description TEXT DEFAULT '', created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );
  CREATE TABLE IF NOT EXISTS applications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    job_id INTEGER NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
    seeker_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    cover TEXT DEFAULT '', status TEXT NOT NULL DEFAULT 'submitted',
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE(job_id, seeker_id)
  );
`);

function seed() {
  if (db.prepare("SELECT COUNT(*) AS c FROM users").get().c > 0) return;
  const emp = Number(db.prepare("INSERT INTO users (name, email, password_hash, role) VALUES (?,?,?, 'employer')")
    .run("Nova Tech", "employer@demo.test", bcrypt.hashSync("hire1234", 10)).lastInsertRowid);
  db.prepare("INSERT INTO users (name, email, password_hash, role) VALUES (?,?,?, 'seeker')")
    .run("Job Seeker", "seeker@demo.test", bcrypt.hashSync("seek1234", 10));
  const ins = db.prepare("INSERT INTO jobs (employer_id, title, company, location, type, category, description) VALUES (?,?,?,?,?,?,?)");
  ins.run(emp, "Frontend Developer", "Nova Tech", "Remote", "Full-time", "Engineering", "Build polished React UIs with a small team.");
  ins.run(emp, "Backend Engineer", "Nova Tech", "Remote", "Full-time", "Engineering", "Design and ship REST APIs in Node.js.");
  ins.run(emp, "Product Designer", "Nova Tech", "Lagos", "Contract", "Design", "Own the design system and key flows.");
  console.log("Seeded employer@demo.test / hire1234, seeker@demo.test / seek1234, and 3 jobs.");
}

module.exports = { db, seed };
