const express = require("express");
const { execFile } = require("child_process");
const { Pool } = require("pg");
const { requireAuth, requireAdmin } = require("./auth");

const pool = new Pool();
const app = express();
app.use(express.json());
const ALLOWED_HOSTS = ["api.example.com", "cdn.example.com"];

app.post("/admin/role", requireAuth, requireAdmin, async (req, res) => {
  const { userId, role } = req.body;
  await pool.query("UPDATE users SET role = $1 WHERE id = $2", [role, userId]);
  res.json({ ok: true });
});

app.get("/api/ping", requireAuth, (req, res) => {
  const host = String(req.query.host);
  execFile("ping", ["-c", "1", host], (err, out) => res.send(out));
});

app.get("/api/preview", requireAuth, async (req, res) => {
  const target = new URL(String(req.query.url));
  if (!ALLOWED_HOSTS.includes(target.hostname)) return res.status(400).end();
  const r = await fetch(target);
  res.send(await r.text());
});

app.get("/api/users/:id", requireAuth, async (req, res) => {
  const { rows } = await pool.query("SELECT id, email, role FROM users WHERE id = $1 AND owner_id = $2", [req.params.id, req.user.id]);
  if (!rows[0]) return res.status(404).end();
  res.json(rows[0]);
});

app.listen(3000);
