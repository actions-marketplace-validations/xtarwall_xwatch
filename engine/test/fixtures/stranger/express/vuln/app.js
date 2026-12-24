const express = require("express");
const { exec } = require("child_process");
const { Pool } = require("pg");

const pool = new Pool();
const app = express();
app.use(express.json());

app.post("/admin/role", async (req, res) => {
  const { userId, role } = req.body;
  await pool.query("UPDATE users SET role = $1 WHERE id = $2", [role, userId]);
  res.json({ ok: true });
});

app.get("/api/ping", (req, res) => {
  const host = req.query.host;
  exec("ping -c 1 " + host, (err, out) => res.send(out));
});

app.get("/api/preview", async (req, res) => {
  const r = await fetch(req.query.url);
  res.send(await r.text());
});

app.get("/api/users/:id", async (req, res) => {
  const { rows } = await pool.query("SELECT id, email, role FROM users WHERE id = $1", [req.params.id]);
  res.json(rows[0]);
});

app.listen(3000);
