/**
 * 0.2.3 detection gap (new-user test, 16 Dec 2026): `GET /api/users/:id` with no sign-in, no owner check and SQL built
 * by joining in request input got no finding. The mapper now marks the route as reading customer data (path + SQL
 * table), the offline baseline names it, and a LOCAL code check (never sent) names the string-built SQL. Its safe twin
 * (signed in, owner-checked, parameterised) must stay quiet. Findings stay Suspected: nothing is attacked.
 */
import { test, after } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { runAppCheck, renderReport } from "../src/app/check-app.ts";
import { createAppMapper } from "../src/mapper/adapter.ts";
import { buildsSqlFromInput } from "../src/mapper/facts.ts";
import { prepare } from "../src/mapper/source.ts";
import { buildSummary } from "../src/brain/payload.ts";

const tmp = realpathSync(mkdtempSync(join(tmpdir(), "xwatch-023-")));
after(() => rmSync(tmp, { recursive: true, force: true }));
let n = 0;
function repo(files: Record<string, string>): string {
  const r = join(tmp, `repo${++n}`);
  for (const [f, body] of Object.entries(files)) { mkdirSync(join(r, f, ".."), { recursive: true }); writeFileSync(join(r, f), body); }
  const g = (...a: string[]) => execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", "-C", r, ...a]);
  g("init", "-q", "-b", "main"); g("add", "."); g("commit", "-q", "-m", "init");
  return r;
}
const PKG = JSON.stringify({ name: "toy", dependencies: { express: "4.21.0" } });

/** The exact shape from the readiness test (one line per route, as a stranger's first toy app writes it). */
const BAD = [
  "const express=require('express');const app=express();app.use(express.json());",
  "const db={query:async()=>[]};",
  "app.get('/api/users/:id',async(req,res)=>{res.json(await db.query('select * from users where id='+req.params.id))});",
  "app.listen(3000);",
].join("\n");
/** Its safe twin: signed in, owner-checked, parameterised. */
const SAFE = [
  "const express=require('express');const app=express();app.use(express.json());",
  "const db={query:async()=>[]};",
  "app.get('/api/users/:id',requireAuth,async(req,res)=>{res.json(await db.query('select * from users where id=$1 and owner_id=$2',[req.params.id,req.user.id]))});",
  "app.listen(3000);",
].join("\n");

async function offline(files: Record<string, string>) {
  const r = repo(files); const h = join(tmp, `home${++n}`);
  // no yes on this machine: nothing is sent; a throwing fetch proves no call is tried
  return runAppCheck(r, { env: { XWATCH_HOME: h }, mapper: createAppMapper(), fetch: async () => { throw new Error("no network in this test"); } });
}

test("the readiness shape: no sign-in + record by id + SQL joined with input -> two Suspected findings at index.js:3", async () => {
  const res = await offline({ "package.json": PKG, "index.js": BAD });
  const at = res.findings.filter((f) => f.method === "GET" && f.path === "/api/users/:id" && f.file === "index.js" && f.line === 3);
  assert.deepEqual(at.map((f) => f.cwe).sort(), ["CWE-306", "CWE-89"]);
  assert.ok(at.every((f) => f.sev === "high" && f.fix.length >= 2));
  const text = renderReport(res);
  assert.match(text, /Suspected weak spots: 2/);
  assert.ok(!/Confirmed/.test(text), "no exploit, no alert: never Confirmed");
  assert.equal(res.picture.customerData, 1);
});

test("its safe twin (signed in, owner-checked, parameterised) stays quiet", async () => {
  const res = await offline({ "package.json": PKG, "index.js": SAFE });
  assert.deepEqual(res.findings, []);
});

test("the SQL check never enters the payload: same route keys as schema v1, no code", async () => {
  const r = repo({ "package.json": PKG, "index.js": BAD });
  const m = createAppMapper();
  const built = buildSummary(await m.map(r), { repoTag: "0".repeat(32) });
  assert.equal(m.last!.localChecks.length, 1);
  const body = JSON.parse(built.body);
  assert.deepEqual(Object.keys(body.routes[0]).sort(), ["clientOnlyCheck", "guard", "h", "idempotency", "method", "ownerCheck", "rateLimited", "shape", "touches", "validatesInput"]);
  assert.deepEqual(body.routes[0].touches, ["personal_data"]);
  assert.equal(body.routes[0].guard, "none");
  assert.equal(body.routes[0].ownerCheck, "no");
  assert.ok(!/select|users|sql|index\.js/i.test(built.body));
});

test("buildsSqlFromInput: joined or untagged-template SQL with input fires; placeholders, tagged templates and constants do not", () => {
  const yes = [
    `db.query('select * from users where id='+req.params.id)`,
    `db.query("SELECT name FROM t WHERE a = '" + req.body.a + "'")`,
    "db.query(`select * from users where id = ${req.params.id}`)",
    "prisma.$queryRawUnsafe(`DELETE FROM posts WHERE id = ${req.query.id}`)",
    `db.execute("update users set name = '" + req.body.name + "' where id = 1")`,
    // fix round (review 16 Dec): a name set from request input, and SQL built into a variable first
    `const {id} = req.params; db.query("select * from users where id=" + id)`,
    `const q = "select * from users where id = " + req.params.id; db.query(q)`,
    // review finding 2: "return" before a template is not a tag
    "function q(){return `select * from users where id = ${req.params.id}`} db.query(q())",
    "const rows = await db.query(await `select * from t where id = ${req.params.id}`)",
    // review finding 3: a CTE and REPLACE INTO are SQL too
    "db.query(`WITH recent AS (SELECT * FROM orders) SELECT * FROM recent WHERE id = ${req.params.id}`)",
    `db.query("REPLACE INTO prefs (id, v) VALUES (" + req.body.id + ", 1)")`,
    // a wrapper whose name looks like a logger (handleError, trace) does not hide SQL built in the handler's body
    `handleError(async(req,res)=>{ const q = "select * from t where id=" + req.params.id; await db.query(q) })`,
    "trace(async function(req,res){ return db.query(`select * from t where id = ${req.params.id}`) })",
  ];
  const no = [
    `db.query('select * from users where id=$1',[req.params.id])`,
    "sql`select * from users where id = ${req.params.id}`",
    "prisma.$queryRaw`SELECT * FROM users WHERE id = ${req.params.id}`",
    `const greeting = 'hello ' + req.params.id`,
    `res.status(400).send('Please select a plan from the list: ' + req.body.plan)`,
    "res.send(`Select ${req.query.n} items from your cart`)",
    `db.query('Please select a plan from the list: ' + req.body.plan)`,
    // review finding 1 (high): parameterised SQL split over lines, a constant table name, SQL text only logged
    `db.query("SELECT id, total FROM orders " +\n         "WHERE id = $1 AND owner_id = $2", [req.params.id, req.user.id])`,
    `db.query("SELECT * FROM " + TABLE + " WHERE id = $1", [req.params.id])`,
    "db.query(`SELECT * FROM ${TABLE} WHERE id = $1`, [req.params.id])",
    `console.log("select * from users where id=" + req.params.id); db.query("select * from users where id = $1", [req.params.id])`,
    `log('select * from users where id=' + req.params.id); db.query('select 1 from t where id = ?', [req.params.id])`,
    `logger.info("SELECT * FROM users WHERE id = " + req.params.id); db.query("SELECT 1")`,
    `throw new Error("select * from users where id=" + req.params.id); db.query("SELECT 1")`,
    `db.query("SELECT * FROM users WHERE id = " + Number(req.params.id))`,
    `db.query("SELECT * FROM users WHERE id = " + mysql.escape(req.params.id))`,
    `const limit = 10; db.query("SELECT * FROM t WHERE a = $1 LIMIT " + limit, [req.query.a])`,
  ];
  const run = (c: string) => { const s = prepare(c); return buildsSqlFromInput(s.code, s.masked); }; // the mapper's own masking
  for (const c of yes) assert.equal(run(c), true, c);
  for (const c of no) assert.equal(run(c), false, c);
  assert.equal(run(`db.query('select 1 from t' + x)`), false, "no request input read: quiet");
});

/** The reviewer's three cases end to end: a signed-in, owner-checked Express route must stay quiet. */
const QUIET_ROUTES = [
  ["multi-line parameterised", `const r = await db.query("SELECT id, total FROM orders " +\n    "WHERE id = $1 AND owner_id = $2", [req.params.id, req.user.id]);`],
  ["constant table name", `const r = await db.query("SELECT * FROM " + TABLE + " WHERE id = $1 AND owner_id = $2", [req.params.id, req.user.id]);`],
  ["log line next to a safe query", `console.log("select * from orders where id=" + req.params.id);\n  const r = await db.query("select * from orders where id = $1 and owner_id = $2", [req.params.id, req.user.id]);`],
] as const;
for (const [name, body] of QUIET_ROUTES) {
  test(`end to end, signed in + owner-checked: ${name} stays quiet`, async () => {
    const src = [
      "const express=require('express');const app=express();const TABLE='orders';",
      "const db={query:async()=>[]};",
      `app.get('/api/orders/:id',requireAuth,async(req,res)=>{\n  ${body}\n  res.json(r);\n});`,
      "app.listen(3000);",
    ].join("\n");
    const res = await offline({ "package.json": PKG, "index.js": src });
    assert.deepEqual(res.findings.map((f) => f.cwe), []);
  });
}

test("end to end: the same route with input joined into the SQL still fires CWE-89", async () => {
  const src = [
    "const express=require('express');const app=express();",
    "const db={query:async()=>[]};",
    "app.get('/api/orders/:id',requireAuth,async(req,res)=>{\n  const r = await db.query(\"SELECT id, total FROM orders \" +\n    \"WHERE id = \" + req.params.id + \" AND owner_id = $1\", [req.user.id]);\n  res.json(r);\n});",
    "app.listen(3000);",
  ].join("\n");
  const res = await offline({ "package.json": PKG, "index.js": src });
  assert.deepEqual(res.findings.map((f) => f.cwe), ["CWE-89"]);
});

test("review finding 8: English naming a people table in a message does not tag customer data; SQL naming one does", async () => {
  const { handlerFacts } = await import("../src/mapper/facts.ts");
  const sig = { globalGuard: false, globalRateLimit: false, rateLimitAnywhere: false, supabaseData: false } as never;
  const facts = (body: string) => { const s = prepare(body); return handlerFacts({ code: s.code, masked: s.masked, wrappers: "", imports: [], shape: ["lit:other"], segments: ["api", "things"], bodyKnown: true, method: "POST" } as never, sig); };
  assert.ok(!facts(`await db.query("UPDATE things SET a = $1", [1]); res.status(500).send("Failed to update users")`).touches.includes("personal_data"));
  assert.ok(facts(`await db.query("SELECT id " + "FROM users WHERE id = $1", [1])`).touches.includes("personal_data"));
});
