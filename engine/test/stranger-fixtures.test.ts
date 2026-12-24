/**
 * The stranger test (24 Dec 2026) as a suite: one tiny app per stack with the same four holes, and a SAFE twin per
 * stack that must stay clean. Offline only (the brain endpoint is unreachable on purpose), so every finding here comes
 * from the public baseline or a local code check on this machine.
 *
 *   1. unauthenticated POST that changes a user's role            -> CWE-306 or CWE-285 on /admin/role
 *   2. request input reaching a shell                              -> CWE-78 on /api/ping
 *   3. request input used as the URL of an outbound request        -> CWE-918 on /api/preview
 *   4. unauthenticated GET by path id returning a person's record  -> CWE-306 (or CWE-639) on /api/users/<id>
 */
import { test, after } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { cpSync, mkdtempSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { runAppCheck, renderReport, type ReportFinding } from "../src/app/check-app.ts";

const FIX = join(import.meta.dirname, "fixtures", "stranger");
const tmp = realpathSync(mkdtempSync(join(tmpdir(), "xwatch-stranger-")));
after(() => rmSync(tmp, { recursive: true, force: true }));
const g = (cwd: string, ...a: string[]) => execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", "-C", cwd, ...a], { encoding: "utf8" });

let n = 0;
async function check(stack: string, twin: "vuln" | "safe") {
  const repo = join(tmp, `${stack}-${twin}-${++n}`);
  cpSync(join(FIX, stack, twin), repo, { recursive: true });
  g(repo, "init", "-q", "-b", "main"); g(repo, "add", "."); g(repo, "commit", "-q", "-m", "init");
  const r = await runAppCheck(repo, { env: { XWATCH_BRAIN_URL: "https://brain.example.invalid", XWATCH_HOME: join(tmp, `home${n}`), XWATCH_NO_TIPS: "1" }, iac: false });
  return r;
}

const HOLE_CWES = new Set(["CWE-78", "CWE-918", "CWE-306", "CWE-285", "CWE-639", "CWE-22", "CWE-89"]);
const on = (fs: readonly ReportFinding[], path: RegExp, cwes: string[]) => fs.some((f) => path.test(f.path) && cwes.includes(f.cwe));

const STACKS: { stack: string; framework: RegExp }[] = [
  { stack: "express", framework: /^Express/ },
  { stack: "flask", framework: /^Flask/ },
  { stack: "fastapi", framework: /^FastAPI/ },
  { stack: "go-nethttp", framework: /^Go net\/http/ },
  { stack: "go-gin", framework: /^Gin/ },
  { stack: "spring", framework: /^Spring/ },
  { stack: "laravel", framework: /^Laravel/ },
  { stack: "sinatra", framework: /^Sinatra/ },
  { stack: "axum", framework: /^Axum/ },
  { stack: "aspnet", framework: /^ASP\.NET Core/ },
  // XW8: every framework the packs map now has its own four-hole app and safe twin
  { stack: "go-chi", framework: /^chi/ },
  { stack: "go-echo", framework: /^Echo/ },
  { stack: "go-fiber", framework: /^Fiber/ },
  { stack: "django", framework: /^Django/ },
  { stack: "symfony", framework: /^Symfony/ },
  { stack: "ktor", framework: /^Ktor/ },
  { stack: "actix", framework: /^Actix Web/ },
  { stack: "rails", framework: /^Rails/ },
  { stack: "aspnet-controllers", framework: /^ASP\.NET Core/ },
];

for (const { stack, framework } of STACKS) {
  test(`${stack}: the four holes are named`, async () => {
    const r = await check(stack, "vuln");
    const fs = r.findings;
    const where = () => "\n" + renderReport(r);
    assert.ok(on(fs, /^\/admin\/role$/, ["CWE-306", "CWE-285"]), `unauth admin role change missed${where()}`);
    assert.ok(on(fs, /^\/api\/ping$/, ["CWE-78"]), `command injection missed${where()}`);
    assert.ok(on(fs, /^\/api\/preview$/, ["CWE-918"]), `SSRF missed${where()}`);
    assert.ok(on(fs, /^\/api\/users\//, ["CWE-306", "CWE-639"]), `unauth personal-data read missed${where()}`);
    for (const f of fs.filter((x) => x.cwe === "CWE-78" || x.cwe === "CWE-918")) {
      assert.equal(f.origin, "local");
      assert.equal(f.sev, "high");
      assert.equal(f.xguardKind, true);
      assert.match(f.title, /^This route looks like/);
    }
    assert.match(r.picture.framework, framework);
    assert.ok(r.picture.customerData >= 1, `customer-data count is 0${where()}`);
  });

  test(`${stack}: the safe twin has no HIGH finding; its allow-listed fetch is shown as Possible`, async () => {
    const r = await check(stack, "safe");
    const high = r.findings.filter((f) => f.sev === "high" || f.sev === "critical");
    assert.deepEqual(high.map((f) => `${f.method} ${f.path} ${f.cwe}`), [], renderReport(r));
    // a guard never clears a local finding (XW5): the allow-list check before the fetch makes it Possible, with where
    const possible = r.findings.filter((f) => HOLE_CWES.has(f.cwe));
    assert.deepEqual(possible.map((f) => `${f.path} ${f.cwe} ${f.sev}`), ["/api/preview CWE-918 medium"], renderReport(r));
    assert.match(possible[0].title, /Possible: a check was seen at [^ ]+:\d+; confirm it covers this call\.$/, renderReport(r));
    assert.ok(r.checked >= 4, `only ${r.checked} routes checked\n${renderReport(r)}`);
  });
}

test("go net/http: a handler without a method pattern is checked as answering every method", async () => {
  const r = await check("go-nethttp", "vuln");
  assert.equal(r.notAssessed.filter((a) => /every method/.test(a.reason)).length, 0, renderReport(r));
  const ping = r.findings.find((f) => f.path === "/api/ping" && f.cwe === "CWE-78");
  assert.ok(ping && /answers every method, including POST/.test(ping.title), renderReport(r));
});
