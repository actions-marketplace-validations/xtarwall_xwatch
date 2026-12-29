/**
 * W13A-2 (XWATCH list 56, REVIEW-XW-PR45 X2/X3 LOWs): a Python `__init__` calling `super().__init__(h)` into a base whose
 * constructor runs a command, a dataclass `__post_init__` and a `__new__` that run one were QUIET (main too). Now followed
 * (HIT) or listed; a base / hook that only stores values stays quiet.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mapFiles, type MapResult } from "../src/mapper/map.ts";

type F = { path: string; text: string };
const out = (r: MapResult, path = "/x") => {
  const k = r.localChecks.filter((c) => c.path === path).map((c) => c.kind);
  const s = r.localSkipped.filter((x) => x.path === path).map((x) => x.reason);
  return k.length ? `HIT(${[...new Set(k)].sort().join(",")})` : s.includes("calls_unread") ? "LISTED" : "QUIET";
};
const req: F = { path: "requirements.txt", text: "flask\n" }, init: F = { path: "app/__init__.py", text: "" };
const view = (head: string, call: string): F => ({ path: "app/views.py", text: `from flask import Flask, request\n${head}\napp = Flask(__name__)\n\n@app.get("/x")\ndef x():\n    h = request.args.get("h")\n    return str(${call})\n` });
const base = (body: string): F => ({ path: "app/base.py", text: `import os\nfrom flask import request\n${body}\n` });
const BI = `class Base:\n    def __init__(self, h):\n        os.system("ping " + h)\n`;
const BG = `class Base:\n    def __init__(self):\n        os.system("ping " + request.args.get("h"))\n`;
const BS = `class Base:\n    def __init__(self, h):\n        self.h = h\n`;
const child = (sup: string, arg = "h") => `class Child(Base):\n    def __init__(self${arg ? ", " + arg : ""}):\n        ${sup}\n`;
const LOUD = (v: string) => v === "LISTED" || v.startsWith("HIT(");

test("W13A-2: super().__init__ runs the base constructor (other file, same file, zero-arg, super(C, self))", () => {
  assert.equal(out(mapFiles([req, init, base(BI), view("from app.base import Base\n" + child("super().__init__(h)"), "Child(h)")])), "HIT(cmd_injection)");
  assert.equal(out(mapFiles([req, init, base(BG), view("from app.base import Base\n" + child("super().__init__()", ""), "Child()")])), "HIT(cmd_injection)");
  assert.equal(out(mapFiles([req, init, base(BI), view("from app.base import Base\n" + child("super(Child, self).__init__(h)"), "Child(h)")])), "HIT(cmd_injection)");
  assert.equal(out(mapFiles([req, init, view("import os\n" + BI + child("super().__init__(h)"), "Child(h)")])), "HIT(cmd_injection)");
});
test("W13A-2: dataclass __post_init__ and __new__ that run a command are followed or listed", () => {
  assert.ok(LOUD(out(mapFiles([req, init, view("import os\nfrom dataclasses import dataclass\n@dataclass\nclass P:\n    h: str\n    def __post_init__(self):\n        os.system(\"ping \" + self.h)\n", "P(h)")]))));
  assert.equal(out(mapFiles([req, init, view("import os\nfrom dataclasses import dataclass\n@dataclass\nclass P:\n    def __post_init__(self):\n        os.system(\"ping \" + request.args.get(\"h\"))\n", "P()")])), "HIT(cmd_injection)");
  assert.equal(out(mapFiles([req, init, view("import os\nclass P:\n    def __new__(cls, h):\n        os.system(\"ping \" + h)\n        return super().__new__(cls)\n", "P(h)")])), "HIT(cmd_injection)");
  assert.equal(out(mapFiles([req, init, view("import os\nclass P:\n    def __init__(self, h):\n        self.h = h\n    def __new__(cls, h):\n        os.system(\"ping \" + h)\n        return object.__new__(cls)\n", "P(h)")])), "HIT(cmd_injection)");
});
test("W13A-2: quiet twin: a base that only stores values stays quiet", () => {
  assert.equal(out(mapFiles([req, init, base(BS), view("from app.base import Base\n" + child("super().__init__(h)"), "Child(h)")])), "QUIET");
});
