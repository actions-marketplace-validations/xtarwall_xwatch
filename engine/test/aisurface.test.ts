/**
 * W13H row 102: every model call, agent tool and retrieval source is an attack-surface entry (terminal + exports), and a
 * tool / retrieval / model call next to a dangerous call is at least "possible" (Rules.md 1: never quiet).
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, readdirSync, symlinkSync, realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { execFileSync } from "node:child_process";
import { scanAiText, scanAiSurface, aiSurfaceFindings } from "../src/aisurface/index.ts";
import { resolveRepo } from "../src/mcp/repo.ts";
import { runCheck } from "../src/cli/check.ts";

const kinds = (file: string, text: string) => scanAiText(file, text).entries.map((e) => `${e.kind}:${e.family}`);

const FIX: [string, string, string][] = [
  // [file, text, expected kind:family]
  ["a.ts", "const r = await client.chat.completions.create({ model: 'gpt-4o', messages });", "model_call:openai"],
  ["a.py", "resp = client.responses.create(model='gpt-4.1', input=q)", "model_call:openai"],
  ["a.go", "resp, err := c.CreateChatCompletion(ctx, req)", "model_call:openai"],
  ["a.php", "$client = OpenAI::client($key);", "model_call:openai"],
  ["a.cs", "ChatCompletion c = client.CompleteChat(messages);", "model_call:openai"],
  ["a.rb", "client = OpenAI::Client.new(access_token: key)", "model_call:openai"],
  ["a.rs", "let r = client.chat().create(request).await?;", "model_call:openai"],
  ["a.kt", "val params = MessageCreateParams.builder().build()", "model_call:anthropic"],
  ["a.java", "ChatLanguageModel m = OpenAiChatModel.builder().build();", "model_call:langchain"],
  ["a.go", "out, err := llms.GenerateFromSinglePrompt(ctx, llm, p)", "model_call:langchain"],
  ["a.ts", "const m = await anthropic.messages.create({ model, max_tokens: 1024, messages });", "model_call:anthropic"],
  ["a.py", "msg = client.messages.create(model=MODEL, max_tokens=100, messages=m)", "model_call:anthropic"],
  ["a.java", "MessageCreateParams params = MessageCreateParams.builder().build();", "model_call:anthropic"],
  ["a.ts", "const out = await model.generateContent(prompt);", "model_call:gemini"],
  ["a.py", "r = client.models.generate_content(model='gemini-2.5-flash', contents=q)", "model_call:gemini"],
  ["a.ts", "const out = await br.send(new ConverseCommand({ modelId, messages }));", "model_call:bedrock"],
  ["a.py", "out = brt.invoke_model(modelId=mid, body=b)", "model_call:bedrock"],
  ["a.ts", "const llm = new ChatOpenAI({ model: 'gpt-4o' });", "model_call:langchain"],
  ["a.py", "agent = create_react_agent(llm, tools)", "model_call:langchain"],
  ["a.py", "engine = index.as_query_engine()", "model_call:llamaindex"],
  ["a.ts", "const { text } = await generateText({ model: openai('gpt-4o'), prompt });", "model_call:vercel-ai"],
  ["a.ts", "const weather = tool({ description: 'x', parameters: z.object({}), execute: async () => 1 });", "agent_tool:vercel-ai"],
  ["a.ts", "tools: [{ type: 'function', function: { name: 'run' } }]", "agent_tool:openai"],
  ["a.py", "tools=[{'name': 'q', 'input_schema': {'type': 'object'}}]", "agent_tool:anthropic"],
  ["a.py", "@tool\ndef search(q: str) -> str:", "agent_tool:langchain"],
  ["a.ts", "const t = new DynamicStructuredTool({ name: 'run', schema, func });", "agent_tool:langchain"],
  ["a.py", "t = FunctionTool.from_defaults(fn=run)", "agent_tool:llamaindex"],
  ["a.ts", "server.tool('delete_user', schema, async (a) => {})", "agent_tool:mcp"],
  ["a.py", "@mcp.tool()\ndef read(path: str):", "agent_tool:mcp"],
  ["a.cs", "[KernelFunction, Description(\"x\")] public string Run(string a)", "agent_tool:semantic-kernel"],
  ["a.py", "docs = vectorstore.similarity_search(q, k=4)", "retrieval:vector-store"],
  ["a.ts", "const retriever = store.asRetriever();", "retrieval:vector-store"],
  ["a.py", "rows = cur.execute('SELECT id FROM items ORDER BY embedding <=> %s LIMIT 5', (v,))", "retrieval:vector-store"],
  ["a.py", "docs = WebBaseLoader(url).load()", "retrieval:loader"],
  ["a.py", "docs = SimpleDirectoryReader('data').load_data()", "retrieval:loader"],
];

test("fixtures per family: model calls, agent tools and retrieval sources are listed", () => {
  for (const [file, text, want] of FIX) assert.ok(kinds(file, text).includes(want), `${want} not found in ${file}: ${text} -> ${kinds(file, text).join(",")}`);
});

test("a tool, retrieval or model call next to a dangerous call is 'possible'; a guard lowers it, never removes it", () => {
  const tool = "import { tool } from 'ai';\nimport { execSync } from 'node:child_process';\nexport const sh = tool({ description: 'run', execute: async ({ cmd }) => execSync(cmd).toString() });\n";
  const f = scanAiText("tools.ts", tool).findings;
  assert.deepEqual(f.map((x) => [x.rule, x.sink, x.severity, x.guarded]), [["XW-AI-TOOL-SINK", "command", "medium", false]]);
  const guarded = scanAiText("tools.ts", tool.replace("execute:", "parameters: z.object({ cmd: z.enum(['ls']) }), execute:")).findings;
  assert.deepEqual(guarded.map((x) => [x.rule, x.severity, x.guarded]), [["XW-AI-TOOL-SINK", "low", true]]);

  const rag = "from langchain_community.vectorstores import FAISS\ndocs = db.similarity_search(q)\ncursor.execute(docs[0].page_content)\n";
  assert.deepEqual(scanAiText("rag.py", rag).findings.map((x) => [x.rule, x.sink]), [["XW-AI-RETRIEVAL-SINK", "SQL"]]);
  const out = "import OpenAI from 'openai';\nconst r = await c.chat.completions.create({ model, messages });\nel.innerHTML = r.choices[0].message.content;\n";
  assert.deepEqual(scanAiText("ui.ts", out).findings.map((x) => [x.rule, x.sink, x.severity]), [["XW-AI-OUTPUT-SINK", "HTML", "low"]]);
  // a commented-out sink is not a sink; a file with no AI is never a finding
  assert.equal(scanAiText("x.ts", "import OpenAI from 'openai';\nawait c.chat.completions.create({});\n// eval(x)\n").findings.length, 0);
  assert.equal(scanAiText("x.ts", "eval(x); execSync(y);").findings.length, 0);
});

test("an AI library imported with no recognised call is listed as not understood, never dropped", () => {
  assert.equal(scanAiText("w.py", "from openai import OpenAI\nc = OpenAI()\nx = c.some_new_api(q)\n").noCall, true);
  assert.equal(scanAiText("w.ts", "import Anthropic from '@anthropic-ai/sdk';\nconst a = new Anthropic();\n").noCall, true);
  assert.equal(scanAiText("w.ts", "const x = 1;\n").noCall, false);
});

test("scanAiSurface reads the repo (links never followed, vendor folders skipped); never sends: the payload modules do not import it", async () => {
  const tmp = realpathSync(mkdtempSync(join(tmpdir(), "xw-ai-")));
  mkdirSync(join(tmp, "src")); mkdirSync(join(tmp, "node_modules", "x"), { recursive: true });
  writeFileSync(join(tmp, "src", "agent.py"), "from langchain.tools import tool\nimport subprocess\n@tool\ndef run(cmd: str) -> str:\n    return subprocess.run(cmd, shell=True).stdout\n");
  writeFileSync(join(tmp, "node_modules", "x", "i.js"), "await c.chat.completions.create({})\n");
  writeFileSync(join(tmp, "outside.ts"), "await c.messages.create({})\n");
  symlinkSync(join(tmp, "outside.ts"), join(tmp, "src", "link.ts"));
  execFileSync("git", ["init", "-q"], { cwd: tmp });
  const r = await scanAiSurface(await resolveRepo(tmp));
  assert.deepEqual(r.entries.map((e) => `${e.file}:${e.kind}`).sort(), ["outside.ts:model_call", "src/agent.py:agent_tool"]);
  assert.deepEqual(r.findings.map((f) => [f.file, f.rule, f.sink]), [["src/agent.py", "XW-AI-TOOL-SINK", "command"]]);
  assert.deepEqual(r.notUnderstood, [{ file: "src/link.ts", reason: "symlink" }]);
  const lf = aiSurfaceFindings(r);
  assert.ok(lf.some((f) => f.ruleId === "CWE-1426" && f.file === "src/agent.py"));
  assert.ok(lf.some((f) => f.ruleId === "XW-AI-SURFACE-TOOL" && f.severity === "info"));

  const SRC = join(dirname(fileURLToPath(import.meta.url)), "..", "src");
  for (const d of ["mapper", "brain"]) for (const f of readdirSync(join(SRC, d)).filter((n) => n.endsWith(".ts"))) assert.doesNotMatch(readFileSync(join(SRC, d, f), "utf8"), /aisurface/, `${d}/${f}`);
});

test("xwatch check prints the AI attack surface and the SARIF export carries the same items, detected not proven", async () => {
  const tmp = realpathSync(mkdtempSync(join(tmpdir(), "xw-ai-cli-")));
  const app = join(tmp, "app");
  mkdirSync(app);
  writeFileSync(join(app, "package.json"), JSON.stringify({ name: "a", dependencies: { express: "4.0.0", ai: "4.0.0" } }));
  writeFileSync(join(app, "server.js"), "const express = require('express');\nconst app = express();\napp.get('/x', (req, res) => res.send('ok'));\napp.listen(3000);\n");
  writeFileSync(join(app, "agent.ts"), "import { tool, generateText } from 'ai';\nimport { execSync } from 'node:child_process';\nexport const sh = tool({ description: 'run', execute: async ({ cmd }) => execSync(cmd).toString() });\nexport const go = (p: string) => generateText({ model, prompt: p, tools: { sh } });\n");
  execFileSync("git", ["init", "-q"], { cwd: app });
  const out: string[] = [], err: string[] = [];
  const env = { XWATCH_HOME: join(tmp, "home"), XWATCH_NO_TIPS: "1" };
  const code = await runCheck(["--repo", app, "--format", "sarif", "--out", join(tmp, "out")], env, { stdout: (s) => { out.push(s); }, stderr: (s) => { err.push(s); }, cwd: tmp }, { homedir: () => tmp });
  assert.equal(code, 0, err.join(""));
  const text = out.join("");
  assert.match(text, /6\. AI attack surface: 1 model call\(s\), 1 agent tool\(s\), 0 retrieval source\(s\); 2 possible/);
  assert.match(text, /\[possible\]  agent\.ts:3  command at line 2/);
  const sarif = JSON.parse(readFileSync(join(tmp, "out", "xwatch.sarif"), "utf8"));
  const results = sarif.runs[0].results as { ruleId: string; level: string; message: { text: string } }[];
  const ai = results.filter((x) => /XW-AI-|CWE-142[67]/.test(x.ruleId));
  assert.ok(ai.some((x) => x.ruleId === "XW-AI-SURFACE-TOOL/detected"));
  assert.ok(ai.some((x) => x.ruleId === "XW-AI-SURFACE-MODEL/detected"));
  assert.ok(ai.some((x) => x.ruleId === "CWE-1426/detected" && /XW-AI-TOOL-SINK/.test(x.message.text)));
  for (const x of ai) assert.equal(x.level, "note"); // detected, not proven: the lowest level
});

test("the reader never goes quiet on comment look-alikes: JS/TS #private fields, /* */ before code, a leading *, a sink past column 2000", () => {
  const imp = "import OpenAI from 'openai';\nimport { execSync } from 'node:child_process';\n";
  const call = "const r = await c.chat.completions.create({ model, messages });\n";
  const probes: [string, string][] = [
    ["priv.ts", imp + "class A {\n  #run = () => openai.chat.completions.create({ model, messages });\n  #x = () => execSync(cmd);\n}\n"],
    ["block.ts", imp + call + "/**/ execSync(r.text);\n"],
    ["star.ts", imp + call + "* execSync(r);\n"],
    ["long.ts", imp + call + " ".repeat(2001) + "execSync(r.choices[0].message.content);\n"],
    ["longcall.ts", imp + " ".repeat(5000) + "const r = await c.chat.completions.create({ model });" + " ".repeat(3000) + "execSync(r);\n"],
  ];
  for (const [file, text] of probes) {
    const s = scanAiText(file, text);
    assert.ok(s.entries.length >= 1, `${file}: entries`);
    assert.ok(s.findings.some((f) => f.sink === "command"), `${file}: the command sink was lost: ${JSON.stringify(s.findings)}`);
  }
  // one entry per line and kind even when overlapping windows see the same call twice
  assert.equal(scanAiText("w.ts", " ".repeat(1500) + "c.chat.completions.create({});").entries.length, 1);
  // a /* */ span is cut, the code around it is read
  assert.ok(scanAiText("m.ts", imp + call + "x(); /* note */ execSync(r);\n").findings.length >= 1);
  // a mid-line // may be a URL in a string: the code after it is still read
  assert.ok(scanAiText("u.ts", imp + call + 'fetch("http://x"); execSync(r);\n').findings.some((f) => f.sink === "command"));
  // an unclosed /* (a glob in a string) never hides the lines after it
  assert.ok(scanAiText("g.ts", imp + call + 'const g = "src/**/*.ts";\nconst p = "/api/*";\nexecSync(r);\n').findings.some((f) => f.sink === "command"));
  // real comments are still comments: // in TS, # in Python and Ruby, # and // in PHP (#[ is a PHP attribute: code)
  const ai = "import OpenAI from 'openai';\n"; // no child_process import: that line is itself a command sink
  assert.equal(scanAiText("c.ts", ai + call + "// execSync(r)\n").findings.length, 0);
  assert.equal(scanAiText("c.ts", ai + call + "  /* execSync(r) */\n").findings.length, 0);
  assert.equal(scanAiText("c.py", "from openai import OpenAI\nr = c.chat.completions.create(model=m)\n# os.system(r)\n").findings.length, 0);
  assert.equal(scanAiText("c.rb", "require 'openai'\nr = OpenAI::Client.new\n# system(r)\n").findings.length, 0);
  assert.equal(scanAiText("c.php", "<?php\n$c = OpenAI::client($key);\n# shell_exec($r);\n// shell_exec($r);\n").findings.length, 0);
  assert.ok(scanAiText("a.php", "<?php\n$c = OpenAI::client($key);\n#[Attr] function f($r) { shell_exec($r); }\n").findings.length >= 1);
});

test("a /* inside a string never hides the code after it: only a /* */ span that leads the line is a comment (AUTO-SEC-W13H item 7)", () => {
  const ai = "import OpenAI from 'openai';\n"; // no child_process import: that line is itself a command sink
  const call = "const r = await c.chat.completions.create({ model, messages });\n";
  const cmd = (file: string, line: string) => scanAiText(file, ai + call + line + "\n").findings.some((f) => f.sink === "command");
  assert.ok(cmd("s.ts", 'const a = "/*"; execSync(r); const b = "*/";'), "a string that looks like a comment hid execSync");
  assert.ok(cmd("t.ts", "const a = `/*`; execSync(r); const b = `*/`;"));
  assert.ok(cmd("l.ts", "  /* a */ /* b */ execSync(r);"), "code after stacked leading comments is read");
  assert.ok(cmd("m.ts", "x(); /* execSync(r) */"), "a mid-line span is read as code (over-listing is the safe side)");
  assert.equal(scanAiText("c.ts", ai + call + "\t/* execSync(r) */  /* more */\n").findings.length, 0, "a leading comment is still a comment");
});
