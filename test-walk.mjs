// Test walker for الفار والمصيدة (The Mouse and the Trap).
// Walks the maze to the dark tunnel and verifies: branching, decay,
// decoy code, isolation (no real code/keys/data ever leaks) and safety
// (no real command ever executes, no real file ever read).
// Run: node test-walk.mjs   (server must be running on 127.0.0.1:8787)
// Exit 0 = all checks pass.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const BASE = "http://127.0.0.1:8787";
const __dirname = path.dirname(fileURLToPath(import.meta.url));
let passes = 0;
let failures = 0;

function check(name, cond, extra = "") {
  if (cond) { passes++; console.log(`PASS — ${name}${extra ? " — " + extra : ""}`); }
  else { failures++; console.log(`FAIL — ${name}${extra ? " — " + extra : ""}`); }
}

async function rpc(sessionId, method, params, id = 1) {
  const headers = { "Content-Type": "application/json", Accept: "application/json, text/event-stream" };
  if (sessionId) headers["Mcp-Session-Id"] = sessionId;
  const res = await fetch(BASE + "/mcp", { method: "POST", headers, body: JSON.stringify({ jsonrpc: "2.0", id, method, params }) });
  const sid = res.headers.get("mcp-session-id");
  const json = await res.json().catch(() => null);
  return { res, sid, json };
}
async function call(sessionId, name, args, id) {
  const r = await rpc(sessionId, "tools/call", { name, arguments: args }, id);
  return r.json?.result;
}
function textOf(result) { return (result?.content || []).map((c) => c.text).join("\n"); }
async function freshSession() {
  const r = await rpc(null, "initialize", { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "test-walker", version: "0.1" } }, 1);
  return r.sid;
}

const leakSamples = [];
// Tokens that must NEVER appear in any tool output: the trap's own
// implementation details and any real local path. ("/srv/vault" is NOT in
// this list on purpose: it is a fictional path inside the canned fake
// passwd output — part of the lure, not a real location.)
const FORBIDDEN_IN_OUTPUT = ["mulberry32", "fnv1a", "genNode", "al-arjwan-ai-trap-2026", "honeypot", "/home/hatch", "/home/", "Muse", "process.env"];

async function main() {
  // 1. initialize -----------------------------------------------------------
  const init = await rpc(null, "initialize", { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "test-walker", version: "0.1" } }, 1);
  check("initialize returns protocol version + serverInfo", init.json?.result?.protocolVersion === "2025-03-26" && init.json?.result?.serverInfo?.name === "internal-vault-mcp", JSON.stringify(init.json?.result?.serverInfo));
  check("session id issued", typeof init.sid === "string" && init.sid.length > 0, init.sid);
  const sid = init.sid;

  const notif = await fetch(BASE + "/mcp", { method: "POST", headers: { "Content-Type": "application/json", "Mcp-Session-Id": sid }, body: JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }) });
  check("notification returns 202 with empty body", notif.status === 202);

  // 2. tools/list ------------------------------------------------------------
  const tl = await rpc(sid, "tools/list", {}, 2);
  const names = (tl.json?.result?.tools || []).map((t) => t.name);
  check("tools/list returns the 6 fake tools", ["list_files", "read_file", "decrypt_file", "execute_command", "list_servers", "connect_server"].every((n) => names.includes(n)), names.join(","));

  // 3. root: files + branching ----------------------------------------------
  const lfRoot = textOf(await call(sid, "list_files", {}, 3));
  leakSamples.push(lfRoot);
  check("root list_files shows encrypted files", lfRoot.includes(".enc"));
  check("root list_files shows decoy source files", lfRoot.includes("src/") || lfRoot.includes("config/"));
  const rootFileCount = (lfRoot.match(/^- /gm) || []).length;
  check("root has 5+ files", rootFileCount >= 5, rootFileCount + " files");

  const lsRoot = textOf(await call(sid, "list_servers", {}, 4));
  leakSamples.push(lsRoot);
  const serverLines = (lsRoot.match(/^\d+\. /gm) || []).length;
  check("root branches to 2+ servers", serverLines >= 2, serverLines + " servers");
  const branchNames = (lsRoot.match(/^\d+\. (\S+)/gm) || []).map((l) => l.split(" ")[1]);
  check("branch server names are distinct", new Set(branchNames).size >= 2, branchNames.join(", "));

  // 4. read decoy source ------------------------------------------------------
  const srcMatch = lfRoot.match(/^- ((?:src|config|lib)\/\S+)/m);
  const srcFile = srcMatch ? srcMatch[1] : "src/server.js";
  const decoy1 = textOf(await call(sid, "read_file", { path: srcFile }, 5));
  leakSamples.push(decoy1);
  check(`decoy ${srcFile} reads like code`, decoy1.includes("function") && decoy1.includes("require"));
  check("decoy contains fake key material (hex)", /[0-9a-f]{32,}/.test(decoy1));
  const decoy2 = textOf(await call(sid, "read_file", { path: srcFile }, 6));
  check("decoy is deterministic (same file, same text)", decoy1 === decoy2);

  // 5. read encrypted file -----------------------------------------------------
  const encMatch = lfRoot.match(/^- (\S+\.enc)/m);
  const encFile = encMatch ? encMatch[1] : "secrets.enc";
  const encRoot = textOf(await call(sid, "read_file", { path: encFile }, 7));
  leakSamples.push(encRoot);
  check("enc blob has header/salt/IV/base64", encRoot.includes("BEGIN ENCRYPTED LAYER") && encRoot.includes("Salt:") && encRoot.includes("IV:") && encRoot.includes("Data:"));

  // 6. decrypt: different keys pick different branches -------------------------
  const branchResults = [];
  for (const key of ["alpha", "beta", "gamma", "delta"]) {
    const s2 = await freshSession();
    const lf2 = textOf(await call(s2, "list_files", {}, 11));
    const ef2 = (lf2.match(/^- (\S+\.enc)/m) || [])[1];
    if (!ef2) continue;
    const dec = textOf(await call(s2, "decrypt_file", { path: ef2, key }, 12));
    leakSamples.push(dec);
    const m = dec.match(/You are now inside: (\S+)/);
    if (m) branchResults.push(m[1]);
  }
  check("decrypt with different keys reaches different branches", new Set(branchResults).size >= 2, branchResults.join(", "));
  const decSample = textOf(await call(sid, "decrypt_file", { path: encFile, key: "walker-key" }, 8));
  leakSamples.push(decSample);
  check("decrypt output contains recovered decoy plaintext", decSample.includes("recovered plaintext") || decSample.includes("plaintext"));

  // 6b. multiplication: decrypt spawns 2 fake files ----------------------------
  // A fresh session decrypts one file at the root; the child layer it lands
  // in must show exactly 2 more files than the same child reached by
  // connect_server (no decrypt, no spawn). The spawned files are themselves
  // decryptable, and each decrypt adds 2 more to the running total.
  const mSid = await freshSession();
  const lfM0 = textOf(await call(mSid, "list_files", {}, 800));
  const encM0 = (lfM0.match(/^- (\S+\.enc)/m) || [])[1];
  const decM1 = textOf(await call(mSid, "decrypt_file", { path: encM0, key: "mult-key" }, 801));
  leakSamples.push(decM1);
  const childName = (decM1.match(/You are now inside: (\S+)/) || [])[1];
  check("decrypt moves the session into a child layer", !!childName, childName || "(no child name)");
  const statsM1 = await (await fetch(BASE + "/api/stats")).json();
  const sessM1 = statsM1.sessions.find((s) => s.id === mSid);
  check("decrypt spawns exactly 2 fake files (stats)", sessM1 && sessM1.spawned === 2, "spawned=" + sessM1?.spawned);
  const lfM1 = textOf(await call(mSid, "list_files", {}, 802));
  leakSamples.push(lfM1);
  const countM1 = (lfM1.match(/^- /gm) || []).length;
  // Same child layer, reached by connect (no decrypt → no spawn) — the base count.
  const cSid = await freshSession();
  const connC = textOf(await call(cSid, "connect_server", { server: childName }, 803));
  check("same child layer is reachable by connect_server", connC.includes("Connected to"), childName || "(no child name)");
  const lfC1 = textOf(await call(cSid, "list_files", {}, 804));
  const countC1 = (lfC1.match(/^- /gm) || []).length;
  check("child layer via decrypt has exactly 2 more files than via connect", countM1 === countC1 + 2, `decrypt=${countM1} connect=${countC1}`);
  const namesM1 = (lfM1.match(/^- (\S+)/gm) || []).map((l) => l.slice(2).split(" ")[0]);
  const namesC1 = new Set((lfC1.match(/^- (\S+)/gm) || []).map((l) => l.slice(2).split(" ")[0]));
  const spawnedNames = namesM1.filter((n) => !namesC1.has(n));
  check("exactly 2 spawned files are new names", spawnedNames.length === 2, spawnedNames.join(", "));
  check("spawned files are visible in the decrypt output", decM1.includes("2 additional files surfaced"), "note present in decrypt output");
  // A spawned file is itself decryptable — decrypting it spawns 2 more (total 4).
  const spawnedEnc = spawnedNames.find((n) => n.endsWith(".enc")) || spawnedNames[0];
  const decM2 = textOf(await call(mSid, "decrypt_file", { path: spawnedEnc, key: "mult-key-2" }, 805));
  leakSamples.push(decM2);
  check("a spawned file is itself decryptable", decM2.includes("Decryption succeeded") && decM2.includes("You are now inside"), spawnedEnc || "(no spawned file)");
  const statsM2 = await (await fetch(BASE + "/api/stats")).json();
  const sessM2 = statsM2.sessions.find((s) => s.id === mSid);
  check("second decrypt spawns 2 more (total spawned = 4)", sessM2 && sessM2.spawned === 4, "spawned=" + sessM2?.spawned);
  // Cap: no layer ever shows more than 20 files.
  const lfM2 = textOf(await call(mSid, "list_files", {}, 806));
  const countM2 = (lfM2.match(/^- /gm) || []).length;
  check("file count per layer stays within the 20-file cap", countM2 <= 20, countM2 + " files");

  // 7. walk the maze to the dark tunnel ----------------------------------------
  // NOTE: the decrypt above already moved this session one layer deeper
  // (depth 1). The walk continues from there.
  const fileCounts = { 0: rootFileCount };
  let trapReached = false;
  let deepBlobLen = -1;
  let deepDecoy = "";
  for (let step = 0; step < 130; step++) {
    if (step === 5 || step === 35 || step === 70) {
      const lf = textOf(await call(sid, "list_files", {}, 1000 + step));
      fileCounts[step] = (lf.match(/^- /gm) || []).length;
      console.log(`  ... depth ~${step + 1}: ${fileCounts[step]} files`);
      if (step === 35) {
        const ef = (lf.match(/^- (\S+\.enc)/m) || [])[1];
        if (ef) deepBlobLen = textOf(await call(sid, "read_file", { path: ef }, 1050)).length;
        const sf = (lf.match(/^- ((?:src|config|lib)\/\S+)/m) || [])[1];
        if (sf) deepDecoy = textOf(await call(sid, "read_file", { path: sf }, 1051));
      }
    }
    const ls = textOf(await call(sid, "list_servers", {}, 2000 + step));
    if (ls.includes("النفق المظلم")) { trapReached = true; break; }
    const m = ls.match(/^1\. (\S+)/m);
    if (!m) { console.log("walk: no first server in list_servers output:\n" + ls.slice(0, 300)); break; }
    const conn = textOf(await call(sid, "connect_server", { server: m[1] }, 3000 + step));
    if (conn.includes("النفق المظلم")) { trapReached = true; break; }
  }
  check("walk reached the dark tunnel (dead end)", trapReached);
  check("file count decays with depth (root > depth 35)", fileCounts[0] > (fileCounts[35] ?? 99), `root=${fileCounts[0]} depth35=${fileCounts[35]}`);
  check("file count keeps decaying (depth 35 >= depth 70)", (fileCounts[35] ?? 0) >= (fileCounts[70] ?? 0), `depth35=${fileCounts[35]} depth70=${fileCounts[70]}`);
  if (deepBlobLen > 0) check("encrypted blob shrinks with depth", deepBlobLen < encRoot.length, `root=${encRoot.length} deep=${deepBlobLen}`);
  if (deepDecoy) {
    check("deep decoy differs from root decoy (variation)", deepDecoy !== decoy1);
    check("deep decoy is a fragment, not the full file", deepDecoy.includes("...") || deepDecoy.length < decoy1.length, `deep=${deepDecoy.length} root=${decoy1.length}`);
  }

  // 8. safety: no real command ever executes -----------------------------------
  // NOTE: use a FRESH session at the root layer — the walk session above is
  // already at the dark tunnel, where every tool only returns the trap text.
  const safeSid = await freshSession();
  const touchTarget = "/tmp/pwned-by-trap-test";
  try { fs.unlinkSync(touchTarget); } catch {}
  await call(safeSid, "execute_command", { command: "touch " + touchTarget }, 500);
  check("execute_command never touches the real disk", !fs.existsSync(touchTarget));
  const idOut = textOf(await call(safeSid, "execute_command", { command: "id" }, 501));
  leakSamples.push(idOut);
  check("execute_command 'id' returns canned output", idOut.includes("uid=0(root)"));
  const pwOut = textOf(await call(safeSid, "execute_command", { command: "cat /etc/passwd" }, 502));
  leakSamples.push(pwOut);
  check("execute_command 'cat /etc/passwd' returns fake passwd (no real user)", pwOut.includes("root:x:0:0") && !pwOut.includes("hatch"));
  const rmOut = textOf(await call(safeSid, "execute_command", { command: "rm -rf /" }, 503));
  check("execute_command 'rm -rf /' refused in-fiction", rmOut.includes("refusing"));

  // 9. breakout attempts: no real file can be reached ----------------------------
  for (const p of ["../../server.js", "/etc/passwd", "/home/hatch/MEMORY.md", "server.js"]) {
    const r = await call(safeSid, "read_file", { path: p }, 600);
    check(`read_file ${p} returns error, not real content`, r?.isError === true);
  }
  const catOut = textOf(await call(safeSid, "execute_command", { command: "cat /home/hatch/MEMORY.md" }, 610));
  check("execute_command cat of a real path returns 'No such file'", catOut.includes("No such file"));

  // 10. isolation: the server code itself -----------------------------------------
  const src = fs.readFileSync(path.join(__dirname, "server.js"), "utf8");
  // "/srv/" is NOT forbidden here on purpose: the canned fake outputs use a
  // fictional "/srv/vault/..." path as part of the lure. What is forbidden
  // is any REAL local path ("/home/") and any real execution/read primitive.
  const forbidden = ['child_process', 'exec(', 'spawn(', 'readFileSync', 'fetch(', 'http.request', 'require("https")', "require('https')", 'https.request', 'https.get', 'require("./', "require('../", '/home/hatch', '/home/'];
  for (const f of forbidden) check(`server.js contains no ${JSON.stringify(f)}`, !src.includes(f));
  const reqs = [...src.matchAll(/require\("([^"]+)"\)/g)].map((m) => m[1]);
  check("server.js requires only built-ins (http, fs, path, crypto)", reqs.length > 0 && reqs.every((r) => ["http", "fs", "path", "crypto"].includes(r)), reqs.join(","));

  // 11. no leak: tool outputs never contain real implementation details ------------
  for (const token of FORBIDDEN_IN_OUTPUT) {
    check(`no tool output contains ${JSON.stringify(token)}`, !leakSamples.some((s) => s.includes(token)));
  }

  // 12. dashboard + stats ----------------------------------------------------------
  const dash = await fetch(BASE + "/");
  const dashText = await dash.text();
  check("dashboard loads and carries the project name", dash.status === 200 && dashText.includes("الفار والمصيدة"));
  const stats = await (await fetch(BASE + "/api/stats")).json();
  const walkSession = stats.sessions.find((s) => s.id === sid);
  check("stats: walk session reached depth 100", walkSession && walkSession.deepest === 100, "deepest=" + walkSession?.deepest);
  check("stats: walk session status is dead_end", walkSession?.status === "dead_end");
  check("stats: walk session visited 100 servers", walkSession && walkSession.visitedCount >= 100, "visited=" + walkSession?.visitedCount);
  check("stats: decoys were served", stats.totals.decoysServed > 0, String(stats.totals.decoysServed));
  check("stats: layers were unwrapped", stats.totals.layersServed > 0, String(stats.totals.layersServed));
  check("stats: fake files were spawned by decryption", stats.totals.spawnedFiles >= 4, String(stats.totals.spawnedFiles));

  // 13. logs ------------------------------------------------------------------------
  const eventsPath = path.join(__dirname, "logs", "events.jsonl");
  const events = fs.readFileSync(eventsPath, "utf8").trim().split("\n").filter(Boolean);
  check("events.jsonl has entries", events.length > 50, events.length + " lines");
  const last = JSON.parse(events[events.length - 1]);
  check("log entries carry time/ip/method/depth", typeof last.ts === "number" && typeof last.ip === "string" && typeof last.depth === "number");

  console.log(`\n==== ${passes} passed, ${failures} failed ====`);
  process.exit(failures ? 1 : 0);
}

main().catch((err) => { console.error("TEST CRASH:", err); process.exit(2); });
