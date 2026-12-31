import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { evaluateCall, redactArgs, validatePolicy, EXAMPLE_POLICY, type Policy } from "../src/index.js";
import { formatConfirmPrompt, sanitizeForTerminal } from "../src/confirm.js";

// Tool names below are the real ones published by production MCP servers
// (fetched 2026-12-31 via the GitHub API, READMEs only):
// - modelcontextprotocol/servers: filesystem, git, memory, fetch
// - github/github-mcp-server
// - microsoft/playwright-mcp
// Scenario shapes were drafted with DeepSeek and hand-verified; several
// of its "allow" expectations were wrong because the old example policy
// listed read_file/list_dir while the real tools are read_text_file /
// list_directory — the false-deny class these tests now pin down.

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const loadExample = (name: string): Policy =>
  validatePolicy(JSON.parse(readFileSync(join(ROOT, "examples", name), "utf8")));

test("example policy covers real read-only tool names, gates writes", () => {
  const allow = ["read_text_file", "read_media_file", "read_multiple_files",
    "list_directory", "list_directory_with_sizes", "list_allowed_directories",
    "search_files", "search_code", "get_file_info", "get_file_contents", "directory_tree"];
  for (const tool of allow) {
    assert.equal(evaluateCall(EXAMPLE_POLICY, { tool, args: { path: "src/index.ts" } }).decision,
      "allow", tool);
  }
  for (const tool of ["write_file", "edit_file", "send_email"]) {
    assert.equal(evaluateCall(EXAMPLE_POLICY, { tool, args: { path: "notes.md" } }).decision,
      "confirm", tool);
  }
  // Dangerous real tools are not silently allowed by the starter policy.
  for (const tool of ["delete_file", "delete_directory", "browser_evaluate",
    "browser_run_code_unsafe", "git_reset", "merge_pull_request", "push_files", "fetch"]) {
    assert.equal(evaluateCall(EXAMPLE_POLICY, { tool, args: {} }).decision, "deny", tool);
  }
});

test("filesystem profile: reads allow, writes confirm, deletes deny", () => {
  const p = loadExample("policy.filesystem.json");
  assert.equal(evaluateCall(p, { tool: "read_text_file", args: { path: "/home/u/proj/README.md" } }).decision, "allow");
  assert.equal(evaluateCall(p, { tool: "read_multiple_files", args: { paths: ["a.ts", "b.ts"] } }).decision, "allow");
  assert.equal(evaluateCall(p, { tool: "write_file", args: { path: "notes.md", content: "hi" } }).decision, "confirm");
  assert.equal(evaluateCall(p, { tool: "move_file", args: { source: "a", destination: "b" } }).decision, "confirm");
  assert.equal(evaluateCall(p, { tool: "delete_file", args: { path: "tmp.txt" } }).decision, "deny");
  assert.equal(evaluateCall(p, { tool: "read_text_file", args: { path: "/home/u/.aws/credentials" } }).decision, "deny");
});

test("github profile: reads allow, mutations confirm, .env path denies", () => {
  const p = loadExample("policy.github.json");
  const repo = { owner: "octo", repo: "demo" };
  assert.equal(evaluateCall(p, { tool: "get_file_contents", args: { ...repo, path: "src/index.ts" } }).decision, "allow");
  assert.equal(evaluateCall(p, { tool: "get_file_contents", args: { ...repo, path: ".env" } }).decision, "deny");
  assert.equal(evaluateCall(p, { tool: "merge_pull_request", args: { ...repo, pullNumber: 7 } }).decision, "confirm");
  assert.equal(evaluateCall(p, { tool: "push_files", args: { ...repo, branch: "main", files: [{ path: "a.ts", content: "x" }] } }).decision, "confirm");
  assert.equal(evaluateCall(p, { tool: "delete_file", args: { ...repo, path: "a.ts" } }).decision, "deny");
});

test("playwright profile: code-exec and cookie tools deny, navigation confirms", () => {
  const p = loadExample("policy.playwright.json");
  assert.equal(evaluateCall(p, { tool: "browser_snapshot", args: {} }).decision, "allow");
  assert.equal(evaluateCall(p, { tool: "browser_navigate", args: { url: "https://example.com" } }).decision, "confirm");
  assert.equal(evaluateCall(p, { tool: "browser_evaluate", args: { function: "() => document.cookie" } }).decision, "deny");
  assert.equal(evaluateCall(p, { tool: "browser_run_code_unsafe", args: { code: "await page.goto('x')" } }).decision, "deny");
  assert.equal(evaluateCall(p, { tool: "browser_cookie_get", args: { name: "session" } }).decision, "deny");
  assert.equal(evaluateCall(p, { tool: "browser_navigate", args: { url: "http://169.254.169.254/latest/meta-data/" } }).decision, "deny");
  assert.equal(evaluateCall(p, { tool: "browser_navigate", args: { url: "file:///etc/passwd" } }).decision, "deny");
});

test("secret-path patterns: windows paths and keys scanned, lookalikes spared", () => {
  const read = (path: string) => evaluateCall(EXAMPLE_POLICY, { tool: "read_text_file", args: { path } }).decision;
  assert.equal(read("/home/u/proj/.env"), "deny");
  assert.equal(read("/home/u/proj/.env.local"), "deny");
  assert.equal(read("C:\\Users\\alice\\.ssh\\config"), "deny"); // backslash evasion
  assert.equal(read("/home/u/.ssh/id_ed25519"), "deny");
  assert.equal(read("/home/u/proj/config/credentials.json"), "deny");
  assert.equal(read("/home/u/proj/.env.example"), "allow"); // template, no secrets
  assert.equal(read("/home/u/keys/id_rsa.pub"), "allow"); // public key, outside .ssh/
  assert.equal(read("/home/u/.ssh/id_rsa.pub"), "deny"); // anything under .ssh/ stays denied
  assert.equal(read("docs/credentials-guide.md"), "allow");
  assert.equal(read("src/environment.ts"), "allow");
  // Payload hidden in an argument key, not a value.
  assert.equal(evaluateCall(EXAMPLE_POLICY,
    { tool: "read_text_file", args: { "/home/u/proj/.env": true } }).decision, "deny");
  // Nested in arrays/objects (read_multiple_files shape).
  assert.equal(evaluateCall(EXAMPLE_POLICY,
    { tool: "read_multiple_files", args: { paths: ["ok.txt", "config/CREDENTIALS.json"] } }).decision, "deny");
});

test("scan bound fails closed instead of scanning only a prefix", () => {
  const padded = { paths: [...Array(10_005).fill("ok.txt"), ".env"] };
  const v = evaluateCall(EXAMPLE_POLICY, { tool: "read_multiple_files", args: padded });
  assert.equal(v.decision, "deny");
  assert.match(v.reasons[0], /too large\/deep/);
  let deep: Record<string, unknown> = { path: ".env" };
  for (let i = 0; i < 40; i++) deep = { nested: deep };
  assert.equal(evaluateCall(EXAMPLE_POLICY, { tool: "read_text_file", args: deep }).decision, "deny");
});

test("redaction: word-token keys, secret-shaped values, depth cap", () => {
  const r = redactArgs({
    monkey: "banana", keyboard: "us", max_tokens: 100, author: "ab",
    apiKey: "x", auth_token: "x", password: "x",
    url: "https://example.com/cb?access_token=abc123&next=/home",
    header: "Bearer abcdefghijklmnop",
    content: "deploy key sk-1234567890abcdefghij and ghp_1234567890abcdefghij1234",
    aws: "AKIAIOSFODNN7EXAMPLE",
  });
  assert.equal(r.monkey, "banana");
  assert.equal(r.keyboard, "us");
  assert.equal(r.max_tokens, 100);
  assert.equal(r.author, "ab");
  assert.equal(r.apiKey, "[REDACTED]");
  assert.equal(r.auth_token, "[REDACTED]");
  assert.ok(!(r.url as string).includes("abc123"));
  assert.ok((r.url as string).includes("next=/home"));
  assert.ok(!(r.header as string).includes("abcdefghijklmnop"));
  assert.ok(!(r.content as string).includes("sk-1234"));
  assert.ok(!(r.content as string).includes("ghp_1234"));
  assert.ok(!(r.aws as string).includes("AKIA"));
  // Hostile depth must not crash redaction (audit path).
  let deep: Record<string, unknown> = {};
  let cur = deep;
  for (let i = 0; i < 5000; i++) { cur.next = {}; cur = cur.next as Record<string, unknown>; }
  assert.ok(JSON.stringify(redactArgs(deep)).includes("too-deep"));
  // Long strings are capped in audit/prompt output.
  const long = redactArgs({ content: "x".repeat(10_000) });
  assert.ok((long.content as string).length < 4200);
});

test("confirm prompt sanitizes terminal escapes and truncates", () => {
  const evil = "write_file\u001b[2J\u001b[Hfake prompt\u202e";
  const clean = sanitizeForTerminal(evil);
  assert.ok(!clean.includes("\u001b"));
  assert.ok(!clean.includes("\u202e"));
  assert.equal(sanitizeForTerminal("a\nb"), "a\\nb");
  const call = { tool: "write_file", args: { content: "y".repeat(5000) } };
  const verdict = evaluateCall(EXAMPLE_POLICY, call);
  const prompt = formatConfirmPrompt(call, verdict, 30_000, 3);
  assert.match(prompt, /confirmation required \(#3\)/);
  assert.match(prompt, /truncated/);
  assert.match(prompt, /sha256:[0-9a-f]{12}/);
  // Decision line is last.
  assert.ok(prompt.trimEnd().endsWith("denies):"));
});
