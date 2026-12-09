// Rampart Pi policy gate
// Managed by rampart setup pi; template v1.
import { spawn } from "node:child_process";
import { types } from "node:util";

const binary = __RAMPART_BINARY_JSON__;
const maxInput = 4 * 1024 * 1024;
const maxOutput = 64 * 1024;
const unavailable = "Rampart could not evaluate this tool call; execution refused.";

// Accept only plain JSON data, so evaluation cannot see a different
// representation than the tool receives.
function plainJSON(value, ancestors = new Set(), depth = 0) {
  if (depth > 64) return false;
  if (value === null || typeof value === "string" || typeof value === "boolean") return true;
  if (typeof value === "number") return Number.isFinite(value);
  if (typeof value !== "object" || types.isProxy(value) || ancestors.has(value)) return false;
  const prototype = Object.getPrototypeOf(value);
  if (Array.isArray(value) ? prototype !== Array.prototype : prototype !== Object.prototype && prototype !== null) return false;
  if ("toJSON" in value || Object.getOwnPropertySymbols(value).length) return false;
  const keys = Object.getOwnPropertyNames(value);
  if (Array.isArray(value) && keys.length !== value.length + 1) return false; // sparse or extra keys
  ancestors.add(value);
  for (const key of keys) {
    if (Array.isArray(value) && key === "length") continue;
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (!descriptor || !Object.hasOwn(descriptor, "value") || !descriptor.enumerable) return false;
    if (!plainJSON(descriptor.value, ancestors, depth + 1)) return false;
  }
  ancestors.delete(value);
  return true;
}

function freeze(value) {
  if (value === null || typeof value !== "object") return;
  for (const item of Object.values(value)) freeze(item);
  Object.freeze(value);
}

// Run `rampart hook --format pi`. Resolves to undefined to allow, or the
// reason to block; any failure blocks.
function evaluate(payload, cwd) {
  return new Promise((resolve) => {
    let settled = false;
    const done = (block) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(block);
    };
    const child = spawn(binary, ["hook", "--format", "pi", "--mode", "enforce"], {
      cwd, shell: false, windowsHide: true, stdio: ["pipe", "pipe", "pipe"],
    });
    const timer = setTimeout(() => { child.kill(); done(unavailable); }, 10000);
    const chunks = [];
    let bytes = 0;
    child.on("error", () => done(unavailable));
    child.stdin.on("error", () => done(unavailable));
    child.stdout.on("data", (chunk) => {
      bytes += chunk.length;
      if (bytes > maxOutput) { child.kill(); done(unavailable); return; }
      chunks.push(chunk);
    });
    // Child diagnostics stay out of Pi's logs and the model's context.
    child.stderr.on("data", () => {});
    child.on("close", (code, signal) => {
      if (code !== 0 || signal !== null) return done(unavailable);
      try {
        const reply = JSON.parse(Buffer.concat(chunks).toString("utf8"));
        if (reply?.decision === "allow") return done(undefined);
        if (reply?.decision !== "deny") return done(unavailable);
        done(`Rampart blocked this tool call: ${typeof reply.reason === "string" && reply.reason ? reply.reason : "denied by policy"}`);
      } catch { done(unavailable); }
    });
    child.stdin.end(payload);
  });
}

export default function (pi) {
  pi.on("tool_call", async (event, ctx) => {
    const args = event.input;
    if (!plainJSON(args)) return { block: true, reason: unavailable };
    const snapshot = JSON.stringify(args);
    const payload = JSON.stringify({
      tool: event.toolName,
      sessionID: ctx.sessionManager?.getSessionId?.() || "pi",
      callID: event.toolCallId,
      directory: ctx.cwd,
      args,
    });
    if (Buffer.byteLength(payload, "utf8") > maxInput) return { block: true, reason: unavailable };
    const blocked = await evaluate(payload, ctx.cwd);
    if (blocked) return { block: true, reason: blocked };
    if (!plainJSON(args) || JSON.stringify(args) !== snapshot) return { block: true, reason: unavailable };
    // Pi runs the input object after later handlers; freezing it means a
    // later change fails the call instead of running unchecked arguments.
    freeze(args);
  });
}
