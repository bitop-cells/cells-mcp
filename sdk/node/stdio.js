import { spawn } from "node:child_process";
import { TextDecoder } from "node:util";

const VERSION = "2025-11-25";
const MAX_OUT = 72 * 1024;
const MAX_IN = 512 * 1024;
const utf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const isObject = value => value !== null && typeof value === "object" && !Array.isArray(value);

export class Failure extends Error {
  constructor(kind, sent) {
    super(kind);
    this.name = "Failure";
    this.kind = kind;
    this.sent = Boolean(sent);
  }
}

function parseReply(bytes, id) {
  const text = utf8.decode(bytes);
  const msg = JSON.parse(text);
  // JSON.parse keeps the final occurrence. Check the keys of each validated
  // object before trusting IDs or receipts, including escaped spellings.
  const objects = [];
  for (const token of text.matchAll(/"(?:[^"\\]|\\.)*"(\s*:)?|[{}]/g)) {
    if (token[0] === "{") objects.push(new Set());
    else if (token[0] === "}") objects.pop();
    else if (token[1]) {
      const keys = objects.at(-1);
      const key = JSON.parse(token[0].slice(0, -token[1].length));
      if (keys.has(key)) return null;
      keys.add(key);
    }
  }
  if (!isObject(msg) || msg.jsonrpc !== "2.0" || !Number.isSafeInteger(msg.id) ||
      msg.id !== id || "method" in msg || "params" in msg ||
      ("result" in msg) === ("error" in msg)) return null;
  if ("error" in msg) {
    const err = msg.error;
    return isObject(err) && Number.isSafeInteger(err.code) && typeof err.message === "string"
      ? { error: true } : null;
  }
  return isObject(msg.result) ? { result: msg.result } : null;
}

function terminate(child) {
  child.stdin?.destroy();
  child.stdout?.destroy();
  if (!child.pid || child.exitCode !== null || child.signalCode !== null) return;

  return new Promise(resolve => {
    const signal = name => {
      try { child.kill(name); } catch { /* The child may already have exited. */ }
    };
    const done = () => {
      clearTimeout(timer);
      child.off("exit", done);
      child.off("close", done);
      resolve();
    };
    child.once("exit", done);
    child.once("close", done);
    let timer = setTimeout(() => {
      timer = setTimeout(() => {
        child.unref();
        done();
      }, 500);
      signal("SIGKILL");
    }, 250);
    signal("SIGTERM");
  });
}

export class Transport {
  #child;
  #timeout;
  #next = 1;
  #buffer = Buffer.allocUnsafe(MAX_IN);
  #pending;
  #closing;

  static async open(executable, env, timeoutMs) {
    let child;
    try {
      child = spawn(executable, [], { env, stdio: ["pipe", "pipe", "ignore"] });
    } catch {
      throw new Failure("transport", false);
    }
    const transport = new Transport(child, timeoutMs);
    try {
      const init = await transport.#request("initialize", {
        protocolVersion: VERSION, capabilities: {},
        clientInfo: { name: "cells-sdk-node", version: "0.1.0" },
      });
      if (init.protocolVersion !== VERSION || !isObject(init.capabilities?.tools)) {
        throw new Failure("protocol", true);
      }
      await transport.#request("notifications/initialized", {}, true);
      const list = await transport.#request("tools/list", {});
      if (list.nextCursor != null || !Array.isArray(list.tools) || !list.tools.every(isObject)) {
        throw new Failure("protocol", true);
      }
      transport.tools = list.tools;
      return transport;
    } catch (error) {
      await transport.close();
      throw error;
    }
  }

  constructor(child, timeoutMs) {
    this.#child = child;
    this.#timeout = timeoutMs;
    const failed = () => this.#retire("transport");
    // Exit may precede the last readable stdout frame. Let the stream drain.
    for (const emitter of [child, child.stdin, child.stdout]) emitter?.on("error", failed);
    child.once("close", failed);
    child.stdout?.once("close", failed);
    child.stdout?.once("end", failed);
    child.stdout?.on("data", chunk => this.#receive(chunk));
  }

  async call(name, args) {
    const result = await this.#request("tools/call", { name, arguments: args });
    if (result.isError === true) throw new Failure("tool", true);
    if (("isError" in result && result.isError !== false) || !isObject(result.structuredContent)) {
      this.#retire("protocol");
      throw new Failure("protocol", true);
    }
    return result.structuredContent;
  }

  async #request(method, params, notification = false) {
    if (this.#closing) throw new Failure("closed", false);
    if (this.#pending) {
      this.#retire("protocol");
      throw new Failure("protocol", false);
    }
    const id = notification ? undefined : this.#next++;
    return new Promise((resolve, reject) => {
      const p = this.#pending = {
        id, resolve, reject, sent: false, written: false, size: 0,
        reply: notification ? {} : null,
      };
      let line;
      try {
        line = JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n";
      } catch {
        return this.#retire("protocol");
      }
      if (p !== this.#pending) return;
      if (Buffer.byteLength(line) > MAX_OUT) return this.#finish(p, "size");
      const { pid, stdin, stdout } = this.#child;
      if (!pid || !stdin?.writable || !stdout?.readable) return this.#retire("transport");

      p.deadline = performance.now() + this.#timeout;
      p.timer = setTimeout(() => this.#retire("timeout"), this.#timeout);
      try {
        p.sent = true;
        stdin.write(line, error => {
          if (p !== this.#pending) return;
          if (error) return this.#retire("transport");
          p.written = true;
          this.#finish(p);
        });
      } catch {
        this.#retire("transport");
      }
    });
  }

  #receive(chunk) {
    const p = this.#pending;
    if (this.#closing) return;
    if (!p || p.reply || !p.sent || p.size + chunk.length > MAX_IN) return this.#retire("protocol");
    // One outstanding request means even a partial second line is unsolicited.
    const lf = chunk.indexOf(10);
    if (lf !== -1 && lf !== chunk.length - 1) return this.#retire("protocol");
    chunk.copy(this.#buffer, p.size);
    p.size += chunk.length;
    if (lf === -1) {
      if (p.size === MAX_IN) this.#retire("protocol");
      return;
    }
    try {
      p.reply = parseReply(this.#buffer.subarray(0, p.size - 1), p.id);
    } catch {
      return this.#retire("protocol");
    }
    if (!p.reply) return this.#retire("protocol");
    this.#finish(p);
  }

  #finish(p, kind) {
    if (!kind && performance.now() >= p.deadline) return this.#retire("timeout");
    if (!kind && (!p.written || !p.reply)) return;
    clearTimeout(p.timer);
    this.#pending = undefined;
    if (kind || p.reply.error) p.reject(new Failure(kind ?? "rpc", p.sent));
    else p.resolve(p.reply.result);
  }

  #retire(kind) {
    if (this.#closing) return;
    // Mark closed before destroying streams or signalling can trigger more events.
    this.#closing = Promise.resolve().then(() => terminate(this.#child));
    this.#buffer = undefined;
    if (this.#pending) this.#finish(this.#pending, kind);
  }

  async close() {
    this.#retire("closed");
    await this.#closing;
  }
}
