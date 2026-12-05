import test from "node:test";
import assert from "node:assert/strict";

// Minimal browser globals stub for testing client.ts in Node 26+
const store = new Map();
const events = [];
globalThis.localStorage = {
  getItem: (k) => (store.has(k) ? store.get(k) : null),
  setItem: (k, v) => store.set(k, String(v)),
  removeItem: (k) => store.delete(k),
  clear: () => store.clear(),
};
globalThis.window = {
  dispatchEvent: (ev) => events.push(ev),
};
globalThis.CustomEvent = class CustomEvent {
  constructor(type) {
    this.type = type;
  }
};

const { api } = await import("../src/api/client.ts");

test("401 triggers refresh token exchange and never falls back to hardcoded dev credentials", async () => {
  store.clear();
  events.length = 0;
  store.set("securecode_token", "expired-access");
  store.set("securecode_refresh", "valid-refresh");

  const calls = [];
  let attempt = 0;
  globalThis.fetch = async (url, init = {}) => {
    calls.push({ url, method: init.method || "GET", body: init.body });
    if (url === "/api/auth/token/refresh") {
      return new Response(JSON.stringify({ access: "fresh-access" }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }
    if (url === "/api/submissions" && attempt === 0) {
      attempt++;
      return new Response(JSON.stringify({ detail: "Token expired" }), { status: 401 });
    }
    return new Response(JSON.stringify([]), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });
  };

  const subs = await api.submissions.list();
  assert.deepEqual(subs, []);
  assert.equal(store.get("securecode_token"), "fresh-access");
  assert.equal(calls.some((c) => c.url === "/api/auth/token/refresh"), true);
  assert.equal(calls.some((c) => c.url === "/api/auth/login"), false);
});

test("401 with failed refresh clears session and emits auth:unauthorized without credential leak", async () => {
  store.clear();
  events.length = 0;
  store.set("securecode_token", "expired-access");
  store.set("securecode_refresh", "bad-refresh");

  globalThis.fetch = async (url) => {
    if (url === "/api/auth/token/refresh") {
      return new Response(JSON.stringify({ detail: "Invalid refresh" }), { status: 401 });
    }
    return new Response(JSON.stringify({ detail: "Unauthorized" }), { status: 401 });
  };

  await assert.rejects(() => api.submissions.list(), /Unauthorized|Invalid refresh/);
  assert.equal(store.has("securecode_token"), false);
  assert.equal(store.has("securecode_refresh"), false);
  assert.equal(events.some((e) => e.type === "auth:unauthorized"), true);
});

test("aborted fetch reports clear timeout message instead of hardcoded 8000 connection error", async () => {
  store.clear();
  events.length = 0;
  globalThis.window = {
    location: { origin: "http://127.0.0.1:18420" },
    dispatchEvent: (ev) => events.push(ev),
  };

  globalThis.fetch = async () => {
    const err = new Error("signal is aborted without reason");
    err.name = "AbortError";
    throw err;
  };

  await assert.rejects(
    () => api.findings.remediate("f-123"),
    (err) => err.status === 408 && /timed out/i.test(err.message) && !err.message.includes("8000")
  );
});
