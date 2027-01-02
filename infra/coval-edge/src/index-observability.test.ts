import test from "node:test";
import assert from "node:assert/strict";
import worker, { type Env } from "./index.ts";

const K_GW_HEX = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
const ISSUE_TOKEN = "a".repeat(64);

test("Worker /v1/turn-credentials emits structured JSON logs on upstream 502 and fetch errors without leaking secrets", async () => {
  const origFetch = globalThis.fetch;
  const origError = console.error;
  const logged: string[] = [];
  console.error = (...args: unknown[]) => {
    logged.push(args.map((a) => String(a)).join(" "));
  };

  const env = {
    K_GW_HEX,
    EDGE_ISSUE_TOKEN: ISSUE_TOKEN,
    CF_TURN_KEY_ID: "turn-key-id-secret",
    CF_TURN_API_TOKEN: "turn-api-token-super-secret",
    WAKE_GATE_DO: {} as Env["WAKE_GATE_DO"],
    SIGNAL_BOX_DO: {} as Env["SIGNAL_BOX_DO"],
  };

  try {
    // 1. Upstream HTTP 503 -> returns 502 and logs structured JSON
    globalThis.fetch = (async () => new Response("upstream down", { status: 503 })) as typeof fetch;
    const res503 = await worker.fetch(
      new Request("https://edge.coval.dev/v1/turn-credentials", {
        method: "POST",
        headers: { Authorization: `Bearer ${ISSUE_TOKEN}`, "CF-Connecting-IP": "198.51.100.10" },
      }),
      env,
    );
    assert.equal(res503.status, 502);
    assert.equal(logged.length, 1);
    assert.deepEqual(JSON.parse(logged[0]), { event: "turn_upstream_failed", status: 503 });

    // 2. Upstream network throw -> returns 502 cleanly (not 500) and logs structured JSON without secret
    globalThis.fetch = (async () => {
      throw new TypeError("socket hang up");
    }) as typeof fetch;
    const resErr = await worker.fetch(
      new Request("https://edge.coval.dev/v1/turn-credentials", {
        method: "POST",
        headers: { Authorization: `Bearer ${ISSUE_TOKEN}`, "CF-Connecting-IP": "198.51.100.11" },
      }),
      env,
    );
    assert.equal(resErr.status, 502);
    assert.equal(logged.length, 2);
    assert.deepEqual(JSON.parse(logged[1]), { event: "turn_upstream_error", errorName: "TypeError" });

    // 3. Upstream malformed JSON -> returns 502 without misleading status field and logs structured JSON
    globalThis.fetch = (async () => new Response("not-json", { status: 200 })) as typeof fetch;
    const resBadJson = await worker.fetch(
      new Request("https://edge.coval.dev/v1/turn-credentials", {
        method: "POST",
        headers: { Authorization: `Bearer ${ISSUE_TOKEN}`, "CF-Connecting-IP": "198.51.100.12" },
      }),
      env,
    );
    assert.equal(resBadJson.status, 502);
    assert.deepEqual(await resBadJson.json(), { error: "turn_upstream_failed" });
    assert.equal(logged.length, 3);
    assert.deepEqual(JSON.parse(logged[2]), { event: "turn_upstream_invalid_json", status: 200 });

    // 4. Upstream valid JSON null / array -> returns 502 cleanly (no TypeError 500)
    for (const [idx, body] of ["null", "[]"].entries()) {
      globalThis.fetch = (async () => new Response(body, { status: 200 })) as typeof fetch;
      const resNonObj = await worker.fetch(
        new Request("https://edge.coval.dev/v1/turn-credentials", {
          method: "POST",
          headers: { Authorization: `Bearer ${ISSUE_TOKEN}`, "CF-Connecting-IP": `198.51.100.${13 + idx}` },
        }),
        env,
      );
      assert.equal(resNonObj.status, 502);
      assert.deepEqual(await resNonObj.json(), { error: "turn_upstream_failed" });
      assert.deepEqual(JSON.parse(logged[3 + idx]), { event: "turn_upstream_invalid_json", status: 200 });
    }
    assert.equal(logged.length, 5);

    for (const line of logged) {
      assert.ok(!line.includes("turn-api-token-super-secret"));
      assert.ok(!line.includes("turn-key-id-secret"));
      assert.ok(!line.includes(ISSUE_TOKEN));
    }
  } finally {
    globalThis.fetch = origFetch;
    console.error = origError;
  }
});
