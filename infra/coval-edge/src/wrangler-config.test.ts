import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const WRANGLER_TOML_PATH = resolve(dirname(fileURLToPath(import.meta.url)), "..", "wrangler.toml");

function readTopLevelLines(tomlContent: string): string[] {
  const lines = tomlContent.split(/\r?\n/);
  const topLevel: string[] = [];
  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    if (trimmed.startsWith("[")) break;
    topLevel.push(trimmed.replace(/\s+#.*$/, "").trim());
  }
  return topLevel;
}

test("wrangler.toml explicitly disables workers.dev and preview URLs at top level", () => {
  const content = readFileSync(WRANGLER_TOML_PATH, "utf8");
  const topLevel = readTopLevelLines(content);

  assert.ok(
    topLevel.includes("workers_dev = false"),
    "wrangler.toml must explicitly set top-level `workers_dev = false` to prevent bypassing custom-domain WAF/Access",
  );
  assert.ok(
    topLevel.includes("preview_urls = false"),
    "wrangler.toml must explicitly set top-level `preview_urls = false`",
  );
  assert.doesNotMatch(
    content,
    /^\s*workers_dev\s*=\s*true\b/m,
    "wrangler.toml must not enable workers_dev in any section",
  );
  assert.doesNotMatch(
    content,
    /^\s*preview_urls\s*=\s*true\b/m,
    "wrangler.toml must not enable preview_urls in any section",
  );
});
