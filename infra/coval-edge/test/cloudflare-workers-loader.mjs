import { register } from "node:module";

// Node.js test-only ESM loader hook so `import { DurableObject } from "cloudflare:workers"`
// resolves cleanly under `node --experimental-strip-types --test`. Never bundled into workerd.
const HOOK_SOURCE = `
export async function resolve(specifier, context, nextResolve) {
  if (specifier === "cloudflare:workers") {
    return {
      shortCircuit: true,
      url: "data:text/javascript," + encodeURIComponent(
        "export class DurableObject { constructor(ctx, env) { this.ctx = ctx; this.env = env; } }"
      ),
    };
  }
  return nextResolve(specifier, context);
}
`;

register("data:text/javascript," + encodeURIComponent(HOOK_SOURCE));
