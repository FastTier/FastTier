import { readdirSync, readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { domain } from "./helpers";

// The same vectors run natively in `cargo test -p fasttier-platform-domain`,
// so a pass on both sides proves the wasm build behaves like the Rust build.
const dir = resolve(dirname(fileURLToPath(import.meta.url)), "../../spec/vectors");

describe("shared domain vectors (wasm)", () => {
  for (const file of readdirSync(dir).filter((f) => f.endsWith(".json"))) {
    const cases = JSON.parse(readFileSync(resolve(dir, file), "utf8")) as any[];
    for (const c of cases) {
      it(`${file}: ${c.name}`, () => {
        expect(domain.call(c.op, c.input)).toEqual(c.expect);
      });
    }
  }
});
