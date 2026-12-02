import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { createApp } from "../src/app";
import { createDomain } from "../src/domain";
import { createTestD1 } from "./d1-shim";

const here = dirname(fileURLToPath(import.meta.url));
export const domain = createDomain(new (WebAssembly.Module as any)(readFileSync(resolve(here, "../src/domain.wasm"))));

export function makeApp(now?: () => number) {
  return createApp({ db: createTestD1(), domain, backend: "worker", now });
}
