// Runs the Worker application on Node with a node:sqlite-backed D1 shim.
// Used by the conformance suite and local debugging; not deployed.
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { serve } from "@hono/node-server";
import { createApp } from "./app";
import { createDomain } from "./domain";
import { createTestD1 } from "../test/d1-shim";

const here = dirname(fileURLToPath(import.meta.url));
const port = Number(process.env.PORT ?? 8787);
const domain = createDomain(new (WebAssembly.Module as any)(readFileSync(resolve(here, "domain.wasm"))));
const app = createApp({ db: createTestD1(process.env.DB_PATH ?? ":memory:"), domain, backend: "worker" });
serve({ fetch: app.fetch, port }, (info) => console.log(`listening on http://127.0.0.1:${info.port}`));
