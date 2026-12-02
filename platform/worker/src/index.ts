import { createApp } from "./app";
import type { D1Like } from "./db";
import { createDomain } from "./domain";
// Wrangler's CompiledWasm rule turns this import into a WebAssembly.Module.
import domainModule from "./domain.wasm";

interface Env {
  DB: D1Like;
  BACKEND_NAME?: string;
}

const domain = createDomain(domainModule as unknown as WebAssembly.Module);

export default {
  fetch(request: Request, env: Env, ctx: ExecutionContext) {
    return createApp({ db: env.DB, domain, backend: env.BACKEND_NAME ?? "worker" }).fetch(request, env, ctx);
  },
};
