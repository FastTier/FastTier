// Starts a platform backend on a free port, runs the conformance suite
// against it, and stops it again.
//
//   node platform/conformance/run.mjs worker
//   node platform/conformance/run.mjs rust
//   node platform/conformance/run.mjs http://host:port     (existing, empty backend)
import { spawn, spawnSync } from "node:child_process";
import { createServer } from "node:net";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, "../..");
const target = process.argv[2] ?? "worker";

const freePort = () =>
  new Promise((resolvePort) => {
    const server = createServer().listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      server.close(() => resolvePort(port));
    });
  });

async function waitHealthy(base, child) {
  for (let i = 0; i < 600; i++) {
    if (child && child.exitCode !== null) throw new Error(`backend exited with ${child.exitCode}`);
    try {
      const r = await fetch(`${base}/api/platform/v1/health`);
      if (r.ok) return;
    } catch {}
    await new Promise((r) => setTimeout(r, 250));
  }
  throw new Error("backend did not become healthy");
}

let child = null;
let base = target;
if (target === "worker" || target === "rust") {
  const port = await freePort();
  base = `http://127.0.0.1:${port}`;
  if (target === "worker") {
    child = spawn(process.execPath, [resolve(root, "platform/worker/node_modules/tsx/dist/cli.mjs"), "src/node-server.ts"], {
      cwd: resolve(root, "platform/worker"),
      env: { ...process.env, PORT: String(port) },
      stdio: ["ignore", "inherit", "inherit"],
    });
  } else {
    const targetDir = process.env.CARGO_TARGET_DIR ?? resolve(root, "target/platform");
    const build = spawnSync("cargo", ["build", "-p", "fasttier-platform-server"], {
      cwd: root,
      stdio: "inherit",
      env: { ...process.env, CARGO_TARGET_DIR: targetDir },
    });
    if (build.status !== 0) process.exit(build.status ?? 1);
    const exe = resolve(targetDir, "debug", process.platform === "win32" ? "fasttier-platform-server.exe" : "fasttier-platform-server");
    child = spawn(exe, ["--listen", `127.0.0.1:${port}`, "--database", ":memory:"], { stdio: ["ignore", "inherit", "inherit"] });
  }
}

let code = 1;
try {
  await waitHealthy(base, child);
  const result = spawnSync(process.execPath, ["--test", resolve(here, "suite.mjs")], {
    stdio: "inherit",
    env: { ...process.env, BASE_URL: base },
  });
  code = result.status ?? 1;
} finally {
  child?.kill();
}
process.exit(code);
