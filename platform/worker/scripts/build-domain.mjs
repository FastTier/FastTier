// Builds the shared domain crate to wasm and copies it next to the Worker sources.
import { execFileSync } from "node:child_process";
import { copyFileSync, mkdirSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, "../../..");
const targetDir = process.env.CARGO_TARGET_DIR ?? resolve(root, "target/platform");
execFileSync(
  "cargo",
  ["build", "-p", "fasttier-platform-domain", "--release", "--target", "wasm32-unknown-unknown"],
  { cwd: root, stdio: "inherit", env: { ...process.env, CARGO_TARGET_DIR: targetDir } },
);
const out = resolve(here, "../src/domain.wasm");
mkdirSync(dirname(out), { recursive: true });
copyFileSync(resolve(targetDir, "wasm32-unknown-unknown/release/fasttier_platform_domain.wasm"), out);
console.log(`domain.wasm -> ${out}`);
