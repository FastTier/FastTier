// D1-compatible adapter over node:sqlite for tests and the Node dev server.
import { readdirSync, readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import type { D1Like, Stmt } from "../src/db";

const here = dirname(fileURLToPath(import.meta.url));
// Vite rewrites a static `node:sqlite` import, so load it through require.
const { DatabaseSync } = createRequire(import.meta.url)("node:sqlite") as typeof import("node:sqlite");

export function createTestD1(path = ":memory:"): D1Like {
  const db = new DatabaseSync(path);
  db.exec("PRAGMA foreign_keys = ON");
  const dir = resolve(here, "../../migrations");
  for (const file of readdirSync(dir).filter((f) => f.endsWith(".sql")).sort()) {
    db.exec(readFileSync(resolve(dir, file), "utf8"));
  }
  const clean = (values: unknown[]) => values.map((v) => (v === undefined ? null : v)) as any[];
  const make = (sql: string, params: unknown[] = []): Stmt => ({
    bind: (...values) => make(sql, values),
    first: async () => {
      const row = db.prepare(sql).get(...clean(params));
      return row ? ({ ...row } as any) : null;
    },
    all: async () => ({ results: db.prepare(sql).all(...clean(params)).map((r) => ({ ...r })) as any[] }),
    run: async () => ({ meta: { changes: Number(db.prepare(sql).run(...clean(params)).changes) } }),
  });
  return {
    prepare: (sql) => make(sql),
    batch: async (statements) => {
      db.exec("BEGIN");
      try {
        const out = [];
        for (const statement of statements) out.push(await statement.run());
        db.exec("COMMIT");
        return out;
      } catch (error) {
        db.exec("ROLLBACK");
        throw error;
      }
    },
  };
}
