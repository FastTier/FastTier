// The subset of the D1 API the platform uses; test shims implement it too.

export interface Stmt {
  bind(...values: unknown[]): Stmt;
  first<T = any>(): Promise<T | null>;
  all<T = any>(): Promise<{ results: T[] }>;
  run(): Promise<{ meta: { changes: number } }>;
}

export interface D1Like {
  prepare(sql: string): Stmt;
  batch(statements: Stmt[]): Promise<unknown[]>;
}

export const one = <T = any>(db: D1Like, sql: string, ...params: unknown[]) =>
  db.prepare(sql).bind(...params).first<T>();

export const many = async <T = any>(db: D1Like, sql: string, ...params: unknown[]) =>
  (await db.prepare(sql).bind(...params).all<T>()).results;

export const exec = (db: D1Like, sql: string, ...params: unknown[]) =>
  db.prepare(sql).bind(...params).run();
