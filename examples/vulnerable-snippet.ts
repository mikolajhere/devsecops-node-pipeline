// Intentionally vulnerable examples excluded from tsconfig.build.json and Docker image.
// Used with `scripts/run-security-checks.sh --demo` and `semgrep --test` to verify rules fire.

import { exec, spawn } from 'node:child_process';
import type { ServerResponse } from 'node:http';

export function insecureRun(userHost: string): void {
  // ruleid: node-no-unsafe-exec
  exec(`ping -c 1 ${userHost}`);
}

export function insecureSpawn(cmd: string): void {
  // ruleid: node-no-unsafe-exec
  spawn(cmd, [], { shell: true });
}

export function insecureCalc(expr: string): unknown {
  // ruleid: node-no-eval
  return eval(expr);
}

export function insecureQuery(db: { query: (sql: string) => unknown }, userId: string): unknown {
  // ruleid: node-no-string-concat-sql
  return db.query(`SELECT * FROM users WHERE id = ${userId}`);
}

export function insecureCors(res: ServerResponse): void {
  // ruleid: node-wildcard-cors-with-credentials
  res.setHeader('Access-Control-Allow-Credentials', 'true');
  res.setHeader('Access-Control-Allow-Origin', '*');
}
