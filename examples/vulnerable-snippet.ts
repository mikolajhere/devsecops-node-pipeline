// Intentionally vulnerable examples excluded from tsconfig.build.json and Docker image.
// Used with `scripts/run-security-checks.sh --demo` to verify Semgrep catches real issues.

import { exec } from 'node:child_process';

export function insecureRun(userHost: string): void {
  exec(`ping -c 1 ${userHost}`);
}

export function insecureCalc(expr: string): unknown {
  return eval(expr);
}

export function insecureQuery(db: { query: (sql: string) => unknown }, userId: string): unknown {
  return db.query(`SELECT * FROM users WHERE id = ${userId}`);
}
