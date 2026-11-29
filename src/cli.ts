// Command-line commands that run instead of the server. They open the database, change it and exit: the server
// process owns the HTTP ports, so none of these start it.
import { mkdirSync } from "node:fs";
import { join } from "node:path";
import { loadConfig } from "./config.ts";
import { Database } from "./db.ts";
import { migrate, readMigrations } from "./migrate.ts";
import { encodeQR } from "./qr.ts";
import { ROOT } from "./version.ts";

export const RESET_OWNER_MESSAGE = "Restart the server (docker compose restart tessh-server), then open the setup link it prints to make a new owner account.";

/** `tessh-server reset-owner`: asks the next start to issue an owner-reset setup code. */
export function resetOwner(processEnv: NodeJS.ProcessEnv = process.env, log: (m: string) => void = console.log): void {
  const config = loadConfig(processEnv);
  mkdirSync(config.dataDir, { recursive: true });
  const db = new Database(config.dbPath, { busyTimeoutMs: 5000 });
  try {
    migrate(db, readMigrations(join(ROOT, "migrations")));
    db.prepare("INSERT INTO settings (key, value) VALUES ('reset_owner_requested', '1') ON CONFLICT(key) DO UPDATE SET value = excluded.value").bind().execSync();
  } finally {
    db.close();
  }
  log(RESET_OWNER_MESSAGE);
}

/**
 * `tessh-server qr <text>`: the QR code for `text` as terminal lines, two modules per character cell, black on
 * bright white with a quiet zone, so it scans in dark and light terminals alike. The installer prints the setup
 * link's QR with it.
 */
export function terminalQR(text: string, quiet = 2): string[] {
  const m = encodeQR(text).modules;
  const n = m.length;
  const dark = (r: number, c: number) => r >= 0 && c >= 0 && r < n && c < n && m[r][c];
  const lines: string[] = [];
  for (let r = -quiet; r < n + quiet; r += 2) {
    let row = "";
    for (let c = -quiet; c < n + quiet; c++) {
      const top = dark(r, c), bottom = dark(r + 1, c);
      row += top && bottom ? "\u2588" : top ? "\u2580" : bottom ? "\u2584" : " ";
    }
    lines.push(`\x1b[30;107m${row}\x1b[0m`);
  }
  return lines;
}

/** Runs the command named in `args` and returns its exit code, or null when `args` isn't a command (start the server). */
export function runCli(args: string[], processEnv: NodeJS.ProcessEnv = process.env, log: (m: string) => void = console.log): number | null {
  if (args.length === 0) return null;
  if (args[0] === "reset-owner") {
    try {
      resetOwner(processEnv, log);
    } catch (e) {
      if (!/locked|busy/i.test(String(e))) throw e;
      console.error("The database is busy, try again in a moment.");
      return 1;
    }
    return 0;
  }
  if (args[0] === "qr") {
    if (!args[1]) {
      console.error("Usage: tessh-server qr <text>");
      return 2;
    }
    for (const line of terminalQR(args[1])) log(line);
    return 0;
  }
  console.error(`Unknown command: ${args[0]}\nUsage: tessh-server [reset-owner | qr <text>]`);
  return 2;
}
