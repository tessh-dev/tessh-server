import { describe, expect, it } from "vitest";
import { runCli, terminalQR } from "../src/cli.ts";
import { encodeQR } from "../src/qr.ts";

const strip = (l: string) => l.replace(/\x1b\[[0-9;]*m/g, "");

describe("tessh-server qr", () => {
  const link = "tessh://join?server=https%3A%2F%2Fsync.example.com&code=HK7P-M4TR";

  it("draws two modules per cell, black on bright white, with a quiet zone", () => {
    const n = encodeQR(link).modules.length;
    const lines = terminalQR(link);
    expect(lines).toHaveLength(Math.ceil((n + 4) / 2));
    for (const l of lines) {
      expect(l.startsWith("\x1b[30;107m")).toBe(true);
      expect(l.endsWith("\x1b[0m")).toBe(true);
      expect([...strip(l)]).toHaveLength(n + 4);
    }
  });

  it("decodes back to the same modules", () => {
    const m = encodeQR(link).modules;
    const cells = terminalQR(link).map((l) => [...strip(l)]);
    for (let r = 0; r < m.length; r++)
      for (let c = 0; c < m.length; c++) {
        const ch = cells[(r + 2) >> 1][c + 2];
        const top = (r + 2) % 2 === 0;
        const dark = ch === "█" || (top ? ch === "▀" : ch === "▄");
        expect(dark).toBe(m[r][c]);
      }
  });

  it("prints through the CLI and needs text", () => {
    const out: string[] = [];
    expect(runCli(["qr", link], {}, (m) => out.push(m))).toBe(0);
    expect(out).toEqual(terminalQR(link));
    expect(runCli(["qr"], {}, () => {})).toBe(2);
  });
});
