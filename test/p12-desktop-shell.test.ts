import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { PincullisDesktopBackend } from "../src/p12/backend.js";
import { PincullisDesktopServer } from "../src/p12/server.js";

const tempDirs: string[] = [];
function makeTmp(prefix = "pc-p12-sh-"): string {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), prefix)));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe("P12 Desktop Shell, Loopback Server & Packaging", () => {
  it("refuses to bind management server to non-loopback hosts", () => {
    const dir = makeTmp();
    const backend = new PincullisDesktopBackend({ stateDir: dir, home: dir, cwd: dir });
    expect(() => new PincullisDesktopServer({ backend, host: "0.0.0.0" })).toThrow(/non-loopback/);
  });

  it("enforces Bearer auth, CSRF origin blocking, CSP headers, and serves compiled UI", async () => {
    const dir = makeTmp();
    const uiDir = resolve(process.cwd(), "desktop/ui");
    const backend = new PincullisDesktopBackend({ stateDir: dir, home: dir, cwd: dir });
    const server = new PincullisDesktopServer({ backend, host: "127.0.0.1", port: 0, uiDir });
    const info = await server.start();
    try {
      // Static HTML includes CSP and injected ephemeral session token
      const htmlRes = await fetch(`${info.url}/`);
      expect(htmlRes.status).toBe(200);
      expect(htmlRes.headers.get("content-security-policy")).toContain("default-src 'self'");
      expect(htmlRes.headers.get("x-frame-options")).toBe("DENY");
      expect(htmlRes.headers.get("x-content-type-options")).toBe("nosniff");
      const html = await htmlRes.text();
      expect(html).toContain(server.sessionToken);

      // Compiled JS & CSS served
      const jsRes = await fetch(`${info.url}/dist/app.js`);
      expect(jsRes.status).toBe(200);
      const cssRes = await fetch(`${info.url}/styles.css`);
      expect(cssRes.status).toBe(200);

      // Unauthenticated RPC -> 401
      const unauth = await fetch(`${info.url}/api/rpc`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ method: "getApplicationInfo" }),
      });
      expect(unauth.status).toBe(401);

      // Cross-origin CSRF attempt -> 403
      const csrf = await fetch(`${info.url}/api/rpc`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${server.sessionToken}`,
          Origin: "https://evil.example.com",
        },
        body: JSON.stringify({ method: "getApplicationInfo" }),
      });
      expect(csrf.status).toBe(403);

      // Disallowed method -> 404
      const badMethod = await fetch(`${info.url}/api/rpc`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${server.sessionToken}`,
        },
        body: JSON.stringify({ method: "runShellCommand" }),
      });
      expect(badMethod.status).toBe(404);

      // Valid authenticated RPC -> 200
      const ok = await fetch(`${info.url}/api/rpc`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${server.sessionToken}`,
        },
        body: JSON.stringify({ method: "getApplicationInfo" }),
      });
      expect(ok.status).toBe(200);
      const body = (await ok.json()) as { ok: boolean; result: { name: string } };
      expect(body.ok).toBe(true);
      expect(body.result.name).toBe("Pincullis Desktop");
    } finally {
      await server.close();
      await backend.shutdown();
    }
  });

  it("passes desktop packaging configuration and Electron security verifier", () => {
    const out = execFileSync(process.execPath, [resolve(process.cwd(), "desktop/scripts/verify-package-config.mjs")], {
      encoding: "utf8",
    });
    expect(out).toContain("OK:");

    const mainSrc = readFileSync(resolve(process.cwd(), "desktop/electron/main.mjs"), "utf8");
    expect(mainSrc).toContain("contextIsolation: true");
    expect(mainSrc).toContain("nodeIntegration: false");
    expect(mainSrc).toContain("sandbox: true");
    expect(mainSrc).toContain("new Tray");
  });
});
