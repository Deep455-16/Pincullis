import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";

describe("MCP Registry & Events Continuous Typing Regression", () => {
  const appSrc = readFileSync(resolve(process.cwd(), "desktop/ui/src/app.ts"), "utf8");

  it("never calls renderView() inside input event listeners on search fields", () => {
    // Extract the srv-search listener block
    const srvStart = appSrc.indexOf('document.getElementById("srv-search")?.addEventListener("input"');
    expect(srvStart).toBeGreaterThan(-1);
    const srvBlock = appSrc.slice(srvStart, srvStart + 360);
    expect(srvBlock).not.toContain("renderView(");
    expect(srvBlock).toContain("refreshServersTableOnly");
    expect(srvBlock).toContain("setTimeout");

    // Extract the ev-q listener block
    const evStart = appSrc.indexOf('document.getElementById("ev-q")?.addEventListener("input"');
    expect(evStart).toBeGreaterThan(-1);
    const evBlock = appSrc.slice(evStart, evStart + 360);
    expect(evBlock).not.toContain("renderView(");
    expect(evBlock).toContain("refreshEventsTableOnly");
    expect(evBlock).toContain("setTimeout");
  });

  it("updates table containers in-place with monotonic sequence guards to prevent stale overwrites", () => {
    expect(appSrc).toContain('id="srv-table-container"');
    expect(appSrc).toContain('id="ev-table-container"');
    expect(appSrc).toContain("const seq = ++serverQuerySeq;");
    expect(appSrc).toContain("if (seq !== serverQuerySeq) return;");
    expect(appSrc).toContain("const seq = ++eventQuerySeq;");
    expect(appSrc).toContain("if (seq !== eventQuerySeq) return;");
  });

  it("preserves Add MCP Server form values on validation or backend errors", () => {
    const fnStart = appSrc.indexOf("function openAddServerModal()");
    expect(fnStart).toBeGreaterThan(-1);
    const fnBody = appSrc.slice(fnStart, appSrc.indexOf("\nasync function renderServerDetailsPanel", fnStart));
    // Must display inline error inside modal without closing or re-rendering the modal inputs
    expect(fnBody).toContain('id="as-err"');
    expect(fnBody).toContain("errEl.textContent = e instanceof Error ? e.message : String(e);");
    expect(fnBody).toContain("stdio");
    expect(fnBody).toContain("streamable-http");
    expect(fnBody).toContain("sse");
  });

  it("keeps live DOM continuous typing + paste regression in packaged Electron smoke test", () => {
    const mainSrc = readFileSync(resolve(process.cwd(), "desktop/electron/main.mjs"), "utf8");
    expect(mainSrc).toContain("testContinuousInput");
    expect(mainSrc).toContain('"srv-search"');
    expect(mainSrc).toContain('"ev-q"');
    expect(mainSrc).toContain("sameNode && keptFocus && keptValue && pasteOk");
    expect(mainSrc).toContain("report.navSectionCount === 14");
  });
});
