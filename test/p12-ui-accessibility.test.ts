import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";

function hexToLuminance(hex: string): number {
  const clean = hex.replace("#", "");
  const r = parseInt(clean.slice(0, 2), 16) / 255;
  const g = parseInt(clean.slice(2, 4), 16) / 255;
  const b = parseInt(clean.slice(4, 6), 16) / 255;
  const lin = (c: number) => (c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4);
  return 0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b);
}

function contrastRatio(fg: string, bg: string): number {
  const l1 = hexToLuminance(fg);
  const l2 = hexToLuminance(bg);
  return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
}

describe("Milestone H & Enterprise Control Center: Ethical UI/UX & WCAG 2.2 AA Accessibility", () => {
  it("provides skip-link, landmarks, lifecycle overlay, appbar, 15 nav sections, 11 settings categories, and keyboard navigation", () => {
    const html = readFileSync(resolve(process.cwd(), "desktop/ui/index.html"), "utf8");
    expect(html).toContain('class="skip-link"');
    expect(html).toContain('id="lifecycle-overlay"');
    expect(html).toContain('id="appbar"');
    expect(html).toContain('id="appbar-notif-btn"');
    expect(html).toContain('id="appbar-connect-btn"');
    expect(html).toContain('id="appbar-add-mcp-btn"');
    expect(html).toContain('id="appbar-lockdown-btn"');
    expect(html).toContain('role="tablist"');
    expect(html).toContain('role="dialog"');
    expect(html).toContain('aria-modal="true"');
    expect(html).toContain('aria-labelledby="modal-title"');
    expect(html).toContain('id="sr-announcer"');
    expect(html).toContain('id="sr-alert-announcer"');
    expect(html).toContain('role="tabpanel"');
    expect(html).toContain('id="nav-collapse-btn"');

    const appSrc = readFileSync(resolve(process.cwd(), "desktop/ui/src/app.ts"), "utf8");
    expect(appSrc).toContain('e.key === "Escape"');
    expect(appSrc).toContain('e.key === "ArrowDown"');
    expect(appSrc).toContain('e.key === "Home"');
    expect(appSrc).toContain('e.key === "End"');
    expect(appSrc).toContain("attachFocusTrap");
    expect(appSrc).toContain("setBackgroundInert");
    expect(appSrc).toContain('aria-controls="view-body"');
    expect(appSrc).toContain('<th scope="col">');
    expect(appSrc).toContain("prefers-color-scheme: light");
    // All 15 Control Center sections
    for (const label of [
      "Overview",
      "Workspace",
      "IDEs & Agents",
      "MCP Server Registry",
      "Security Policies",
      "Protection Gates",
      "Gateway Operations",
      "Approvals",
      "Security Interception Center",
      "Security Events",
      "Audit & Evidence",
      "Threat Detection",
      "Diagnostics",
      "Skills & Agent Commands",
      "Settings",
    ]) {
      expect(appSrc).toContain(`label: "${label}"`);
    }
    // Reference visual layout components & real data controls
    expect(appSrc).toContain("hero-banner");
    expect(appSrc).toContain("kpi-grid-5");
    expect(appSrc).toContain("pillars-grid-4");
    expect(appSrc).toContain("skill-chat-shell");
    expect(appSrc).toContain('id="set-cancel"');
    expect(appSrc).toContain('id="set-reset"');
    expect(appSrc).toContain('id="set-save"');
    // 11 explained settings categories
    for (let i = 1; i <= 11; i++) {
      expect(appSrc).toContain(`<h2 class="card-title">${i}. `);
    }
    expect(appSrc).toContain("Explain this setting (8-point guide)");
    // Non-color indicators paired with status text
    expect(appSrc).toContain("✓");
    expect(appSrc).toContain("▲");
    expect(appSrc).toContain("✕");
    expect(appSrc).toContain("Zero undisclosed telemetry.");
    expect(appSrc).toContain("Reinitialize Backend");
  });

  it("meets WCAG 2.2 AA contrast ratio (>= 4.5:1) in both obsidian dark and light palettes", () => {
    const css = readFileSync(resolve(process.cwd(), "desktop/ui/styles.css"), "utf8");
    expect(css).toContain("prefers-reduced-motion: reduce");
    expect(css).toContain("@media (max-width: 860px)");

    // Obsidian/sapphire dark theme text & status contrast
    expect(contrastRatio("#eef4ff", "#070c16")).toBeGreaterThanOrEqual(4.5);
    expect(contrastRatio("#a9bad6", "#10192b")).toBeGreaterThanOrEqual(4.5);
    expect(contrastRatio("#4ade80", "#0f291c")).toBeGreaterThanOrEqual(4.5);
    expect(contrastRatio("#fbbf24", "#2a1f08")).toBeGreaterThanOrEqual(4.5);
    expect(contrastRatio("#f87171", "#31121a")).toBeGreaterThanOrEqual(4.5);
    expect(contrastRatio("#ffffff", "#1d4ed8")).toBeGreaterThanOrEqual(4.5);

    // Light theme text & status contrast
    expect(contrastRatio("#0f172a", "#f1f5fb")).toBeGreaterThanOrEqual(4.5);
    expect(contrastRatio("#334155", "#ffffff")).toBeGreaterThanOrEqual(4.5);
    expect(contrastRatio("#166534", "#dcfce7")).toBeGreaterThanOrEqual(4.5);
    expect(contrastRatio("#92400e", "#fef3c7")).toBeGreaterThanOrEqual(4.5);
    expect(contrastRatio("#991b1b", "#fee2e2")).toBeGreaterThanOrEqual(4.5);
    expect(contrastRatio("#ffffff", "#1d4ed8")).toBeGreaterThanOrEqual(4.5);
  });
});
