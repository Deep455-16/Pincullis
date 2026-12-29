import { describe, expect, it } from "vitest";
import { buildWindowsJobObjectWrapper, validateWindowsExecutablePath } from "../src/platform.js";

describe("Milestone E: Windows & Cross-Platform Hardening Helpers", () => {
  it("builds a static Windows Job Object wrapper without interpolating dynamic args", () => {
    const maliciousArg = "hello'; Remove-Item -Recurse C:\\";
    const res = buildWindowsJobObjectWrapper({
      command: "C:\\Program Files\\nodejs\\node.exe",
      args: [maliciousArg],
      maxActiveProcesses: 8,
      killOnClose: true,
    });
    expect(res.command).toBe("powershell.exe");
    expect(res.script).toContain("CreateJobObject");
    expect(res.script).toContain("AssignProcessToJobObject");
    expect(res.script).not.toContain("Remove-Item");
    expect(JSON.parse(res.envSpecJson).args[0]).toBe(maliciousArg);
  });

  it("rejects Windows CWD-hijacking and device-namespace executable paths", () => {
    expect(validateWindowsExecutablePath("C:\\Program Files\\nodejs\\node.exe").ok).toBe(true);
    expect(validateWindowsExecutablePath(".\\evil.exe").ok).toBe(false);
    expect(validateWindowsExecutablePath("..\\evil.exe").ok).toBe(false);
    expect(validateWindowsExecutablePath("\\\\.\\pipe\\evil").ok).toBe(false);
    expect(validateWindowsExecutablePath("sub\\tool.exe").ok).toBe(false);
    expect(validateWindowsExecutablePath("node.exe").ok).toBe(true);
  });
});
