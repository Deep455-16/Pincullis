const { cpSync, existsSync, rmSync } = require("node:fs");
const { join, resolve } = require("node:path");

/**
 * electron-builder's default file filter strips root `node_modules/` directories
 * from `extraResources`. Copy the staged production `engine-bundle/node_modules`
 * directly into the packed app's `engine/node_modules` BEFORE signing/packaging.
 */
exports.default = async function afterPack(context) {
  const desktopRoot = resolve(__dirname, "..");
  const srcNodeModules = join(desktopRoot, "engine-bundle", "node_modules");
  if (!existsSync(srcNodeModules)) {
    throw new Error(`Missing staged production node_modules at ${srcNodeModules}. Run stage:engine first.`);
  }

  const resourcesDir = context.packager.getResourcesDir(context.appOutDir);
  const destNodeModules = join(resourcesDir, "engine", "node_modules");

  if (existsSync(destNodeModules)) {
    rmSync(destNodeModules, { recursive: true, force: true });
  }

  cpSync(srcNodeModules, destNodeModules, {
    recursive: true,
    dereference: true,
    filter: (src) => !src.endsWith(".package-lock.json"),
  });

  // Ensure bundled /pincullis Skill Edition files exist inside Resources/engine/skill/.
  const srcSkill = join(desktopRoot, "engine-bundle", "skill");
  const destSkill = join(resourcesDir, "engine", "skill");
  if (existsSync(srcSkill)) {
    if (existsSync(destSkill)) rmSync(destSkill, { recursive: true, force: true });
    cpSync(srcSkill, destSkill, { recursive: true, dereference: true });
  }

  // Verify critical runtime packages exist inside the packed application bundle.
  const required = [
    join(resourcesDir, "engine", "dist", "p12.js"),
    join(resourcesDir, "engine", "dist", "cli.js"),
    join(resourcesDir, "engine", "skill", "pincullis", "SKILL.md"),
    join(resourcesDir, "engine", "skill", "pincullis", "manifest.json"),
    join(destNodeModules, "zod"),
    join(destNodeModules, "yaml"),
    join(destNodeModules, "commander"),
    join(destNodeModules, "@modelcontextprotocol", "sdk"),
  ];
  for (const p of required) {
    if (!existsSync(p)) {
      throw new Error(`afterPack verification failed: missing ${p}`);
    }
  }
  console.log(`  • afterPack       bundled production engine node_modules + skill -> ${join(resourcesDir, "engine")}`);
};
