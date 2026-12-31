/**
 * Prepares the clean static web bundle inside ./www for Capacitor Android APK.
 * Explicitly excludes backend Python files, SQLite databases, and dev configs.
 */
import fs from "node:fs";
import path from "node:path";

const root = process.cwd();
const outDir = path.join(root, "www");

fs.rmSync(outDir, { recursive: true, force: true });
fs.mkdirSync(outDir, { recursive: true });

const copyTargets = [
  "index.html",
  "login.html",
  "signup.html",
  "dashboard.html",
  "pages",
  "css",
  "js",
  "assets",
];

function copyRecursive(src, dest) {
  const stat = fs.statSync(src);
  if (stat.isDirectory()) {
    fs.mkdirSync(dest, { recursive: true });
    for (const entry of fs.readdirSync(src)) {
      if (entry.endsWith(".db") || entry.endsWith(".py") || entry.startsWith(".")) continue;
      copyRecursive(path.join(src, entry), path.join(dest, entry));
    }
  } else {
    fs.copyFileSync(src, dest);
  }
}

for (const item of copyTargets) {
  const src = path.join(root, item);
  if (!fs.existsSync(src)) {
    throw new Error(`Missing required file/folder: ${item}`);
  }
  copyRecursive(src, path.join(outDir, item));
}

console.log("✓ Built clean web bundle in ./www (backend/DB excluded)");
