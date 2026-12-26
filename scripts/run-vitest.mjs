// Runs vitest from the canonical (correctly cased) project path.
// On Windows a shell started as "c:\..." while Node resolves "C:\..." makes
// vitest load two module instances and every suite fails with
// "Cannot read properties of undefined (reading 'config')".
import { spawnSync } from "node:child_process";
import { realpathSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = realpathSync.native(join(dirname(fileURLToPath(import.meta.url)), ".."));
const cwd = process.platform === "win32" ? root.charAt(0).toUpperCase() + root.slice(1) : root;
const bin = join(cwd, "node_modules", "vitest", "vitest.mjs");
const res = spawnSync(process.execPath, [bin, ...process.argv.slice(2)], { cwd, stdio: "inherit" });
process.exit(res.status ?? 1);
