import { execFileSync } from "node:child_process";
import { copyFileSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { build } from "esbuild";

function run(command, args) {
  console.log(`Testing ${command}`);
  execFileSync(command, ["--version"], { stdio: "inherit" });
  execFileSync(command, args, {
    env: {
      ...process.env,
      DENO_NO_UPDATE_CHECK: "1",
      BUN_DISABLE_TELEMETRY: "1",
    },
    stdio: "inherit",
    timeout: 30_000,
  });
}

const entry = "test/runtime/run.mjs";
run(process.execPath, [entry]);
run("deno", ["run", "--no-config", "--no-npm", "--no-remote", entry]);
run("bun", ["run", "--no-install", entry]);

const dir = mkdtempSync(join(tmpdir(), "unsane-worker-"));
try {
  const config = join(dir, "worker.capnp");
  copyFileSync("test/runtime/worker.capnp", config);
  await build({
    entryPoints: ["test/runtime/smoke.mjs"],
    bundle: true,
    format: "esm",
    platform: "neutral",
    outfile: join(dir, "smoke.mjs"),
  });
  run("workerd", ["test", config]);
} finally {
  rmSync(dir, { recursive: true, force: true });
}

console.log("All runtime tests passed.");
