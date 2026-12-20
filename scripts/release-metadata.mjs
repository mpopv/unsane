import { execFileSync } from "node:child_process";

export async function readPublishedMetadata(packageSpec) {
  // npm can accept a publish several minutes before the version is visible.
  // Leave time in the ten-minute verification job for the clean install.
  const deadline = Date.now() + 7 * 60_000;
  for (;;) {
    try {
      return JSON.parse(
        execFileSync(
          "npm",
          ["view", packageSpec, "version", "dist", "--json", "--prefer-online"],
          { encoding: "utf8" },
        ),
      );
    } catch (error) {
      if (!error.stderr?.includes("E404") || Date.now() >= deadline) {
        throw error;
      }
      console.log(`Waiting for npm to list ${packageSpec}...`);
      await new Promise((resolve) => setTimeout(resolve, 15_000));
    }
  }
}
