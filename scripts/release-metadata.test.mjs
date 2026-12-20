import { execFileSync } from "node:child_process";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { readPublishedMetadata } from "./release-metadata.mjs";

vi.mock("node:child_process", () => ({ execFileSync: vi.fn() }));

const pending = Object.assign(new Error("Version not listed"), {
  stderr: "npm error code E404",
});

beforeEach(() => {
  vi.useFakeTimers();
  vi.spyOn(console, "log").mockImplementation(() => {});
});

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
  execFileSync.mockReset();
});

it("waits for a version that appears three minutes after publication", async () => {
  const availableAt = Date.now() + 180_000;
  execFileSync.mockImplementation(() => {
    if (Date.now() < availableAt) throw pending;
    return '{"version":"0.3.0"}';
  });
  const result = readPublishedMetadata("unsane@0.3.0");
  await vi.advanceTimersByTimeAsync(180_000);
  await expect(result).resolves.toEqual({ version: "0.3.0" });
  expect(execFileSync).toHaveBeenLastCalledWith(
    "npm",
    expect.arrayContaining(["view", "unsane@0.3.0", "--prefer-online"]),
    expect.any(Object),
  );
});

it("stops after seven minutes if npm never lists the version", async () => {
  execFileSync.mockImplementation(() => {
    throw pending;
  });
  const result = expect(readPublishedMetadata("unsane@0.3.0")).rejects.toBe(
    pending,
  );
  await vi.advanceTimersByTimeAsync(420_000);
  await result;
  expect(execFileSync).toHaveBeenCalledTimes(29);
});

it("reports an authentication error immediately", async () => {
  const denied = Object.assign(new Error("Access denied"), {
    stderr: "npm error code E403",
  });
  execFileSync.mockImplementation(() => {
    throw denied;
  });
  await expect(readPublishedMetadata("unsane@0.3.0")).rejects.toBe(denied);
  expect(execFileSync).toHaveBeenCalledTimes(1);
});
