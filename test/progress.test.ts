import { expect, test } from "bun:test";
import { maybeReport } from "../web/progress";

const valid = { actionReference: "current", verifiedHashes: "0", worker: "Ultra 205" };
test.each([0, 2 ** 45, 2 ** 46])("display a bounded report at %d expected hashes", (hashes) => {
  expect(maybeReport({ ...valid, verifiedHashes: String(hashes) }, "current")).toEqual({
    worker: "Ultra 205",
    hashes,
  });
});
test.each([
  null,
  0,
  {},
  { ...valid, actionReference: "previous" },
  ...["-1", "01", "1.0", "1e5", String(2 ** 46 + 1), 12].map((verifiedHashes) => ({
    ...valid,
    verifiedHashes,
  })),
  ...[" ", "worker\nname", "x".repeat(65)].map((worker) => ({ ...valid, worker })),
])("ignore malformed or unrelated report %j", (input) => {
  expect(maybeReport(input, "current")).toBeUndefined();
});
