import { describe, expect, it } from "vitest";
import { formatBytes, formatTs, label, parseTags, plural, shortHash, splitHighlights } from "../../src/utils/format";

describe("formatBytes", () => {
  it("uses binary units and handles missing values", () => {
    expect(formatBytes(0)).toBe("0 B");
    expect(formatBytes(1023)).toBe("1023 B");
    expect(formatBytes(1024)).toBe("1.00 KiB");
    expect(formatBytes(1536 * 1024)).toBe("1.50 MiB");
    expect(formatBytes(null)).toBe("—");
    expect(formatBytes(Number.NaN)).toBe("—");
  });
});

describe("formatTs", () => {
  it("keeps stored UTC values in UTC and labels them", () => {
    expect(formatTs("2024-03-04T09:15:07.123Z")).toBe("2024-03-04 09:15:07 UTC");
    expect(formatTs("2024-03-04T09:15:07Z")).toBe("2024-03-04 09:15:07 UTC");
  });
  it("returns unparseable values unchanged rather than inventing a time", () => {
    expect(formatTs("Mar  4 03:12:10")).toBe("Mar  4 03:12:10");
    expect(formatTs(null)).toBe("—");
  });
});

describe("text helpers", () => {
  it("label turns snake_case into sentence case", () => {
    expect(label("verified_fact")).toBe("Verified fact");
    expect(label("")).toBe("");
  });
  it("shortHash truncates long digests only", () => {
    expect(shortHash("abcdef", 12)).toBe("abcdef");
    expect(shortHash("a".repeat(64), 8)).toBe("aaaaaaaa…");
  });
  it("parseTags trims and drops empties", () => {
    expect(parseTags(" phishing, c2 ,, ")).toEqual(["phishing", "c2"]);
  });
  it("plural", () => {
    expect(plural(1, "event")).toBe("1 event");
    expect(plural(2, "event")).toBe("2 events");
  });
});

describe("splitHighlights", () => {
  it("splits FTS snippets on control-character markers without using HTML", () => {
    const parts = splitHighlights("before \u0002hit\u0003 after <b>x</b>");
    expect(parts).toEqual([
      { text: "before ", hit: false },
      { text: "hit", hit: true },
      { text: " after <b>x</b>", hit: false },
    ]);
  });
});
