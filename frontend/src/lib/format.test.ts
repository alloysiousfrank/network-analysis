import { describe, expect, it } from "vitest";
import { formatDuration, prettyFeature } from "./format";

describe("format helpers", () => {
  it("formats short and long durations", () => {
    expect(formatDuration(12.34)).toBe("12.3 s");
    expect(formatDuration(120)).toBe("2.0 min");
    expect(formatDuration(null)).toBe("—");
  });

  it("makes feature names readable", () => {
    expect(prettyFeature("num__src_bytes")).toBe("Src Bytes");
    expect(prettyFeature("cat__protocol_tcp")).toBe("Protocol Tcp");
  });
});
