import { describe, expect, it } from "vitest";
import { buildDemoReport } from "../src/auditor.js";
import { renderSarif } from "../src/reporter.js";

describe("ssrfguard", () => {
  it("catches user-controlled URLs, cloud IMDS, file:// schemes, unvalidated redirects & template host injection", () => {
    const rep = buildDemoReport();
    const rules = new Set(rep.findings.map((f) => f.rule));
    expect(rules.has("SSRF001-USER-CONTROLLED-URL")).toBe(true);
    expect(rules.has("SSRF002-CLOUD-METADATA-HOST")).toBe(true);
    expect(rules.has("SSRF003-DANGEROUS-URL-SCHEME")).toBe(true);
    expect(rules.has("SSRF004-UNVALIDATED-REDIRECT-FOLLOW")).toBe(true);
    expect(rules.has("SSRF005-TEMPLATE-HOST-INJECTION")).toBe(true);
    expect(JSON.parse(renderSarif(rep)).version).toBe("2.1.0");
  });
});
