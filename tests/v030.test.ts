import { describe, expect, it } from "vitest";
import { isSafeOutboundUrl } from "../src/auditor.js";

describe("ssrfguard v0.3.0 runtime isSafeOutboundUrl guard", () => {
  it("blocks cloud metadata, loopback, private IPv4/IPv6, and non-HTTPS", () => {
    expect(isSafeOutboundUrl("http://169.254.169.254/latest/meta-data/", { allowHttp: true }).safe).toBe(false);
    expect(isSafeOutboundUrl("https://127.0.0.1/admin").safe).toBe(false);
    expect(isSafeOutboundUrl("https://10.0.0.5/internal").safe).toBe(false);
    expect(isSafeOutboundUrl("https://[::1]/secret").safe).toBe(false);
    expect(isSafeOutboundUrl("file:///etc/passwd").safe).toBe(false);
    expect(isSafeOutboundUrl("https://0x7f000001/").safe).toBe(false);
  });

  it("permits valid public HTTPS URLs and enforces optional allowedHosts", () => {
    expect(isSafeOutboundUrl("https://api.github.com/repos").safe).toBe(true);
    expect(isSafeOutboundUrl("https://api.github.com/repos", { allowedHosts: ["github.com"] }).safe).toBe(true);
    expect(isSafeOutboundUrl("https://evil.test/steal", { allowedHosts: ["github.com"] }).safe).toBe(false);
  });
});
