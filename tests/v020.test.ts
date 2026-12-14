import { describe, expect, it } from "vitest";
import { lintSsrfSource } from "../src/auditor.js";

describe("ssrfguard v0.2.0 rules", () => {
  it("flags SSRF006-LOOPBACK-TARGET and SSRF007-AXIOS-BASEURL-OVERRIDE", () => {
    const code = 'const api = axios.create({ baseURL: "https://api.acme.com" });\n// webhook handler\nawait fetch("http://127.0.0.1:8080/admin");\nawait axios.get(targetUrl);\n';
    const f = lintSsrfSource(code, "proxy.ts");
    expect(f.some((x) => x.rule === "SSRF006-LOOPBACK-TARGET")).toBe(true);
    expect(f.some((x) => x.rule === "SSRF007-AXIOS-BASEURL-OVERRIDE")).toBe(true);
  });
});
