import fs from "node:fs";
import path from "node:path";

export type Severity = "critical" | "high" | "medium" | "low";
export interface Finding { file: string; line: number; rule: string; severity: Severity; message: string; fix: string; }
export interface AuditReport { scannedFiles: number; totalFindings: number; bySeverity: Record<Severity, number>; findings: Finding[]; }

const SKIP_DIRS = new Set([".git", "node_modules", "dist", "build", ".venv", "__pycache__", ".next"]);
const CODE_EXTS = new Set([".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py", ".go", ".php", ".rb"]);

export function lintSsrfSource(content: string, fileLabel = "proxy.ts"): Finding[] {
  const findings: Finding[] = [];
  const lines = content.split(/\r?\n/);

  lines.forEach((raw, idx) => {
    const lineNo = idx + 1;
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith("//") || trimmed.startsWith("#")) return;

    if (/\b(?:fetch|axios(?:\.(?:get|post|request))?|got|urllib\.request\.urlopen|requests\.(?:get|post)|httpx\.(?:get|post)|http\.Get)\s*\(\s*(?:req\.(?:query|body|params)|request\.(?:args|form|json|GET|POST)|r\.URL\.Query)/i.test(raw)) {
      findings.push({ file: fileLabel, line: lineNo, rule: "SSRF001-USER-CONTROLLED-URL", severity: "critical", message: "Outbound HTTP request directly consumes user-controlled request parameter (SSRF risk).", fix: "Validate the URL scheme (https only), resolve DNS, and reject private/loopback/link-local IP ranges." });
    }
    if (/(?:169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200)/.test(raw)) {
      findings.push({ file: fileLabel, line: lineNo, rule: "SSRF002-CLOUD-METADATA-HOST", severity: "critical", message: "Direct reference to cloud instance metadata IP/host (credential theft risk).", fix: "Avoid calling instance metadata from user-reachable code paths and enforce IMDSv2." });
    }
    if (/\b(?:fetch|axios|requests\.get|curl)\b[^\n]*['"](?:file|gopher|dict|ftp):\/\//i.test(raw)) {
      findings.push({ file: fileLabel, line: lineNo, rule: "SSRF003-DANGEROUS-URL-SCHEME", severity: "high", message: "Dangerous non-HTTP URL scheme (file://, gopher://, dict://, ftp://) used in outbound client.", fix: "Restrict outbound URL schemes strictly to https://." });
    }
    if (/\b(?:fetch|axios|requests\.(?:get|post))\s*\([^)]*(?:redirect\s*:\s*['"]follow['"]|allow_redirects\s*=\s*True)/i.test(raw)) {
      findings.push({ file: fileLabel, line: lineNo, rule: "SSRF004-UNVALIDATED-REDIRECT-FOLLOW", severity: "medium", message: "Outbound HTTP request automatically follows redirects, which can bypass initial SSRF allowlist checks.", fix: 'Use redirect: "manual" / allow_redirects=False and re-validate every redirect Location.' });
    }
        if (/\b(?:fetch|axios|requests\.get)\b[^\n]*['"]https?:\/\/(?:127\.0\.0\.1|0\.0\.0\.0|\[::1\])/i.test(raw) && /req\.|request\.|proxy|webhook/i.test(content)) {
      findings.push({ file: fileLabel, line: lineNo, rule: "SSRF006-LOOPBACK-TARGET", severity: "high", message: "Outbound HTTP request targets loopback/0.0.0.0 inside a proxy/webhook handler.", fix: "Block loopback and RFC1918 private IPs before performing outbound requests." });
    }
    if (/\baxios\.(?:get|post|request)\s*\(\s*(?:url|targetUrl|endpoint)\b/i.test(raw) && /baseURL/i.test(content)) {
      findings.push({ file: fileLabel, line: lineNo, rule: "SSRF007-AXIOS-BASEURL-OVERRIDE", severity: "high", message: "Passing an absolute user URL to axios overrides baseURL and enables SSRF.", fix: "Verify the path starts with '/' and contains no scheme or '//' before calling axios." });
    }
if (/\b(?:fetch|axios\.get)\s*\(\s*`https?:\/\/\$\{[^}]+\}/i.test(raw)) {
      findings.push({ file: fileLabel, line: lineNo, rule: "SSRF005-TEMPLATE-HOST-INJECTION", severity: "high", message: "Dynamic host interpolated into outbound URL template literal (SSRF / host-override risk).", fix: "Select the target host from a static allowlist map instead of interpolating user strings." });
    }
  });

  return findings;
}

export function buildReport(findings: Finding[], scannedFiles: number): AuditReport {
  const bySeverity: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) bySeverity[f.severity]++;
  return { scannedFiles, totalFindings: findings.length, bySeverity, findings };
}

export function auditPath(targetPath: string): AuditReport {
  const abs = path.resolve(targetPath);
  const stat = fs.statSync(abs);
  const files: string[] = [];
  if (stat.isFile()) files.push(abs);
  else {
    const walk = (dir: string) => {
      for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
        if (SKIP_DIRS.has(e.name)) continue;
        const full = path.join(dir, e.name);
        if (e.isDirectory()) walk(full);
        else if (e.isFile() && CODE_EXTS.has(path.extname(e.name).toLowerCase())) files.push(full);
      }
    };
    walk(abs);
  }
  const baseDir = stat.isDirectory() ? abs : path.dirname(abs);
  const findings: Finding[] = [];
  for (const fp of files.sort()) {
    findings.push(...lintSsrfSource(fs.readFileSync(fp, "utf8"), path.relative(baseDir, fp) || path.basename(fp)));
  }
  return buildReport(findings, files.length);
}

export interface UrlSafetyResult {
  safe: boolean;
  reason?: string;
}

function isPrivateOrReservedIpv4(host: string): boolean {
  const m = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return false;
  const [a, b] = [Number(m[1]), Number(m[2])];
  if (a === 10 || a === 127 || a === 0) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  return false;
}

export function isSafeOutboundUrl(
  rawUrl: string,
  options: { allowHttp?: boolean; allowedHosts?: string[] } = {}
): UrlSafetyResult {
  let u: URL;
  try {
    u = new URL(rawUrl);
  } catch {
    return { safe: false, reason: "Invalid URL syntax" };
  }
  const allowedProtocols = options.allowHttp ? new Set(["https:", "http:"]) : new Set(["https:"]);
  if (!allowedProtocols.has(u.protocol)) {
    return { safe: false, reason: `Disallowed protocol: ${u.protocol}` };
  }
  if (u.username || u.password) {
    return { safe: false, reason: "Embedded credentials in URL are not allowed" };
  }
  const host = u.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (
    host === "localhost" ||
    host === "::1" ||
    host === "::" ||
    host.startsWith("fc") ||
    host.startsWith("fd") ||
    host.startsWith("fe80:") ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    host === "metadata.google.internal" ||
    /^(?:0x[0-9a-f]+|\d+)$/i.test(host) ||
    isPrivateOrReservedIpv4(host)
  ) {
    return { safe: false, reason: `Blocked private/loopback/metadata host: ${host}` };
  }
  if (options.allowedHosts && options.allowedHosts.length > 0) {
    const ok = options.allowedHosts.some((h) => host === h.toLowerCase() || host.endsWith(`.${h.toLowerCase()}`));
    if (!ok) return { safe: false, reason: `Host "${host}" is not in allowedHosts` };
  }
  return { safe: true };
}

export function buildDemoReport(): AuditReport {
  const demo = `const res = await fetch(req.query.targetUrl);
const meta = await fetch("http://169.254.169.254/latest/meta-data/");
const local = await fetch("file:///etc/passwd");
const dyn = await fetch(\`https://\${tenantHost}/api\`, { redirect: "follow" });
`;
  return buildReport(lintSsrfSource(demo, "src/proxy.ts"), 1);
}
