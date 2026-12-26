import assert from "node:assert/strict";
import { buildReportModel } from "../src/lib/report-insights.ts";

const finding = (overrides = {}) => ({
  id: crypto.randomUUID(),
  title: "Missing security headers",
  severity: "HIGH",
  category: "Security Headers",
  description: "The response omitted several defensive headers.",
  evidence: "GET https://example.com/ -> HTTP 200; CSP and HSTS absent",
  remediation: "Add the headers.",
  references: null,
  ...overrides,
});

const run = (overrides = {}) => ({
  kind: "SQLI",
  status: "DONE",
  success: false,
  outcome: "DETECTED",
  sideEffects: null,
  target: "(unknown)",
  evidence: "No injectable parameter confirmed.",
  storeSecrets: false,
  createdAt: "2026-11-02T06:00:00.000Z",
  ...overrides,
});

const mixed = buildReportModel({
  status: "DONE",
  summary: "Nuclei degraded; SQL injection heuristics are not credible.",
  evidence: "Nuclei request errors: 29.6%; coverage may be incomplete",
  findings: [
    finding(),
    finding({
      title: "Possible SQL injection",
      category: "Injection",
      description: "Identical response-size deltas; SQLMap reported the parameter was not injectable.",
      evidence: "https://example.com/product?id=1",
    }),
    finding({
      title: "Possible SQL injection",
      category: "Injection",
      description: "Identical response-size deltas; SQLMap reported the parameter was not injectable.",
      evidence: "https://example.com/product?id=1",
    }),
    finding({
      title: "Exploit armed — SQLI attempt (unconfirmed)",
      category: "Exploit",
      description: "Attempt only.",
      evidence: null,
    }),
    finding({
      title: "Nuclei scan did not complete cleanly — coverage may be incomplete",
      severity: "INFO",
      category: "Scan Coverage",
      description: "29.6% of requests failed.",
      evidence: "Nuclei request errors: 29.6%",
    }),
    finding({
      title: "Public contact information",
      severity: "INFO",
      category: "Contact Information",
      description: "Contact record.",
      evidence: "security@example.com",
    }),
  ],
  exploitRuns: [run(), run(), run()],
});

assert.equal(mixed.vulnerabilities.length, 0);
assert.equal(mixed.hardening.length, 1, "hardening must not be sold as an exploit");
assert.equal(mixed.needsReproduction.length, 1, "unconfirmed SQLi must be quarantined");
assert.equal(mixed.needsReproduction[0].duplicateCount, 2, "identical SQLi rows must merge");
assert.equal(mixed.syntheticExploitFindingsExcluded, 1);
assert.equal(mixed.counts.HIGH, 1, "attempts cannot inflate headline severity counts");
assert.equal(mixed.coverage.state, "PARTIAL");
assert.equal(mixed.exploitRuns.length, 1, "identical exploit attempts must merge");
assert.equal(mixed.exploitRuns[0].duplicateCount, 3);
assert.equal(mixed.exploitRuns[0].recordedTarget, false);
assert.equal(mixed.headline, "Hardening gaps found");
assert.ok(!("riskScore" in mixed), "report model must not present a misleading numeric aggregate");

const confirmed = buildReportModel({
  status: "DONE",
  summary: null,
  evidence: null,
  findings: [
    finding({
      title: "SQL injection in id parameter",
      category: "Injection",
      description: "SQLMap confirmed a boolean-based injection.",
      evidence: "https://example.com/product?id=1 -> DBMS fingerprint and payload transcript",
    }),
  ],
  exploitRuns: [
    run({
      kind: "XSS",
      outcome: "VALIDATED",
      target: "https://example.com/search?q=payload",
      evidence: "Payload reflected; no victim callback.",
    }),
  ],
});
assert.equal(confirmed.vulnerabilities.length, 1);
assert.equal(confirmed.headline, "High severity findings");
assert.equal(confirmed.exploitRuns[0].boundaryCrossed, false);
assert.equal(confirmed.coverage.state, "COMPLETED");

const validationOnly = buildReportModel({
  status: "DONE",
  summary: null,
  evidence: null,
  findings: [
    finding({
      title: "Reflected XSS payload",
      category: "Cross-Site Scripting",
      description: "Payloads were encoded rather than executed; no victim callback arrived.",
      evidence: "https://example.com/search?q=payload -> encoded response",
    }),
  ],
  exploitRuns: [],
});
assert.equal(validationOnly.vulnerabilities.length, 0);
assert.equal(validationOnly.needsReproduction.length, 1, "encoded XSS is not exploitation");

const empty = buildReportModel({ status: "DONE", summary: null, evidence: null, findings: [], exploitRuns: [] });
assert.equal(empty.headline, "No supported material findings");
assert.match(empty.headlineDetail, /does not establish that the target is secure/i);

console.log("report-insights: all regression checks passed");
