import assert from "node:assert/strict";
import test from "node:test";
import {
  calculateScore,
  detectProvider,
  normalizeDomain,
  parseDmarc,
  parseDohMx,
  parseDohTxt,
  parseSpf,
} from "../lib/check.js";

test("normalizeDomain accepts a domain, URL, and email address", () => {
  assert.equal(normalizeDomain("GitHub.com"), "github.com");
  assert.equal(normalizeDomain("https://www.google.com/search"), "www.google.com");
  assert.equal(normalizeDomain("someone@example.com"), "example.com");
});

test("normalizeDomain rejects missing and non-public values", () => {
  assert.throws(() => normalizeDomain(""), /Missing required/);
  assert.throws(() => normalizeDomain("localhost"), /Invalid public domain/);
  assert.throws(() => normalizeDomain("127.0.0.1"), /Invalid public domain/);
});

test("detectProvider recognizes common email providers", () => {
  assert.equal(
    detectProvider([{ exchange: "aspmx.l.google.com", priority: 1 }]),
    "Google Workspace",
  );
  assert.equal(
    detectProvider([
      { exchange: "example-com.mail.protection.outlook.com", priority: 0 },
    ]),
    "Microsoft 365",
  );
  assert.equal(detectProvider([]), null);
});

test("parseSpf and parseDmarc extract status and policy", () => {
  const spf = parseSpf(["v=spf1 include:_spf.google.com -all", "other=value"]);
  assert.equal(spf.status, "present");
  assert.equal(spf.allMechanism, "-all");

  const dmarc = parseDmarc(["v=DMARC1; p=reject; rua=mailto:dmarc@example.com"]);
  assert.equal(dmarc.status, "present");
  assert.equal(dmarc.policy, "reject");

  assert.equal(parseSpf([]).status, "missing");
  assert.equal(parseDmarc([]).status, "missing");
});

test("parseDohMx and parseDohTxt parse DNS-over-HTTPS answers", () => {
  assert.deepEqual(
    parseDohMx([{ data: "1 aspmx.l.google.com." }]),
    [{ priority: 1, exchange: "aspmx.l.google.com" }],
  );
  assert.deepEqual(
    parseDohTxt([{ data: '"v=spf1 include:_spf.google.com " "-all"' }]),
    [["v=spf1 include:_spf.google.com -all"]],
  );
});

test("calculateScore awards 100 for a fully configured domain", () => {
  const score = calculateScore({
    mx: { status: "present" },
    spf: { status: "present", allMechanism: "-all" },
    dmarc: { status: "present", policy: "reject" },
    ssl: { valid: true, daysRemaining: 60 },
  });
  assert.equal(score, 100);
});
