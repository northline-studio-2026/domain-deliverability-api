import { lookup, resolveMx, resolveTxt } from "node:dns/promises";
import { isIP } from "node:net";
import tls from "node:tls";

const TLS_TIMEOUT_MS = 8_000;

export class CheckError extends Error {
  constructor(message, status = 400, code = "bad_request") {
    super(message);
    this.name = "CheckError";
    this.status = status;
    this.code = code;
  }
}

export function normalizeDomain(input) {
  if (!input || typeof input !== "string") {
    throw new CheckError("Missing required query parameter: domain");
  }
  let value = input.trim().toLowerCase();
  if (value.includes("@")) value = value.split("@").pop();
  let hostname;
  try {
    hostname = new URL(
      /^[a-z][a-z\d+.-]*:\/\//i.test(value) ? value : `https://${value}`,
    ).hostname;
  } catch {
    throw new CheckError(`Invalid domain: ${input}`);
  }
  hostname = hostname.replace(/\.$/, "");
  const labels = hostname.split(".");
  const valid =
    labels.length >= 2 &&
    hostname.length <= 253 &&
    labels.every(
      (label) =>
        /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label),
    ) &&
    /^[a-z]{2,}$/.test(labels.at(-1)) &&
    hostname !== "localhost" &&
    !hostname.endsWith(".local") &&
    !hostname.endsWith(".internal") &&
    !isIP(hostname);
  if (!valid) throw new CheckError(`Invalid public domain: ${input}`);
  return hostname;
}

const PROVIDER_PATTERNS = [
  [/aspmx.*\.google\.com$|googlemail\.com$|\.google\.com$/, "Google Workspace"],
  [/mail\.protection\.outlook\.com$|\.outlook\.com$/, "Microsoft 365"],
  [/zoho(mail)?\.(com|eu|in)$/, "Zoho Mail"],
  [/protonmail\.ch$|proton\.me$/, "Proton Mail"],
  [/mail\.icloud\.com$/, "iCloud Mail"],
  [/messagingengine\.com$|fastmail\.com$/, "Fastmail"],
  [/yahoodns\.net$|yahoo\.com$/, "Yahoo Mail"],
  [/mx\.cloudflare\.net$/, "Cloudflare Email Routing"],
  [/mimecast\.com$/, "Mimecast"],
  [/pphosted\.com$|proofpoint\.com$/, "Proofpoint"],
  [/barracudanetworks\.com$/, "Barracuda"],
  [/mailgun\.org$/, "Mailgun"],
  [/sendgrid\.net$/, "SendGrid"],
  [/inbound-smtp.*\.amazonaws\.com$/, "Amazon SES"],
  [/secureserver\.net$/, "GoDaddy"],
  [/privateemail\.com$/, "Namecheap Private Email"],
  [/titan\.email$/, "Titan Email"],
  [/hostinger\.com$|hostinger\.in$/, "Hostinger"],
  [/yandex\.(net|ru)$/, "Yandex Mail"],
  [/mx\.mail\.ru$/, "Mail.ru"],
  [/qq\.com$/, "QQ Mail"],
];

export function detectProvider(mxRecords) {
  const exchanges = mxRecords.map((r) => r.exchange.toLowerCase());
  if (!exchanges.length || exchanges.every((e) => e === ".")) return null;
  for (const [pattern, name] of PROVIDER_PATTERNS) {
    if (exchanges.some((e) => pattern.test(e))) return name;
  }
  return "Other / custom";
}

export function parseSpf(txtRecords) {
  const records = txtRecords.filter((r) => /^v=spf1(?:\s|$)/i.test(r.trim()));
  if (!records.length) {
    return { status: "missing", record: null, allMechanism: null, records: [] };
  }
  const record = records[0].trim();
  const all = record.match(/(?:^|\s)([-~?+]?)all(?:\s|$)/i);
  return {
    status: "present",
    record,
    allMechanism: all ? `${all[1] || "+"}all` : null,
    records,
  };
}

export function parseDmarc(txtRecords) {
  const records = txtRecords.filter((r) => /^v=DMARC1(?:\s|;|$)/i.test(r.trim()));
  if (!records.length) {
    return { status: "missing", policy: null, record: null, records: [] };
  }
  const record = records[0].trim();
  const tags = {};
  for (const part of record.split(";")) {
    const [key, ...rest] = part.trim().split("=");
    if (key && rest.length) tags[key.trim().toLowerCase()] = rest.join("=").trim();
  }
  const policy = ["none", "quarantine", "reject"].includes(
    (tags.p || "").toLowerCase(),
  )
    ? tags.p.toLowerCase()
    : null;
  return { status: "present", policy, record, records };
}

export function calculateScore({ mx, spf, dmarc, ssl }) {
  let score = 0;
  if (mx.status === "present") score += 30;

  if (spf.status === "present") {
    score += 20;
    if (spf.allMechanism === "-all") score += 5;
    else if (spf.allMechanism === "~all") score += 3;
    else if (spf.allMechanism === "?all") score += 1;
  }

  if (dmarc.status === "present") {
    score += 15;
    if (dmarc.policy === "reject") score += 10;
    else if (dmarc.policy === "quarantine") score += 7;
    else if (dmarc.policy === "none") score += 3;
  }

  if (ssl.valid) {
    if (ssl.daysRemaining > 14) score += 20;
    else if (ssl.daysRemaining > 7) score += 15;
    else score += 10;
  }
  return Math.max(0, Math.min(100, score));
}

function buildIssues({ mx, spf, dmarc, ssl }) {
  const issues = [];
  if (mx.status !== "present") {
    issues.push(
      mx.nullMx
        ? "This domain publishes a null MX record, so it does not accept email."
        : "No MX records found, so this domain cannot receive email.",
    );
  }
  if (spf.status === "missing") {
    issues.push("No SPF record found. Add one to say which servers may send email for this domain.");
  } else {
    if (spf.records.length > 1) {
      issues.push("Multiple SPF records found. Keep exactly one, or SPF checks can fail.");
    }
    if (spf.allMechanism === "+all") {
      issues.push("SPF ends with +all, which lets any server send email as this domain. Use -all or ~all instead.");
    } else if (spf.allMechanism === "?all") {
      issues.push("SPF ends with ?all (neutral). Consider -all or ~all for stronger protection.");
    } else if (!spf.allMechanism) {
      issues.push("SPF record has no all mechanism, so receivers get no clear rule for unlisted senders.");
    }
  }
  if (dmarc.status === "missing") {
    issues.push("No DMARC record found. Add one at _dmarc to protect the domain from spoofing.");
  } else {
    if (dmarc.records.length > 1) {
      issues.push("Multiple DMARC records found. Keep exactly one.");
    }
    if (dmarc.policy === "none") {
      issues.push("DMARC policy is p=none, so it only monitors. Move to quarantine or reject when ready.");
    } else if (!dmarc.policy) {
      issues.push("DMARC record has no valid p= policy tag.");
    }
  }
  if (ssl.status === "expired") {
    issues.push("The SSL/TLS certificate has expired. Renew it to avoid browser warnings.");
  } else if (ssl.status === "not-yet-valid") {
    issues.push("The SSL/TLS certificate is not valid yet.");
  } else if (ssl.status === "invalid") {
    issues.push("The SSL/TLS certificate could not be validated (for example, self-signed or issued for another name).");
  } else if (ssl.status === "unreachable") {
    issues.push("Could not connect over HTTPS to check the SSL/TLS certificate.");
  } else if (ssl.valid && ssl.daysRemaining <= 14) {
    issues.push(`The SSL/TLS certificate expires in ${ssl.daysRemaining} day(s). Renew it soon.`);
  }
  return issues;
}

export function parseDohMx(answers) {
  return (answers || [])
    .map((answer) => {
      const match = String(answer.data).trim().match(/^(\d+)\s+(\S+)$/);
      if (!match) return null;
      return {
        priority: Number(match[1]),
        exchange: match[2].replace(/\.$/, "") || ".",
      };
    })
    .filter(Boolean);
}

export function parseDohTxt(answers) {
  return (answers || []).map((answer) => {
    const quoted = [...String(answer.data).matchAll(/"([^"]*)"/g)].map((m) => m[1]);
    return [quoted.length ? quoted.join("") : String(answer.data)];
  });
}

// Some resolvers refuse MX/TXT queries. When the system resolver does that,
// fall back to a free DNS-over-HTTPS lookup so the check still works.
async function dohLookup(name, type) {
  const url = `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${type}`;
  const response = await fetch(url, {
    headers: { accept: "application/dns-json" },
    signal: AbortSignal.timeout(5_000),
  });
  if (!response.ok) throw new Error(`DoH lookup failed (${response.status})`);
  const body = await response.json();
  if (body.Status === 3) return null; // NXDOMAIN
  if (body.Status !== 0) throw new Error(`DoH lookup failed (status ${body.Status})`);
  const answers = (body.Answer || []).filter(
    (a) => a.type === (type === "MX" ? 15 : 16),
  );
  if (!answers.length) return null;
  return type === "MX" ? parseDohMx(answers) : parseDohTxt(answers);
}

async function dnsOrMissing(name, type, nativeLookup) {
  try {
    return await nativeLookup(name);
  } catch (error) {
    if (["ENODATA", "ENOTFOUND", "ENONAME"].includes(error.code)) return null;
    try {
      return await dohLookup(name, type);
    } catch {
      throw new CheckError(
        `DNS lookup failed (${error.code || "unknown error"}).`,
        502,
        "dns_error",
      );
    }
  }
}

function isPrivateIp(ip) {
  if (isIP(ip) === 4) {
    const [a, b] = ip.split(".").map(Number);
    return (
      a === 0 || a === 10 || a === 127 ||
      (a === 100 && b >= 64 && b <= 127) ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      a >= 224
    );
  }
  if (isIP(ip) === 6) {
    const lower = ip.toLowerCase();
    return (
      lower === "::" || lower === "::1" ||
      /^fe[89ab]/.test(lower) || lower.startsWith("fc") || lower.startsWith("fd")
    );
  }
  return true;
}

export async function checkSsl(domain, options = {}) {
  const port = options.port || 443;
  let addresses = [];
  try {
    addresses = options.skipAddressCheck
      ? [{ address: "93.184.216.34", family: 4 }]
      : await lookup(domain, { all: true });
  } catch {
    return {
      status: "unreachable", valid: false, issuer: null, subject: null,
      validFrom: null, validTo: null, daysRemaining: null, protocol: null,
      error: "Domain does not resolve to an IP address.",
    };
  }
  if (!addresses.length || addresses.some((a) => isPrivateIp(a.address))) {
    return {
      status: "unreachable", valid: false, issuer: null, subject: null,
      validFrom: null, validTo: null, daysRemaining: null, protocol: null,
      error: "Domain resolves to a private or reserved address.",
    };
  }

  return new Promise((resolve) => {
    const socket = tls.connect(
      {
        host: domain,
        port,
        servername: domain,
        rejectUnauthorized: false,
        timeout: TLS_TIMEOUT_MS,
      },
      () => {
        const cert = socket.getPeerCertificate();
        const validFrom = cert.valid_from ? new Date(cert.valid_from) : null;
        const validTo = cert.valid_to ? new Date(cert.valid_to) : null;
        const now = new Date();
        const daysRemaining = validTo
          ? Math.floor((validTo - now) / 86_400_000)
          : null;
        let status;
        if (validTo && now > validTo) status = "expired";
        else if (validFrom && now < validFrom) status = "not-yet-valid";
        else if (!socket.authorized) status = "invalid";
        else status = "valid";
        const result = {
          status,
          valid: status === "valid",
          issuer: cert.issuer?.O || cert.issuer?.CN || null,
          subject: cert.subject?.CN || null,
          validFrom: validFrom?.toISOString() ?? null,
          validTo: validTo?.toISOString() ?? null,
          daysRemaining,
          protocol: socket.getProtocol(),
          error: socket.authorized
            ? null
            : socket.authorizationError?.message || "Certificate not authorized.",
        };
        socket.end();
        resolve(result);
      },
    );
    socket.on("timeout", () => {
      socket.destroy();
      resolve({
        status: "unreachable", valid: false, issuer: null, subject: null,
        validFrom: null, validTo: null, daysRemaining: null, protocol: null,
        error: `TLS connection timed out after ${TLS_TIMEOUT_MS} ms.`,
      });
    });
    socket.on("error", (error) => {
      resolve({
        status: "unreachable", valid: false, issuer: null, subject: null,
        validFrom: null, validTo: null, daysRemaining: null, protocol: null,
        error: error.message,
      });
    });
  });
}

export async function checkDomain(input) {
  const domain = normalizeDomain(input);
  const [mxRecords, txtRecords, dmarcTxtRecords, ssl] = await Promise.all([
    dnsOrMissing(domain, "MX", resolveMx),
    dnsOrMissing(domain, "TXT", resolveTxt),
    dnsOrMissing(`_dmarc.${domain}`, "TXT", resolveTxt),
    checkSsl(domain),
  ]);

  const records = (mxRecords || [])
    .map((r) => ({ exchange: r.exchange, priority: r.priority }))
    .sort((a, b) => a.priority - b.priority);
  const nullMx = records.length > 0 && records.every((r) => r.exchange === ".");
  const mx = {
    status: records.length && !nullMx ? "present" : "missing",
    provider: detectProvider(records),
    records,
    nullMx,
  };
  const joinTxt = (rows) => (rows || []).map((chunks) => chunks.join(""));
  const spf = parseSpf(joinTxt(txtRecords));
  const dmarc = parseDmarc(joinTxt(dmarcTxtRecords));
  const deliverabilityScore = calculateScore({ mx, spf, dmarc, ssl });
  const issues = buildIssues({ mx, spf, dmarc, ssl });

  return {
    ok: true,
    domain,
    deliverabilityScore,
    mx: { status: mx.status, provider: mx.provider, records: mx.records },
    spf: { status: spf.status, record: spf.record, allMechanism: spf.allMechanism },
    dmarc: { status: dmarc.status, policy: dmarc.policy, record: dmarc.record },
    ssl,
    issues,
    checkedAt: new Date().toISOString(),
  };
}
