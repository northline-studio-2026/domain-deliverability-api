# Domain DNS, SSL & Deliverability Inspector API

A small, dependency-free Node.js API that checks a domain's email and TLS
setup and returns clean, structured JSON: MX records and detected email
provider, SPF record, DMARC record and policy, SSL/TLS certificate status,
an overall deliverability score (0–100), and a plain-English issues list.

Built for free deployment on [Vercel](https://vercel.com). It also runs
locally with plain Node.js 18 or newer — there are no packages to install and
no paid third-party APIs. DNS checks use Node's built-in `dns/promises`
module (with a free DNS-over-HTTPS fallback when a resolver refuses MX/TXT
queries) and the certificate check uses the built-in `tls` module.

## Demo

Open `/` on the deployed site (or `http://localhost:3000` locally) for a
simple demo page. Enter a domain and the page calls the API and prints the
JSON result.

## API

### `GET /api/check?domain=<domain>`

```bash
curl "https://your-deployment.vercel.app/api/check?domain=github.com"
```

The `domain` parameter accepts a bare domain (`github.com`), a URL, or an
email address. Only public domains are accepted; local, private, and
IP-address inputs are rejected.

### Example response

```json
{
  "ok": true,
  "domain": "google.com",
  "deliverabilityScore": 98,
  "mx": {
    "status": "present",
    "provider": "Google Workspace",
    "records": [{ "exchange": "smtp.google.com", "priority": 10 }]
  },
  "spf": {
    "status": "present",
    "record": "v=spf1 include:_spf.google.com ~all",
    "allMechanism": "~all"
  },
  "dmarc": {
    "status": "present",
    "policy": "reject",
    "record": "v=DMARC1; p=reject; rua=mailto:mailauth-reports@google.com"
  },
  "ssl": {
    "status": "valid",
    "valid": true,
    "issuer": "Google Trust Services",
    "subject": "*.google.com",
    "validFrom": "2026-11-01T00:00:00.000Z",
    "validTo": "2027-01-24T00:00:00.000Z",
    "daysRemaining": 53,
    "protocol": "TLSv1.3",
    "error": null
  },
  "issues": [],
  "checkedAt": "2026-12-02T13:34:39.889Z"
}
```

Certificate dates and `daysRemaining` vary per request.

### Response fields

| Field | Description |
| --- | --- |
| `ok` | `true` when the check ran (even if the score is low) |
| `domain` | Normalized domain that was checked |
| `deliverabilityScore` | Overall score, 0–100 (see below) |
| `mx` | `status` (`present`/`missing`), detected `provider`, and `records` |
| `spf` | `status`, raw `record`, and `allMechanism` (`-all`, `~all`, …) |
| `dmarc` | `status`, `policy` (`none`/`quarantine`/`reject`), and raw `record` |
| `ssl` | Certificate `status`, `valid`, `issuer`, `subject`, validity dates, `daysRemaining`, and TLS `protocol` |
| `issues` | Plain-English list of problems found (empty when all is well) |
| `checkedAt` | ISO 8601 timestamp of the check |

Detected providers include Google Workspace, Microsoft 365, Zoho Mail,
Proton Mail, iCloud Mail, Fastmail, Cloudflare Email Routing, Mimecast,
Proofpoint, and others; unrecognized MX hosts report `Other / custom`.

### Score breakdown

- MX records present: 30 points
- SPF present: 20 points, plus up to 5 for a strict `all` mechanism
  (`-all` 5, `~all` 3, `?all` 1, `+all` 0)
- DMARC present: 15 points, plus policy points (`reject` 10,
  `quarantine` 7, `none` 3)
- Valid SSL/TLS certificate: 20 points (less when it expires within
  14 days)

### Errors

Errors return structured JSON with a matching HTTP status code:

```json
{
  "ok": false,
  "error": {
    "code": "bad_request",
    "message": "Missing required query parameter: domain"
  }
}
```

- `400` — missing/invalid domain or a local/private/IP input
- `405` — method other than `GET` (or `OPTIONS`)
- `502` — DNS lookup failure

CORS is enabled (`Access-Control-Allow-Origin: *`), so the API can be
called directly from browser JavaScript on any origin.

## Run locally

Requires Node.js 18 or newer. No dependencies, so no install step:

```bash
npm start
# Domain Deliverability Inspector running at http://localhost:3000
```

Then open <http://localhost:3000> or call the API:

```bash
curl "http://localhost:3000/api/check?domain=github.com"
curl "http://localhost:3000/api/check?domain=google.com"
```

Run the unit tests (parsing, provider detection, scoring — no network
needed):

```bash
npm test
```

## Deploy to Vercel (free)

1. Push this repository to GitHub.
2. In Vercel, choose **Add New → Project** and import the repository.
3. Keep the default settings — no build command or environment variables
   are needed. `vercel.json` already configures the API function and CORS
   headers.
4. Deploy. The demo page is served at `/` and the API at `/api/check`.

Alternatively, with the Vercel CLI:

```bash
npx vercel --prod
```

## Project structure

```text
api/check.js        Vercel serverless handler for GET /api/check (CORS, errors)
lib/check.js        Core checks (DNS MX/SPF/DMARC, TLS certificate, scoring)
public/index.html   Demo page served at /
server.js           Local Node.js server (demo page + API + /health)
test/check.test.js  Unit tests for parsing, provider detection, and scoring
vercel.json         Vercel function and CORS header configuration
openapi.json        OpenAPI 3.0 specification for the API
```

## Notes and limits

- DKIM is not checked: DKIM records live under a selector name that cannot
  be discovered from the domain alone, so the score does not penalize it.
- The certificate check connects to port 443 with the domain as the TLS
  server name, so it reports the certificate a browser would see.
- This is a public inspection utility: add rate limiting or authentication
  at your hosting layer before exposing it to heavy or untrusted traffic.

## License

MIT
