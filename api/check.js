import { checkDomain, CheckError } from "../lib/check.js";

function setCors(res) {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "GET, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");
}

function sendJson(res, status, body) {
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  if (typeof res.status === "function" && typeof res.json === "function") {
    return res.status(status).json(body);
  }
  res.statusCode = status;
  res.end(JSON.stringify(body));
}

export default async function handler(req, res) {
  setCors(res);

  if (req.method === "OPTIONS") {
    res.statusCode = 204;
    return res.end();
  }
  if (req.method !== "GET") {
    res.setHeader("Allow", "GET, OPTIONS");
    return sendJson(res, 405, {
      ok: false,
      error: { code: "method_not_allowed", message: "Use GET." },
    });
  }

  const requestUrl = new URL(req.url || "/", "http://localhost");
  const domain = req.query?.domain ?? requestUrl.searchParams.get("domain");

  try {
    const result = await checkDomain(Array.isArray(domain) ? domain[0] : domain);
    res.setHeader(
      "Cache-Control",
      "public, s-maxage=300, stale-while-revalidate=600",
    );
    return sendJson(res, 200, result);
  } catch (error) {
    const status = error instanceof CheckError ? error.status : 500;
    return sendJson(res, status, {
      ok: false,
      error: {
        code: error instanceof CheckError ? error.code : "internal_error",
        message: status === 500 ? "Unexpected server error." : error.message,
      },
    });
  }
}
