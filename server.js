import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import handler from "./api/check.js";

const port = Number(process.env.PORT || 3000);
const demoPage = await readFile(new URL("./public/index.html", import.meta.url));

const server = createServer(async (req, res) => {
  const url = new URL(req.url || "/", `http://${req.headers.host || "localhost"}`);

  if (url.pathname === "/" || url.pathname === "/index.html") {
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    return res.end(demoPage);
  }
  if (url.pathname === "/api/check") {
    return handler(req, res);
  }
  if (url.pathname === "/health") {
    res.writeHead(200, { "Content-Type": "application/json; charset=utf-8" });
    return res.end(JSON.stringify({ ok: true }));
  }
  res.writeHead(404, { "Content-Type": "application/json; charset=utf-8" });
  return res.end(
    JSON.stringify({
      ok: false,
      error: { code: "not_found", message: "Route not found." },
    }),
  );
});

server.listen(port, () => {
  console.log(`Domain Deliverability Inspector running at http://localhost:${port}`);
});
