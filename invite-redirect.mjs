import { createServer } from "node:http";

const target = new URL("/admin", process.env.APP_ORIGIN ?? "http://localhost:8080");
if (target.protocol !== "http:" || !["localhost", "127.0.0.1", "[::1]"].includes(target.hostname)) {
  throw new Error("The development invitation redirect requires a local HTTP portal.");
}

createServer((request, response) => {
  if (!["GET", "HEAD"].includes(request.method) || request.url !== "/") {
    response.writeHead(404);
    response.end();
    return;
  }
  // With no fragment in Location, the browser carries Supabase's fragment forward.
  response.writeHead(303, { Location: target.href, "Cache-Control": "no-store" });
  response.end();
}).listen(3000, "localhost", () => console.log("Supabase invite redirect listening on http://localhost:3000"));
