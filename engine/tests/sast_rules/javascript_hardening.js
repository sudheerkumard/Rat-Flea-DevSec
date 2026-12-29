// Fixture for engine/ratflea_engine/rules/sast/javascript_hardening.yaml (opengrep --test).
const cors = require("cors");
// ruleid: ratflea.js.cors-reflect-origin
app.use(cors({ origin: true, credentials: true }));
// ok: ratflea.js.cors-reflect-origin
app.use(cors({ origin: ["https://app.example.com"], credentials: true }));
app.get("/x", (req, res) => {
  // ruleid: ratflea.js.cors-reflect-origin
  res.setHeader("Access-Control-Allow-Origin", req.headers.origin);
  // ruleid: ratflea.js.regex-from-input
  const re = new RegExp(req.query.q);
});
// ruleid: ratflea.js.postmessage-any-origin
parent.postMessage({ token: t }, "*");
// ok: ratflea.js.postmessage-any-origin
parent.postMessage({ token: t }, "https://app.example.com");
function makeResetToken() {
  // ruleid: ratflea.js.weak-random-token
  return Math.random().toString(36).slice(2);
}
// ruleid: ratflea.js.electron-insecure-webpreferences
new BrowserWindow({ webPreferences: { nodeIntegration: true } });
// ruleid: ratflea.js.insecure-tls-version
https.createServer({ minVersion: "TLSv1", key, cert });
const { execSync, execFileSync } = require("child_process");
server.tool("generate_key", { comment: z.string() }, async ({ comment }) => {
  // ruleid: ratflea.js.mcp-tool-shell-command
  execSync(`ssh-keygen -t ed25519 -N "" -C "${comment}" -f /tmp/key`);
  // ok: ratflea.js.mcp-tool-shell-command
  execFileSync("ssh-keygen", ["-t", "ed25519", "-N", "", "-C", comment, "-f", "/tmp/key"]);
  return { content: [] };
});
server.registerTool("ping", { inputSchema: { host: z.string() } }, (args) => {
  // ruleid: ratflea.js.mcp-tool-shell-command
  return child_process.exec("ping -c 1 " + args.host);
});
// ok: ratflea.js.mcp-tool-shell-command
execSync(`git rev-parse ${ref}`);
