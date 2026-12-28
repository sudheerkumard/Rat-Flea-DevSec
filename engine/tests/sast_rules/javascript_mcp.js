// Fixture for engine/myelin_engine/rules/sast/javascript_mcp.yaml (opengrep --test). Not executed.
const express = require("express");
const app = express();

app.get("/sse", requireBearer, async (req, res) => {
  transport = new SSEServerTransport("/messages", res);
  await server.connect(transport);
});
// ruleid: nervve.js.mcp-route-missing-middleware
app.post("/messages", async (req, res) => {
  await transport.handlePostMessage(req, res);
});
// ok: nervve.js.mcp-route-missing-middleware
app.post("/mcp", requireBearer, (req, res) => handle(req, res));
// ok: nervve.js.mcp-route-missing-middleware
app.get("/healthz", (req, res) => res.send("ok"));

const open = express.Router();
// ok: nervve.js.mcp-route-missing-middleware
open.post("/mcp", (req, res) => handle(req, res));
// ok: nervve.js.mcp-route-missing-middleware
open.get("/mcp", (req, res) => handle(req, res));
