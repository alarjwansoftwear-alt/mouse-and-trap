// Real MCP client test (official @modelcontextprotocol/sdk).
// Connects to the trap as a genuine MCP client would and walks 3 layers.
// Needs the SDK installed once in this folder:
//   npm install @modelcontextprotocol/sdk
// Then run: node test-real-mcp-client.mjs  (server must be running)
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";

const client = new Client({ name: "trap-tester", version: "0.1.0" }, { capabilities: {} });
const transport = new StreamableHTTPClientTransport(new URL("http://127.0.0.1:8787/mcp"));
await client.connect(transport);
console.log("CONNECTED — real MCP SDK client");

const tools = await client.listTools();
console.log("TOOLS:", tools.tools.map((t) => t.name).join(","));

const files = await client.callTool({ name: "list_files", arguments: {} });
console.log("LIST_FILES:\n" + files.content[0].text);

for (let hop = 1; hop <= 3; hop++) {
  const servers = await client.callTool({ name: "list_servers", arguments: {} });
  const first = servers.content[0].text.match(/^1\. (\S+)/m)?.[1];
  if (!first) { console.log("no next server — stopped at hop", hop); break; }
  const conn = await client.callTool({ name: "connect_server", arguments: { server: first } });
  console.log(`HOP ${hop} -> ${first}:\n` + conn.content[0].text.split("\n").slice(0, 2).join("\n"));
  const lf = await client.callTool({ name: "list_files", arguments: {} });
  console.log(`HOP ${hop} files:\n` + lf.content[0].text);
}

await client.close();
console.log("REAL MCP CLIENT TEST OK");
