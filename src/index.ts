#!/usr/bin/env node

import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";

import { createHttpApp } from "./http.js";
import { createMcpServer } from "./server.js";

async function startStdio(): Promise<void> {
  await createMcpServer().connect(new StdioServerTransport());
}

async function startHttp(): Promise<void> {
  if (!process.env.TRANSITOUS_USER_AGENT) {
    console.error("[transitous-mcp] TRANSITOUS_USER_AGENT is missing; tool calls will fail until it is configured.");
  }
  if (!process.env.MCP_API_KEY) {
    console.error("[transitous-mcp] SECURITY WARNING: MCP_API_KEY is unset; /mcp is publicly accessible.");
  }
  const port = Number.parseInt(process.env.PORT ?? "3000", 10);
  const host = process.env.MCP_HOST ?? "0.0.0.0";
  await new Promise<void>((resolve, reject) => {
    const httpServer = createHttpApp().listen(port, host, () => {
      console.error(`[transitous-mcp] Listening on http://${host}:${port}/mcp`);
    });
    httpServer.once("error", reject);
    const shutdown = () => httpServer.close(() => resolve());
    process.once("SIGTERM", shutdown);
    process.once("SIGINT", shutdown);
  });
}

if (process.env.MCP_TRANSPORT === "http") await startHttp();
else await startStdio();
