> Part of the [SOVEREIGN specification](../README.md). See [ROADMAP.md](../ROADMAP.md) for the full phase index.

# Phase 2 — MCP Gateway

1. **MCP transport** — JSON-RPC over WebSocket as the primary transport;
   define message format, request/response structure, error handling.
2. **Authentication** — API key auth for agents; generate/validate
   keys; support key rotation; log all authentication attempts.
3. **Agent identity** — Agent ID and Session ID for every connection;
   track active sessions; enforce session limits per agent.
4. **Rate limiting** — per agent and per session; configurable limits
   (requests/second, requests/minute, concurrent requests); structured
   error responses when exceeded.
5. **Request validation** — validate structure of all incoming
   requests; check required params, types, ranges; reject malformed
   requests before they reach the World.
6. **Capability routing** — route validated requests to the appropriate
   handler (filesystem → Filesystem Manager, packages → Package
   Manager, process → Process Executor); log routing decisions.
7. **Initial capability interfaces** — implement the most critical MCP
   interfaces first: `world.files.read/write/list/delete`,
   `world.packages.request/list/remove`, `world.process.run/list/kill`.
   Keep interfaces simple but structured.
8. **Response structuring** — explicit status codes, metadata, error
   info; no free-form text requiring parsing; success/failure/warnings
   all explicitly encoded.
