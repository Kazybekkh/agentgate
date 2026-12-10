# AgentGate

**Runtime Security Firewall, Lethal-Trifecta Taint Tracker & MCP Config Auditor for AI Agents**

Built for **GenHacks 2026** (*AI, Agentic Systems, Cybersecurity, and Dev Tools* track).

## What it does

AI coding and autonomous agents connect to shells, databases, GitHub, email, and MCP servers. A single indirect prompt injection hidden in a PR comment, web page, or poisoned MCP tool description can trick an agent into reading `.env` or `~/.ssh/id_rsa` and exfiltrating secrets.

**AgentGate** sits in front of agent tool calls and MCP configurations with four defense layers:

1. **Recursive De-obfuscation**: Detects and decodes invisible Unicode Tag steganography (`U+E0000`–`U+E007F`), zero-width/bidi control characters, Base64 payloads, URL encoding, and hex escapes before inspection.
2. **Multi-Layer Tool-Call Risk Engine**: Scores prompt injections, pipe-to-shell RCE (`curl | bash`), destructive commands (`rm -rf`, `DROP TABLE`), SQL injection, cloud metadata SSRF (`169.254.169.254`), live secret leaks, and unlisted egress domains.
3. **Lethal Trifecta Taint Tracker**: Tracks cross-step session taint across *Untrusted Input* + *Private Data Access* + *External Egress* and automatically blocks exfiltration chains.
4. **Static MCP Config Auditor**: Scans `mcp.json` files and tool schemas for tool-description poisoning, unpinned `npx`/`uvx` packages, hardcoded credentials, plaintext HTTP endpoints, and cross-server Lethal Trifecta exposure, generating a hardened `agentgate.policy.json`.

## Running locally

```bash
npm install
npm test
npm run build
npm run start
```

Open `http://localhost:4100`.

## API endpoints

- `POST /api/evaluate` — Evaluate a single tool call against the active policy
- `POST /api/simulate` — Replay a multi-step red-team trace with cross-step taint tracking
- `POST /api/audit-mcp` — Audit an `mcp.json` configuration and generate a hardened policy
- `GET / PUT /api/policy` — Inspect or update persisted firewall rules
- `GET / DELETE /api/logs` — Query or clear the SQLite audit log
