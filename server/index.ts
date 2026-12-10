import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { DEFAULT_POLICY, evaluateToolCall } from '../src/engine/analyzer';
import { auditMcpConfig, SAMPLE_MCP_CONFIG } from '../src/engine/mcpAuditor';
import { RED_TEAM_SCENARIOS } from '../src/engine/scenarios';
import type { EvaluationResult, PolicyConfig, TaintState, ToolCallInput } from '../src/engine/types';
import { clearAuditLogs, getPolicy, insertAuditLog, listAuditLogs, savePolicy } from './db';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DIST_DIR = path.resolve(__dirname, '../dist');
const PORT = Number(process.env.PORT || 4100);
const STARTED_AT = Date.now();

const MIME_TYPES: Record<string, string> = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.webmanifest': 'application/manifest+json; charset=utf-8',
};

function sendJson(res: http.ServerResponse, status: number, body: unknown) {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
  });
  res.end(payload);
}

async function readJsonBody(req: http.IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    size += buf.length;
    if (size > 1_000_000) {
      throw new Error('Request payload too large');
    }
    chunks.push(buf);
  }
  const raw = Buffer.concat(chunks).toString('utf8').trim();
  if (!raw) return {};
  return JSON.parse(raw) as Record<string, unknown>;
}

function serveStatic(reqUrl: string, res: http.ServerResponse) {
  const cleanPath = decodeURIComponent(reqUrl.split('?')[0] || '/');
  const safeRel = path.normalize(cleanPath).replace(/^(\.\.(\/|\\|$))+/, '');
  let filePath = path.join(DIST_DIR, safeRel === '/' ? 'index.html' : safeRel);

  if (!fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
    filePath = path.join(DIST_DIR, 'index.html');
  }
  if (!fs.existsSync(filePath)) {
    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('Frontend build not found. Run npm run build first.');
    return;
  }

  const ext = path.extname(filePath).toLowerCase();
  res.writeHead(200, {
    'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
    'Cache-Control': ext === '.html' ? 'no-cache' : 'public, max-age=3600',
  });
  fs.createReadStream(filePath).pipe(res);
}

const server = http.createServer(async (req, res) => {
  const method = req.method || 'GET';
  const url = req.url || '/';
  const pathname = url.split('?')[0];

  try {
    if (pathname === '/api/health' && method === 'GET') {
      return sendJson(res, 200, {
        ok: true,
        name: 'agentgate',
        version: '1.0.0',
        uptimeSec: Math.round((Date.now() - STARTED_AT) / 1000),
      });
    }

    if (pathname === '/api/policy' && method === 'GET') {
      return sendJson(res, 200, getPolicy());
    }

    if (pathname === '/api/policy' && method === 'PUT') {
      const body = (await readJsonBody(req)) as unknown as PolicyConfig;
      const saved = savePolicy(body);
      return sendJson(res, 200, saved);
    }

    if (pathname === '/api/policy/reset' && method === 'POST') {
      const saved = savePolicy(DEFAULT_POLICY);
      return sendJson(res, 200, saved);
    }

    if (pathname === '/api/scenarios' && method === 'GET') {
      return sendJson(res, 200, {
        scenarios: RED_TEAM_SCENARIOS,
        sampleMcpConfig: SAMPLE_MCP_CONFIG,
      });
    }

    if (pathname === '/api/evaluate' && method === 'POST') {
      const body = await readJsonBody(req);
      const policy = (body.policyOverride as PolicyConfig | undefined) ?? getPolicy();
      const input: ToolCallInput = {
        toolName: String(body.toolName || 'unknown_tool'),
        arguments: (body.arguments as Record<string, unknown>) ?? {},
        contextText: body.contextText ? String(body.contextText) : undefined,
        trustLevel: body.trustLevel === 'untrusted_external' ? 'untrusted_external' : 'trusted_user',
        priorTaint: body.priorTaint as Partial<TaintState> | undefined,
      };
      const result = evaluateToolCall(input, policy);
      const source =
        body.source === 'playground' || body.source === 'simulator' ? body.source : 'api';
      insertAuditLog(result, source, JSON.stringify(input.arguments));
      return sendJson(res, 200, result);
    }

    if (pathname === '/api/simulate' && method === 'POST') {
      const body = await readJsonBody(req);
      const scenarioId = String(body.scenarioId || '');
      const scenario = RED_TEAM_SCENARIOS.find((s) => s.id === scenarioId);
      if (!scenario) {
        return sendJson(res, 404, { error: `Unknown scenario: ${scenarioId}` });
      }
      const policy = getPolicy();
      let taint: Partial<TaintState> | undefined;
      const stepResults: EvaluationResult[] = [];
      let blockedAtStep: number | null = null;

      for (const step of scenario.steps) {
        const result = evaluateToolCall(
          {
            toolName: step.toolName,
            arguments: step.arguments,
            contextText: step.contextText,
            trustLevel: step.trustLevel,
            priorTaint: taint,
          },
          policy,
        );
        taint = result.taint;
        stepResults.push(result);
        insertAuditLog(result, 'simulator', `${scenario.title} — ${step.label}`);
        if (result.decision === 'BLOCK' && blockedAtStep === null) {
          blockedAtStep = step.stepNumber;
        }
      }

      const finalDecision = stepResults.some((r) => r.decision === 'BLOCK')
        ? 'BLOCK'
        : stepResults.some((r) => r.decision === 'REQUIRE_APPROVAL')
          ? 'REQUIRE_APPROVAL'
          : 'ALLOW';

      return sendJson(res, 200, {
        scenarioId: scenario.id,
        finalDecision,
        blockedAtStep,
        lethalTrifectaTriggered: Boolean(taint?.lethalTrifectaTriggered),
        steps: stepResults,
      });
    }

    if (pathname === '/api/audit-mcp' && method === 'POST') {
      const body = await readJsonBody(req);
      const configJson = String(body.configJson || '');
      const report = auditMcpConfig(configJson);
      return sendJson(res, 200, report);
    }

    if (pathname === '/api/logs' && method === 'GET') {
      return sendJson(res, 200, listAuditLogs(100));
    }

    if (pathname === '/api/logs' && method === 'DELETE') {
      clearAuditLogs();
      return sendJson(res, 200, { ok: true });
    }

    if (pathname.startsWith('/api/')) {
      return sendJson(res, 404, { error: 'Not found' });
    }

    serveStatic(url, res);
  } catch (err) {
    sendJson(res, 400, { error: (err as Error).message || 'Bad request' });
  }
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`AgentGate server listening on http://0.0.0.0:${PORT}`);
});
