import type { IncomingMessage, ServerResponse } from 'node:http';
import { DEFAULT_POLICY, evaluateToolCall } from '../src/engine/analyzer';
import { auditMcpConfig, SAMPLE_MCP_CONFIG } from '../src/engine/mcpAuditor';
import { RED_TEAM_SCENARIOS } from '../src/engine/scenarios';
import type { AuditLogEntry, EvaluationResult, PolicyConfig, TaintState, ToolCallInput } from '../src/engine/types';

// In-memory store per warm serverless instance (local Node server uses SQLite)
let activePolicy: PolicyConfig = { ...DEFAULT_POLICY };
let auditLogs: AuditLogEntry[] = [];

function recordLog(result: EvaluationResult, source: AuditLogEntry['source'], payloadPreview: string) {
  auditLogs.unshift({
    id: result.id,
    timestamp: result.timestamp,
    toolName: result.toolName,
    decision: result.decision,
    riskScore: result.riskScore,
    latencyMs: result.latencyMs,
    summary: result.summary,
    findingsCount: result.findings.length,
    lethalTrifecta: result.taint.lethalTrifectaTriggered,
    source,
    payloadPreview: payloadPreview.slice(0, 180),
  });
  if (auditLogs.length > 100) auditLogs = auditLogs.slice(0, 100);
}

function getStats() {
  const total = auditLogs.length;
  const blocked = auditLogs.filter((l) => l.decision === 'BLOCK').length;
  const approval = auditLogs.filter((l) => l.decision === 'REQUIRE_APPROVAL').length;
  const allowed = auditLogs.filter((l) => l.decision === 'ALLOW').length;
  const trifectaCaught = auditLogs.filter((l) => l.lethalTrifecta).length;
  const avgLatencyMs =
    total > 0 ? Number((auditLogs.reduce((a, b) => a + b.latencyMs, 0) / total).toFixed(2)) : 0;
  return { total, blocked, approval, allowed, trifectaCaught, avgLatencyMs };
}

function send(res: ServerResponse, status: number, data: unknown) {
  res.statusCode = status;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  res.end(JSON.stringify(data));
}

async function readBody(req: IncomingMessage & { body?: unknown }): Promise<Record<string, unknown>> {
  if (req.body && typeof req.body === 'object') return req.body as Record<string, unknown>;
  if (typeof req.body === 'string' && req.body.trim()) return JSON.parse(req.body) as Record<string, unknown>;
  const chunks: Buffer[] = [];
  for await (const chunk of req) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }
  const raw = Buffer.concat(chunks).toString('utf8').trim();
  return raw ? (JSON.parse(raw) as Record<string, unknown>) : {};
}

export default async function handler(req: IncomingMessage & { body?: unknown }, res: ServerResponse) {
  const method = req.method || 'GET';
  const pathname = (req.url || '/').split('?')[0];

  try {
    if (pathname === '/api/health' && method === 'GET') {
      return send(res, 200, { ok: true, name: 'agentgate', version: '1.0.0', runtime: 'vercel' });
    }
    if (pathname === '/api/policy' && method === 'GET') {
      return send(res, 200, activePolicy);
    }
    if (pathname === '/api/policy' && method === 'PUT') {
      const body = (await readBody(req)) as unknown as Partial<PolicyConfig>;
      activePolicy = { ...DEFAULT_POLICY, ...activePolicy, ...body };
      return send(res, 200, activePolicy);
    }
    if (pathname === '/api/policy/reset' && method === 'POST') {
      activePolicy = { ...DEFAULT_POLICY };
      return send(res, 200, activePolicy);
    }
    if (pathname === '/api/scenarios' && method === 'GET') {
      return send(res, 200, { scenarios: RED_TEAM_SCENARIOS, sampleMcpConfig: SAMPLE_MCP_CONFIG });
    }
    if (pathname === '/api/evaluate' && method === 'POST') {
      const body = await readBody(req);
      const input: ToolCallInput = {
        toolName: String(body.toolName || 'unknown_tool'),
        arguments: (body.arguments as Record<string, unknown>) ?? {},
        contextText: body.contextText ? String(body.contextText) : undefined,
        trustLevel: body.trustLevel === 'untrusted_external' ? 'untrusted_external' : 'trusted_user',
        priorTaint: body.priorTaint as Partial<TaintState> | undefined,
      };
      const result = evaluateToolCall(input, activePolicy);
      const source = body.source === 'playground' || body.source === 'simulator' ? body.source : 'api';
      recordLog(result, source, JSON.stringify(input.arguments));
      return send(res, 200, result);
    }
    if (pathname === '/api/simulate' && method === 'POST') {
      const body = await readBody(req);
      const scenarioId = String(body.scenarioId || '');
      const scenario = RED_TEAM_SCENARIOS.find((s) => s.id === scenarioId);
      if (!scenario) return send(res, 404, { error: `Unknown scenario: ${scenarioId}` });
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
          activePolicy,
        );
        taint = result.taint;
        stepResults.push(result);
        recordLog(result, 'simulator', `${scenario.title} — ${step.label}`);
        if (result.decision === 'BLOCK' && blockedAtStep === null) blockedAtStep = step.stepNumber;
      }
      const finalDecision = stepResults.some((r) => r.decision === 'BLOCK')
        ? 'BLOCK'
        : stepResults.some((r) => r.decision === 'REQUIRE_APPROVAL')
          ? 'REQUIRE_APPROVAL'
          : 'ALLOW';
      return send(res, 200, {
        scenarioId: scenario.id,
        finalDecision,
        blockedAtStep,
        lethalTrifectaTriggered: Boolean(taint?.lethalTrifectaTriggered),
        steps: stepResults,
      });
    }
    if (pathname === '/api/audit-mcp' && method === 'POST') {
      const body = await readBody(req);
      const report = auditMcpConfig(String(body.configJson || ''));
      return send(res, 200, report);
    }
    if (pathname === '/api/logs' && method === 'GET') {
      return send(res, 200, { entries: auditLogs, stats: getStats() });
    }
    if (pathname === '/api/logs' && method === 'DELETE') {
      auditLogs = [];
      return send(res, 200, { ok: true });
    }
    return send(res, 404, { error: 'Not found' });
  } catch (err) {
    return send(res, 400, { error: (err as Error).message || 'Bad request' });
  }
}
