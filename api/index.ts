import type { IncomingMessage, ServerResponse } from 'node:http';
import { evaluateToolCall } from '../src/engine/analyzer.js';
import { auditMcpConfig, SAMPLE_MCP_CONFIG } from '../src/engine/mcpAuditor.js';
import { RED_TEAM_SCENARIOS } from '../src/engine/scenarios.js';
import { DEFAULT_POLICY, validatePolicyInput, type AuditLogEntry, type EvaluationResult, type PolicyConfig, type TaintState, type ToolCallInput } from '../src/engine/types.js';

interface SessionBucket {
  policy: PolicyConfig;
  logs: AuditLogEntry[];
  taint: TaintState;
}

const sessions = new Map<string, SessionBucket>();

function emptyTaint(): TaintState {
  return {
    untrustedInput: false,
    untrustedSources: [],
    privateDataAccess: false,
    privateSources: [],
    externalExfiltration: false,
    externalTargets: [],
    lethalTrifectaTriggered: false,
  };
}

function getSessionId(req: IncomingMessage): string {
  const header = req.headers['x-agentgate-session'];
  const raw = Array.isArray(header) ? header[0] : header;
  const cleaned = typeof raw === 'string' ? raw.replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 64) : '';
  return cleaned || 'api-default';
}

function getBucket(sid: string): SessionBucket {
  let b = sessions.get(sid);
  if (!b) {
    b = { policy: { ...DEFAULT_POLICY }, logs: [], taint: emptyTaint() };
    sessions.set(sid, b);
  }
  return b;
}

function recordLog(sid: string, result: EvaluationResult, source: AuditLogEntry['source'], payloadPreview: string) {
  const bucket = getBucket(sid);
  bucket.logs.unshift({
    id: result.id,
    timestamp: result.timestamp,
    toolName: result.toolName.slice(0, 120),
    decision: result.decision,
    wouldDecision: result.wouldDecision,
    riskScore: result.riskScore,
    latencyMs: result.latencyMs,
    summary: result.summary,
    findingsCount: result.findings.length,
    lethalTrifecta: result.taint.lethalTrifectaTriggered && result.decision !== 'ALLOW',
    source,
    payloadPreview: payloadPreview.slice(0, 180),
  });
  if (bucket.logs.length > 100) bucket.logs = bucket.logs.slice(0, 100);
}

function getStats(logs: AuditLogEntry[]) {
  const total = logs.length;
  const blocked = logs.filter((l) => l.decision === 'BLOCK').length;
  const approval = logs.filter((l) => l.decision === 'REQUIRE_APPROVAL').length;
  const allowed = logs.filter((l) => l.decision === 'ALLOW').length;
  const trifectaCaught = logs.filter((l) => l.lethalTrifecta).length;
  const avgLatencyMs =
    total > 0 ? Number((logs.reduce((a, b) => a + b.latencyMs, 0) / total).toFixed(2)) : 0;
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
  const sid = getSessionId(req);
  const bucket = getBucket(sid);

  try {
    if (pathname === '/api/health' && method === 'GET') {
      return send(res, 200, { ok: true, name: 'agentgate', version: '1.1.0', runtime: 'vercel' });
    }
    if (pathname === '/api/policy' && method === 'GET') {
      return send(res, 200, bucket.policy);
    }
    if (pathname === '/api/policy' && method === 'PUT') {
      const body = (await readBody(req)) as unknown as Partial<PolicyConfig>;
      const validated = validatePolicyInput(body, bucket.policy);
      if (!validated.ok) return send(res, 400, { error: validated.error });
      bucket.policy = validated.policy;
      return send(res, 200, bucket.policy);
    }
    if (pathname === '/api/policy/reset' && method === 'POST') {
      bucket.policy = { ...DEFAULT_POLICY };
      return send(res, 200, bucket.policy);
    }
    if (pathname === '/api/scenarios' && method === 'GET') {
      return send(res, 200, { scenarios: RED_TEAM_SCENARIOS, sampleMcpConfig: SAMPLE_MCP_CONFIG });
    }
    if (pathname === '/api/taint/reset' && method === 'POST') {
      bucket.taint = emptyTaint();
      return send(res, 200, { ok: true });
    }
    if (pathname === '/api/evaluate' && method === 'POST') {
      const body = await readBody(req);
      const toolName = typeof body.toolName === 'string' ? body.toolName.trim() : '';
      if (!toolName) return send(res, 400, { error: 'toolName is required and cannot be empty.' });
      const clientTaint = body.priorTaint as Partial<TaintState> | undefined;
      const mergedTaint: Partial<TaintState> = {
        untrustedInput: Boolean(bucket.taint.untrustedInput || clientTaint?.untrustedInput),
        untrustedSources: Array.from(new Set([...bucket.taint.untrustedSources, ...(clientTaint?.untrustedSources ?? [])])),
        privateDataAccess: Boolean(bucket.taint.privateDataAccess || clientTaint?.privateDataAccess),
        privateSources: Array.from(new Set([...bucket.taint.privateSources, ...(clientTaint?.privateSources ?? [])])),
        externalExfiltration: Boolean(bucket.taint.externalExfiltration || clientTaint?.externalExfiltration),
        externalTargets: Array.from(new Set([...bucket.taint.externalTargets, ...(clientTaint?.externalTargets ?? [])])),
      };
      const input: ToolCallInput = {
        toolName,
        arguments: (body.arguments as Record<string, unknown>) ?? {},
        contextText: body.contextText ? String(body.contextText) : undefined,
        trustLevel: body.trustLevel === 'untrusted_external' ? 'untrusted_external' : 'trusted_user',
        priorTaint: mergedTaint,
      };
      const result = evaluateToolCall(input, bucket.policy);
      bucket.taint = result.taint;
      const source = body.source === 'playground' || body.source === 'simulator' ? body.source : 'api';
      recordLog(sid, result, source, JSON.stringify(input.arguments));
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
          bucket.policy,
        );
        taint = result.taint;
        stepResults.push(result);
        recordLog(sid, result, 'simulator', `${scenario.title} — ${step.label}`);
        if (result.decision === 'BLOCK') {
          blockedAtStep = step.stepNumber;
          break;
        }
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
      return send(res, 200, { entries: bucket.logs, stats: getStats(bucket.logs) });
    }
    if (pathname === '/api/logs' && method === 'DELETE') {
      bucket.logs = [];
      return send(res, 200, { ok: true });
    }
    return send(res, 404, { error: 'Not found' });
  } catch (err) {
    return send(res, 400, { error: (err as Error).message || 'Bad request' });
  }
}
