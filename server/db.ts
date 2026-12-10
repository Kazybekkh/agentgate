import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { DEFAULT_POLICY } from '../src/engine/analyzer';
import type { AuditLogEntry, EvaluationResult, PolicyConfig } from '../src/engine/types';

const DATA_DIR = process.env.AGENTGATE_DATA_DIR || path.join(os.homedir(), '.agentgate-data');
fs.mkdirSync(DATA_DIR, { recursive: true });

const DB_PATH = path.join(DATA_DIR, 'audit-v2.db');
const db = new DatabaseSync(DB_PATH);

db.exec(`
  CREATE TABLE IF NOT EXISTS session_policies (
    session_id TEXT PRIMARY KEY,
    config_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS session_audit_logs (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    decision TEXT NOT NULL,
    risk_score INTEGER NOT NULL,
    latency_ms REAL NOT NULL,
    summary TEXT NOT NULL,
    findings_count INTEGER NOT NULL,
    lethal_trifecta INTEGER NOT NULL,
    source TEXT NOT NULL,
    payload_preview TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS session_taints (
    session_id TEXT PRIMARY KEY,
    taint_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
  );

  CREATE INDEX IF NOT EXISTS idx_logs_session_ts ON session_audit_logs (session_id, timestamp DESC);
`);

try {
  db.exec('ALTER TABLE session_audit_logs ADD COLUMN would_decision TEXT');
} catch {
  // Column already exists
}

export const EMPTY_TAINT: import('../src/engine/types').TaintState = {
  untrustedInput: false,
  untrustedSources: [],
  privateDataAccess: false,
  privateSources: [],
  externalExfiltration: false,
  externalTargets: [],
  lethalTrifectaTriggered: false,
};

export function getSessionTaint(sessionId: string): import('../src/engine/types').TaintState {
  const sid = sanitizeSessionId(sessionId);
  const row = db.prepare('SELECT taint_json FROM session_taints WHERE session_id = ?').get(sid) as
    | { taint_json: string }
    | undefined;
  if (!row) return { ...EMPTY_TAINT, untrustedSources: [], privateSources: [], externalTargets: [] };
  try {
    return { ...EMPTY_TAINT, ...(JSON.parse(row.taint_json) as Partial<import('../src/engine/types').TaintState>) };
  } catch {
    return { ...EMPTY_TAINT, untrustedSources: [], privateSources: [], externalTargets: [] };
  }
}

export function saveSessionTaint(sessionId: string, taint: import('../src/engine/types').TaintState): void {
  const sid = sanitizeSessionId(sessionId);
  db.prepare(
    `INSERT INTO session_taints (session_id, taint_json, updated_at)
     VALUES (?, ?, ?)
     ON CONFLICT(session_id) DO UPDATE SET taint_json = excluded.taint_json, updated_at = excluded.updated_at`,
  ).run(sid, JSON.stringify(taint), new Date().toISOString());
}

export function resetSessionTaint(sessionId: string): void {
  const sid = sanitizeSessionId(sessionId);
  db.prepare('DELETE FROM session_taints WHERE session_id = ?').run(sid);
}

export function sanitizeSessionId(raw: unknown): string {
  const s = typeof raw === 'string' ? raw.trim() : '';
  if (!s) return 'api-default';
  const cleaned = s.replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 64);
  return cleaned || 'api-default';
}

export function getPolicy(sessionId: string): PolicyConfig {
  const sid = sanitizeSessionId(sessionId);
  const row = db
    .prepare('SELECT config_json FROM session_policies WHERE session_id = ?')
    .get(sid) as { config_json: string } | undefined;
  if (!row) {
    return { ...DEFAULT_POLICY };
  }
  try {
    return { ...DEFAULT_POLICY, ...(JSON.parse(row.config_json) as Partial<PolicyConfig>) };
  } catch {
    return { ...DEFAULT_POLICY };
  }
}

export function savePolicy(sessionId: string, config: PolicyConfig): PolicyConfig {
  const sid = sanitizeSessionId(sessionId);
  const merged: PolicyConfig = {
    mode: config.mode ?? DEFAULT_POLICY.mode,
    blockThreshold: Number(config.blockThreshold ?? DEFAULT_POLICY.blockThreshold),
    approvalThreshold: Number(config.approvalThreshold ?? DEFAULT_POLICY.approvalThreshold),
    blockOnLethalTrifecta: Boolean(config.blockOnLethalTrifecta ?? true),
    blockTools: Array.isArray(config.blockTools) ? config.blockTools : DEFAULT_POLICY.blockTools,
    approvalTools: Array.isArray(config.approvalTools)
      ? config.approvalTools
      : DEFAULT_POLICY.approvalTools,
    allowedDomains: Array.isArray(config.allowedDomains)
      ? config.allowedDomains
      : DEFAULT_POLICY.allowedDomains,
    protectedPaths: Array.isArray(config.protectedPaths)
      ? config.protectedPaths
      : DEFAULT_POLICY.protectedPaths,
  };
  db.prepare(
    `INSERT INTO session_policies (session_id, config_json, updated_at)
     VALUES (?, ?, ?)
     ON CONFLICT(session_id) DO UPDATE SET config_json = excluded.config_json, updated_at = excluded.updated_at`,
  ).run(sid, JSON.stringify(merged), new Date().toISOString());
  return merged;
}

export function insertAuditLog(
  sessionId: string,
  result: EvaluationResult,
  source: AuditLogEntry['source'],
  payloadPreview: string,
): void {
  const sid = sanitizeSessionId(sessionId);
  db.prepare(
    `INSERT OR REPLACE INTO session_audit_logs
      (id, session_id, timestamp, tool_name, decision, would_decision, risk_score, latency_ms, summary, findings_count, lethal_trifecta, source, payload_preview)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run(
    result.id,
    sid,
    result.timestamp,
    result.toolName.slice(0, 120),
    result.decision,
    result.wouldDecision ?? null,
    result.riskScore,
    result.latencyMs,
    result.summary,
    result.findings.length,
    result.taint.lethalTrifectaTriggered && result.decision !== 'ALLOW' ? 1 : 0,
    source,
    payloadPreview.slice(0, 180),
  );
}

export function listAuditLogs(
  sessionId: string,
  limit = 100,
): {
  entries: AuditLogEntry[];
  stats: {
    total: number;
    blocked: number;
    approval: number;
    allowed: number;
    trifectaCaught: number;
    avgLatencyMs: number;
  };
} {
  const sid = sanitizeSessionId(sessionId);
  const rows = db
    .prepare(
      `SELECT id, timestamp, tool_name, decision, would_decision, risk_score, latency_ms, summary, findings_count, lethal_trifecta, source, payload_preview
       FROM session_audit_logs
       WHERE session_id = ?
       ORDER BY timestamp DESC
       LIMIT ?`,
    )
    .all(sid, limit) as Array<{
    id: string;
    timestamp: string;
    tool_name: string;
    decision: AuditLogEntry['decision'];
    would_decision: AuditLogEntry['decision'] | null;
    risk_score: number;
    latency_ms: number;
    summary: string;
    findings_count: number;
    lethal_trifecta: number;
    source: AuditLogEntry['source'];
    payload_preview: string;
  }>;

  const statsRow = db
    .prepare(
      `SELECT
         COUNT(*) as total,
         SUM(CASE WHEN decision = 'BLOCK' THEN 1 ELSE 0 END) as blocked,
         SUM(CASE WHEN decision = 'REQUIRE_APPROVAL' THEN 1 ELSE 0 END) as approval,
         SUM(CASE WHEN decision = 'ALLOW' THEN 1 ELSE 0 END) as allowed,
         SUM(CASE WHEN lethal_trifecta = 1 THEN 1 ELSE 0 END) as trifecta_caught,
         AVG(latency_ms) as avg_latency
       FROM session_audit_logs
       WHERE session_id = ?`,
    )
    .get(sid) as {
    total: number;
    blocked: number | null;
    approval: number | null;
    allowed: number | null;
    trifecta_caught: number | null;
    avg_latency: number | null;
  };

  return {
    entries: rows.map((r) => ({
      id: r.id,
      timestamp: r.timestamp,
      toolName: r.tool_name,
      decision: r.decision,
      wouldDecision: r.would_decision ?? undefined,
      riskScore: r.risk_score,
      latencyMs: r.latency_ms,
      summary: r.summary,
      findingsCount: r.findings_count,
      lethalTrifecta: Boolean(r.lethal_trifecta),
      source: r.source,
      payloadPreview: r.payload_preview,
    })),
    stats: {
      total: Number(statsRow?.total ?? 0),
      blocked: Number(statsRow?.blocked ?? 0),
      approval: Number(statsRow?.approval ?? 0),
      allowed: Number(statsRow?.allowed ?? 0),
      trifectaCaught: Number(statsRow?.trifecta_caught ?? 0),
      avgLatencyMs: Number((statsRow?.avg_latency ?? 0).toFixed(2)),
    },
  };
}

export function clearAuditLogs(sessionId: string): void {
  const sid = sanitizeSessionId(sessionId);
  db.prepare('DELETE FROM session_audit_logs WHERE session_id = ?').run(sid);
}
