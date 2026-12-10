import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { DEFAULT_POLICY } from '../src/engine/analyzer';
import type { AuditLogEntry, EvaluationResult, PolicyConfig } from '../src/engine/types';

const DATA_DIR = process.env.AGENTGATE_DATA_DIR || path.join(os.homedir(), '.agentgate-data');
fs.mkdirSync(DATA_DIR, { recursive: true });

const DB_PATH = path.join(DATA_DIR, 'audit.db');
const db = new DatabaseSync(DB_PATH);

db.exec(`
  CREATE TABLE IF NOT EXISTS policy_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    config_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS audit_logs (
    id TEXT PRIMARY KEY,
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
`);

export function getPolicy(): PolicyConfig {
  const row = db.prepare('SELECT config_json FROM policy_state WHERE id = 1').get() as
    | { config_json: string }
    | undefined;
  if (!row) {
    savePolicy(DEFAULT_POLICY);
    return { ...DEFAULT_POLICY };
  }
  try {
    return { ...DEFAULT_POLICY, ...(JSON.parse(row.config_json) as Partial<PolicyConfig>) };
  } catch {
    return { ...DEFAULT_POLICY };
  }
}

export function savePolicy(config: PolicyConfig): PolicyConfig {
  const merged: PolicyConfig = {
    mode: config.mode ?? DEFAULT_POLICY.mode,
    blockThreshold: Number(config.blockThreshold ?? DEFAULT_POLICY.blockThreshold),
    approvalThreshold: Number(config.approvalThreshold ?? DEFAULT_POLICY.approvalThreshold),
    blockOnLethalTrifecta: Boolean(config.blockOnLethalTrifecta ?? true),
    blockTools: Array.isArray(config.blockTools) ? config.blockTools : DEFAULT_POLICY.blockTools,
    approvalTools: Array.isArray(config.approvalTools) ? config.approvalTools : DEFAULT_POLICY.approvalTools,
    allowedDomains: Array.isArray(config.allowedDomains) ? config.allowedDomains : DEFAULT_POLICY.allowedDomains,
    protectedPaths: Array.isArray(config.protectedPaths) ? config.protectedPaths : DEFAULT_POLICY.protectedPaths,
  };
  db.prepare(
    `INSERT INTO policy_state (id, config_json, updated_at)
     VALUES (1, ?, ?)
     ON CONFLICT(id) DO UPDATE SET config_json = excluded.config_json, updated_at = excluded.updated_at`,
  ).run(JSON.stringify(merged), new Date().toISOString());
  return merged;
}

export function insertAuditLog(
  result: EvaluationResult,
  source: AuditLogEntry['source'],
  payloadPreview: string,
): void {
  db.prepare(
    `INSERT OR REPLACE INTO audit_logs
      (id, timestamp, tool_name, decision, risk_score, latency_ms, summary, findings_count, lethal_trifecta, source, payload_preview)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run(
    result.id,
    result.timestamp,
    result.toolName,
    result.decision,
    result.riskScore,
    result.latencyMs,
    result.summary,
    result.findings.length,
    result.taint.lethalTrifectaTriggered ? 1 : 0,
    source,
    payloadPreview.slice(0, 180),
  );
}

export function listAuditLogs(limit = 100): {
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
  const rows = db
    .prepare(
      `SELECT id, timestamp, tool_name, decision, risk_score, latency_ms, summary, findings_count, lethal_trifecta, source, payload_preview
       FROM audit_logs
       ORDER BY timestamp DESC
       LIMIT ?`,
    )
    .all(limit) as Array<{
    id: string;
    timestamp: string;
    tool_name: string;
    decision: AuditLogEntry['decision'];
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
       FROM audit_logs`,
    )
    .get() as {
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

export function clearAuditLogs(): void {
  db.exec('DELETE FROM audit_logs');
}
