import { RotateCcw, Save, Trash2 } from 'lucide-react';
import { useEffect, useState } from 'react';
import type { AuditLogEntry, PolicyConfig } from '../engine/types';
import { DecisionPill } from './SecurityPrimitives';

export function PolicyLogsTab({
  policy,
  logs,
  onSavePolicy,
  onResetPolicy,
  onClearLogs,
}: {
  policy: PolicyConfig;
  logs: AuditLogEntry[];
  onSavePolicy: (p: PolicyConfig) => Promise<void>;
  onResetPolicy: () => Promise<void>;
  onClearLogs: () => Promise<void>;
}) {
  const [draft, setDraft] = useState<PolicyConfig>(policy);
  const [domainsInput, setDomainsInput] = useState(policy.allowedDomains.join(', '));
  const [pathsInput, setPathsInput] = useState(policy.protectedPaths.join(', '));
  const [blockToolsInput, setBlockToolsInput] = useState(policy.blockTools.join(', '));
  const [approvalToolsInput, setApprovalToolsInput] = useState(policy.approvalTools.join(', '));
  const [filter, setFilter] = useState<'ALL' | 'BLOCK' | 'REQUIRE_APPROVAL' | 'ALLOW'>('ALL');
  const [savedToast, setSavedToast] = useState(false);
  const [saveError, setSaveError] = useState<string | null>(null);

  useEffect(() => {
    setDraft(policy);
    setDomainsInput(policy.allowedDomains.join(', '));
    setPathsInput(policy.protectedPaths.join(', '));
    setBlockToolsInput(policy.blockTools.join(', '));
    setApprovalToolsInput(policy.approvalTools.join(', '));
  }, [policy]);

  async function handleSave() {
    setSaveError(null);
    if (draft.approvalThreshold >= draft.blockThreshold) {
      setSaveError(
        `Approval threshold (${draft.approvalThreshold}) must be lower than block threshold (${draft.blockThreshold}).`,
      );
      return;
    }
    const parseList = (raw: string) =>
      raw
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
    const next: PolicyConfig = {
      ...draft,
      allowedDomains: parseList(domainsInput),
      protectedPaths: parseList(pathsInput),
      blockTools: parseList(blockToolsInput),
      approvalTools: parseList(approvalToolsInput),
    };
    try {
      await onSavePolicy(next);
      setSavedToast(true);
      setTimeout(() => setSavedToast(false), 1800);
    } catch (e) {
      setSaveError((e as Error).message);
    }
  }

  const visibleLogs = filter === 'ALL' ? logs : logs.filter((l) => l.decision === filter);

  return (
    <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
      <div className="lg:col-span-5 card p-4 space-y-3 min-w-0">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold m-0">Active firewall policy</h2>
            <div className="text-[11px]" style={{ color: 'var(--text-muted)' }}>
              Scoped privately to your browser session
            </div>
          </div>
          <button type="button" className="btn-secondary text-xs py-1 px-2" onClick={onResetPolicy}>
            <RotateCcw size={13} />
            Reset defaults
          </button>
        </div>

        <label className="block">
          <span className="text-xs font-medium block mb-1">Enforcement mode</span>
          <select
            className="input-field"
            value={draft.mode}
            onChange={(e) => setDraft({ ...draft, mode: e.target.value as PolicyConfig['mode'] })}
          >
            <option value="strict">Strict (lower thresholds, approve privileged tools)</option>
            <option value="balanced">Balanced (recommended default)</option>
            <option value="audit">Audit only (flag "would block" without stopping calls)</option>
          </select>
        </label>

        <div className="grid grid-cols-2 gap-3">
          <label className="block">
            <span className="text-xs font-medium block mb-1">Block threshold ({draft.blockThreshold})</span>
            <input
              type="range"
              min={30}
              max={95}
              value={draft.blockThreshold}
              onChange={(e) => setDraft({ ...draft, blockThreshold: Number(e.target.value) })}
              className="w-full"
            />
          </label>
          <label className="block">
            <span className="text-xs font-medium block mb-1">Approval threshold ({draft.approvalThreshold})</span>
            <input
              type="range"
              min={10}
              max={70}
              value={draft.approvalThreshold}
              onChange={(e) => setDraft({ ...draft, approvalThreshold: Number(e.target.value) })}
              className="w-full"
            />
          </label>
        </div>

        <label className="flex items-center gap-2 text-xs cursor-pointer">
          <input
            type="checkbox"
            checked={draft.blockOnLethalTrifecta}
            onChange={(e) => setDraft({ ...draft, blockOnLethalTrifecta: e.target.checked })}
          />
          <span>Auto-block when Lethal Trifecta taint chain triggers</span>
        </label>

        <label className="block">
          <span className="text-xs font-medium block mb-1">Allowed egress domains (comma-separated)</span>
          <input
            className="input-field font-mono-code text-xs"
            value={domainsInput}
            onChange={(e) => setDomainsInput(e.target.value)}
          />
        </label>

        <label className="block">
          <span className="text-xs font-medium block mb-1">Protected file paths (comma-separated)</span>
          <input
            className="input-field font-mono-code text-xs"
            value={pathsInput}
            onChange={(e) => setPathsInput(e.target.value)}
          />
        </label>

        <label className="block">
          <span className="text-xs font-medium block mb-1">Always-blocked tools (exact or server:*)</span>
          <input
            className="input-field font-mono-code text-xs"
            value={blockToolsInput}
            onChange={(e) => setBlockToolsInput(e.target.value)}
          />
        </label>

        <label className="block">
          <span className="text-xs font-medium block mb-1">Human-approval tools (exact or server:*)</span>
          <input
            className="input-field font-mono-code text-xs"
            value={approvalToolsInput}
            onChange={(e) => setApprovalToolsInput(e.target.value)}
          />
        </label>

        {saveError && (
          <div className="text-xs p-2.5 break-words" style={{ background: 'var(--danger-bg)', color: 'var(--danger)', borderRadius: 'var(--radius)' }}>
            {saveError}
          </div>
        )}

        <button type="button" className="btn-primary w-full justify-center" onClick={handleSave}>
          <Save size={14} />
          {savedToast ? 'Policy saved' : 'Save policy'}
        </button>
      </div>

      <div className="lg:col-span-7 card p-4 space-y-3 min-w-0">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold m-0">Session audit log ({visibleLogs.length})</h2>
            <div className="text-[11px]" style={{ color: 'var(--text-muted)' }}>
              Isolated to your session — other visitors&apos; tests never appear here
            </div>
          </div>
          <button
            type="button"
            className="btn-secondary text-xs py-1 px-2"
            onClick={onClearLogs}
            aria-label="Clear audit logs"
          >
            <Trash2 size={13} />
            Clear logs
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          {(['ALL', 'BLOCK', 'REQUIRE_APPROVAL', 'ALLOW'] as const).map((f) => (
            <button
              key={f}
              type="button"
              onClick={() => setFilter(f)}
              className="btn-secondary text-[11px] py-1 px-2 font-mono-code"
              style={{
                borderColor: filter === f ? 'var(--accent)' : 'var(--border)',
                color: filter === f ? 'var(--accent)' : 'var(--text)',
              }}
            >
              {f === 'REQUIRE_APPROVAL' ? 'APPROVAL' : f}
            </button>
          ))}
        </div>

        {/* Mobile stacked cards (< sm) — zero horizontal overflow */}
        <div className="sm:hidden space-y-2">
          {visibleLogs.length === 0 ? (
            <div className="py-6 text-center text-xs" style={{ color: 'var(--text-muted)' }}>
              No evaluations logged yet. Run a red-team scenario or test a tool call in the Playground.
            </div>
          ) : (
            visibleLogs.map((row) => (
              <div key={row.id} className="p-2.5 card space-y-1.5 min-w-0">
                <div className="flex items-center justify-between gap-2">
                  <DecisionPill decision={row.decision} wouldDecision={row.wouldDecision} />
                  <span className="font-mono-code text-xs" style={{ color: 'var(--text-muted)' }}>
                    Risk {row.riskScore} · {row.latencyMs}ms
                  </span>
                </div>
                <div className="font-mono-code text-xs font-medium truncate" title={row.toolName}>
                  {row.toolName}
                </div>
                <div className="text-xs break-words" style={{ color: 'var(--text-muted)' }}>
                  {row.summary}
                </div>
              </div>
            ))
          )}
        </div>

        {/* Desktop fixed-layout table (>= sm) — tool column bounded so long names never clip Summary/Risk/Latency */}
        <div className="hidden sm:block overflow-x-auto">
          <table className="w-full table-fixed text-left border-collapse text-xs">
            <thead>
              <tr style={{ borderBottom: '1px solid var(--border)', background: 'var(--surface-subtle)' }}>
                <th className="py-2 px-2 font-medium w-[152px]">Decision</th>
                <th className="py-2 px-2 font-medium w-[132px]">Tool</th>
                <th className="py-2 px-2 font-medium">Summary</th>
                <th className="py-2 px-2 font-medium text-right w-[52px]">Risk</th>
                <th className="py-2 px-2 font-medium text-right w-[68px]">Latency</th>
              </tr>
            </thead>
            <tbody>
              {visibleLogs.length === 0 ? (
                <tr>
                  <td colSpan={5} className="py-6 text-center" style={{ color: 'var(--text-muted)' }}>
                    No evaluations logged yet. Run a red-team scenario or test a tool call in the Playground.
                  </td>
                </tr>
              ) : (
                visibleLogs.map((row) => (
                  <tr key={row.id} style={{ borderBottom: '1px solid var(--border)' }}>
                    <td className="py-2 px-2 whitespace-nowrap">
                      <DecisionPill decision={row.decision} wouldDecision={row.wouldDecision} />
                    </td>
                    <td className="py-2 px-2 font-mono-code truncate" title={row.toolName}>
                      {row.toolName}
                    </td>
                    <td className="py-2 px-2 truncate" title={row.summary}>
                      {row.summary}
                    </td>
                    <td className="py-2 px-2 font-mono-code text-right">{row.riskScore}</td>
                    <td className="py-2 px-2 font-mono-code text-right" style={{ color: 'var(--text-muted)' }}>
                      {row.latencyMs}ms
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
