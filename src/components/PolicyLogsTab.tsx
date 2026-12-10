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
  const [filter, setFilter] = useState<'ALL' | 'BLOCK' | 'REQUIRE_APPROVAL' | 'ALLOW'>('ALL');
  const [savedToast, setSavedToast] = useState(false);

  useEffect(() => {
    setDraft(policy);
    setDomainsInput(policy.allowedDomains.join(', '));
    setPathsInput(policy.protectedPaths.join(', '));
    setBlockToolsInput(policy.blockTools.join(', '));
  }, [policy]);

  async function handleSave() {
    const next: PolicyConfig = {
      ...draft,
      allowedDomains: domainsInput
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean),
      protectedPaths: pathsInput
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean),
      blockTools: blockToolsInput
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean),
    };
    await onSavePolicy(next);
    setSavedToast(true);
    setTimeout(() => setSavedToast(false), 1800);
  }

  const visibleLogs = filter === 'ALL' ? logs : logs.filter((l) => l.decision === filter);

  return (
    <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
      <div className="lg:col-span-5 card p-4 space-y-3">
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-semibold m-0">Active firewall policy</h2>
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
            <option value="audit">Audit only (log threats without blocking)</option>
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
          <span className="text-xs font-medium block mb-1">Always-blocked tools (comma-separated)</span>
          <input
            className="input-field font-mono-code text-xs"
            value={blockToolsInput}
            onChange={(e) => setBlockToolsInput(e.target.value)}
          />
        </label>

        <button type="button" className="btn-primary w-full justify-center" onClick={handleSave}>
          <Save size={14} />
          {savedToast ? 'Policy saved to SQLite' : 'Save policy'}
        </button>
      </div>

      <div className="lg:col-span-7 card p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-sm font-semibold m-0">SQLite audit log ({visibleLogs.length})</h2>
          <div className="flex items-center gap-1.5">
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
            <button type="button" className="btn-secondary text-xs py-1 px-2" onClick={onClearLogs} title="Clear logs">
              <Trash2 size={13} />
            </button>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr style={{ borderBottom: '1px solid var(--border)', background: 'var(--surface-subtle)' }}>
                <th className="py-2 px-2.5 font-medium">Decision</th>
                <th className="py-2 px-2.5 font-medium">Tool</th>
                <th className="py-2 px-2.5 font-medium">Summary</th>
                <th className="py-2 px-2.5 font-medium text-right">Risk</th>
                <th className="py-2 px-2.5 font-medium text-right">Latency</th>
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
                    <td className="py-2 px-2.5 whitespace-nowrap">
                      <DecisionPill decision={row.decision} />
                    </td>
                    <td className="py-2 px-2.5 font-mono-code whitespace-nowrap">{row.toolName}</td>
                    <td className="py-2 px-2.5 max-w-xs truncate" title={row.summary}>
                      {row.summary}
                    </td>
                    <td className="py-2 px-2.5 font-mono-code text-right">{row.riskScore}</td>
                    <td className="py-2 px-2.5 font-mono-code text-right" style={{ color: 'var(--text-muted)' }}>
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
