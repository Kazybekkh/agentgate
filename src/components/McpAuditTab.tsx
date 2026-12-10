import { Check, Download, ShieldAlert, ShieldCheck } from 'lucide-react';
import { useState } from 'react';
import type { McpAuditReport, PolicyConfig } from '../engine/types';
import { FindingsList } from './SecurityPrimitives';

export function McpAuditTab({
  sampleConfig,
  onApplyPolicy,
}: {
  sampleConfig: string;
  onApplyPolicy: (policy: PolicyConfig) => Promise<void>;
}) {
  const [configText, setConfigText] = useState(sampleConfig);
  const [report, setReport] = useState<McpAuditReport | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [applied, setApplied] = useState(false);

  async function runAudit() {
    setError(null);
    setLoading(true);
    setApplied(false);
    try {
      const res = await fetch('/api/audit-mcp', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ configJson: configText }),
      });
      const data = (await res.json()) as McpAuditReport & { error?: string };
      if (!res.ok) throw new Error(data.error || 'Audit failed');
      setReport(data);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setLoading(false);
    }
  }

  function downloadPolicy() {
    if (!report) return;
    const blob = new Blob([JSON.stringify(report.recommendedPolicy, null, 2)], {
      type: 'application/json',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'agentgate.policy.json';
    a.click();
    URL.revokeObjectURL(url);
  }

  async function applyHardened() {
    if (!report) return;
    await onApplyPolicy(report.recommendedPolicy);
    setApplied(true);
  }

  return (
    <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
      <div className="lg:col-span-5 card p-4 space-y-3">
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-semibold m-0">Paste mcp.json or tool schemas</h2>
          <button
            type="button"
            className="btn-secondary text-xs py-1 px-2"
            onClick={() => setConfigText(sampleConfig)}
          >
            Load vulnerable sample
          </button>
        </div>

        <textarea
          className="input-field font-mono-code text-xs"
          rows={18}
          value={configText}
          onChange={(e) => setConfigText(e.target.value)}
        />

        {error && (
          <div className="text-xs p-2.5" style={{ background: 'var(--danger-bg)', color: 'var(--danger)', borderRadius: 'var(--radius)' }}>
            {error}
          </div>
        )}

        <button type="button" className="btn-primary w-full justify-center" onClick={runAudit} disabled={loading}>
          {loading ? 'Auditing MCP fleet...' : 'Audit MCP configuration'}
        </button>
      </div>

      <div className="lg:col-span-7 space-y-3">
        {!report ? (
          <div className="card p-6 text-center space-y-2">
            <div className="text-sm font-semibold">Static MCP security audit</div>
            <p className="text-xs m-0" style={{ color: 'var(--text-muted)' }}>
              Detects tool-description poisoning, unpinned npx supply-chain risks, hardcoded tokens, plaintext HTTP endpoints, and cross-server Lethal Trifecta exposure.
            </p>
          </div>
        ) : (
          <>
            <div className="card p-4 flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-4">
                <div
                  className="w-12 h-12 flex items-center justify-center font-mono-code text-xl font-bold"
                  style={{
                    background:
                      report.score >= 75
                        ? 'var(--ok-bg)'
                        : report.score >= 50
                          ? 'var(--warn-bg)'
                          : 'var(--danger-bg)',
                    color:
                      report.score >= 75
                        ? 'var(--ok)'
                        : report.score >= 50
                          ? 'var(--warn)'
                          : 'var(--danger)',
                    border: '1px solid var(--border)',
                    borderRadius: 'var(--radius)',
                  }}
                >
                  {report.grade}
                </div>
                <div>
                  <div className="text-sm font-semibold">
                    Security score {report.score}/100 · {report.serverCount} servers, {report.toolCount} tools
                  </div>
                  <div className="text-xs mt-0.5" style={{ color: 'var(--text-muted)' }}>
                    {report.lethalTrifectaPossible ? (
                      <span className="inline-flex items-center gap-1 font-medium" style={{ color: 'var(--danger)' }}>
                        <ShieldAlert size={13} />
                        Cross-server Lethal Trifecta possible
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1" style={{ color: 'var(--ok)' }}>
                        <ShieldCheck size={13} />
                        No cross-server Lethal Trifecta detected
                      </span>
                    )}
                  </div>
                </div>
              </div>

              <div className="flex items-center gap-2">
                <button type="button" className="btn-secondary text-xs" onClick={downloadPolicy}>
                  <Download size={13} />
                  Export policy
                </button>
                <button type="button" className="btn-primary text-xs" onClick={applyHardened}>
                  {applied ? <Check size={13} /> : null}
                  {applied ? 'Policy applied' : 'Apply hardened policy'}
                </button>
              </div>
            </div>

            <div className="card overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr style={{ borderBottom: '1px solid var(--border)', background: 'var(--surface-subtle)' }}>
                    <th className="py-2 px-3 font-medium">Server</th>
                    <th className="py-2 px-3 font-medium">Transport</th>
                    <th className="py-2 px-3 font-medium">Capabilities</th>
                    <th className="py-2 px-3 font-medium text-right">Risk</th>
                  </tr>
                </thead>
                <tbody>
                  {report.servers.map((s) => (
                    <tr key={s.serverName} style={{ borderBottom: '1px solid var(--border)' }}>
                      <td className="py-2 px-3 font-mono-code font-medium">{s.serverName}</td>
                      <td className="py-2 px-3 font-mono-code" style={{ color: 'var(--text-muted)' }}>
                        {s.transport}
                      </td>
                      <td className="py-2 px-3 font-mono-code" style={{ color: 'var(--text-muted)' }}>
                        {s.capabilities.length > 0 ? s.capabilities.join(', ') : 'none'}
                      </td>
                      <td
                        className="py-2 px-3 font-mono-code text-right font-semibold"
                        style={{
                          color:
                            s.riskScore >= 60 ? 'var(--danger)' : s.riskScore >= 30 ? 'var(--warn)' : 'var(--ok)',
                        }}
                      >
                        {s.riskScore}/100
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <FindingsList findings={report.findings} />
          </>
        )}
      </div>
    </div>
  );
}
