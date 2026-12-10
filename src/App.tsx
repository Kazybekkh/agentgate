import { ExternalLink, FileCode2, Play, Shield, SlidersHorizontal, Terminal } from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';
import { McpAuditTab } from './components/McpAuditTab';
import { PlaygroundTab } from './components/PlaygroundTab';
import { PolicyLogsTab } from './components/PolicyLogsTab';
import { RedTeamTab } from './components/RedTeamTab';
import {
  DEFAULT_POLICY,
  type AuditLogEntry,
  type McpAuditReport,
  type PolicyConfig,
  type RedTeamScenario,
} from './engine/types';
import { apiFetch } from './lib/session';

type TabKey = 'simulator' | 'playground' | 'mcp' | 'policy';

interface LogStats {
  total: number;
  blocked: number;
  approval: number;
  allowed: number;
  trifectaCaught: number;
  avgLatencyMs: number;
}

const MODE_HINTS: Record<PolicyConfig['mode'], string> = {
  strict: 'Strict: lower risk thresholds and requires approval on privileged tools',
  balanced: 'Balanced: blocks clear threats and lethal exfiltration chains, allows normal dev work',
  audit: 'Audit: lets calls through while flagging what would be blocked',
};

export default function App() {
  const [tab, setTab] = useState<TabKey>('simulator');
  const [policy, setPolicy] = useState<PolicyConfig>(DEFAULT_POLICY);
  const [scenarios, setScenarios] = useState<RedTeamScenario[]>([]);
  const [sampleMcpConfig, setSampleMcpConfig] = useState('');
  const [mcpConfigText, setMcpConfigText] = useState('');
  const [mcpReport, setMcpReport] = useState<McpAuditReport | null>(null);
  const [logs, setLogs] = useState<AuditLogEntry[]>([]);
  const [stats, setStats] = useState<LogStats>({
    total: 0,
    blocked: 0,
    approval: 0,
    allowed: 0,
    trifectaCaught: 0,
    avgLatencyMs: 0,
  });

  const refreshLogs = useCallback(async () => {
    const res = await apiFetch('/api/logs');
    if (!res.ok) return;
    const data = (await res.json()) as { entries: AuditLogEntry[]; stats: LogStats };
    setLogs(data.entries);
    setStats(data.stats);
  }, []);

  useEffect(() => {
    async function init() {
      const [polRes, scRes] = await Promise.all([apiFetch('/api/policy'), apiFetch('/api/scenarios')]);
      if (polRes.ok) setPolicy((await polRes.json()) as PolicyConfig);
      if (scRes.ok) {
        const scData = (await scRes.json()) as {
          scenarios: RedTeamScenario[];
          sampleMcpConfig: string;
        };
        setScenarios(scData.scenarios);
        setSampleMcpConfig(scData.sampleMcpConfig);
        setMcpConfigText((prev) => prev || scData.sampleMcpConfig);
      }
      await refreshLogs();
    }
    init();
  }, [refreshLogs]);

  async function updatePolicy(next: PolicyConfig) {
    const res = await apiFetch('/api/policy', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(next),
    });
    const data = (await res.json()) as PolicyConfig & { error?: string };
    if (!res.ok) throw new Error(data.error || 'Failed to save policy');
    setPolicy(data);
  }

  async function resetPolicy() {
    const res = await apiFetch('/api/policy/reset', { method: 'POST' });
    if (res.ok) setPolicy((await res.json()) as PolicyConfig);
  }

  async function clearLogs() {
    await apiFetch('/api/logs', { method: 'DELETE' });
    await refreshLogs();
  }

  const navItems: Array<{ key: TabKey; label: string; icon: typeof Play }> = [
    { key: 'simulator', label: 'Red-team simulator', icon: Play },
    { key: 'playground', label: 'Firewall playground', icon: Terminal },
    { key: 'mcp', label: 'MCP auditor', icon: FileCode2 },
    { key: 'policy', label: 'Policy & audit log', icon: SlidersHorizontal },
  ];

  return (
    <div className="min-h-screen flex flex-col">
      <header
        className="sticky top-0 z-10 px-4 sm:px-6 py-3"
        style={{ background: 'var(--surface)', borderBottom: '1px solid var(--border)' }}
      >
        <div className="max-w-7xl mx-auto flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5 min-w-0">
            <div
              className="w-8 h-8 shrink-0 flex items-center justify-center"
              style={{ background: '#191919', color: '#FFFFFF', borderRadius: 'var(--radius)' }}
            >
              <Shield size={17} color="#317CFF" />
            </div>
            <div className="min-w-0">
              <div className="flex items-center gap-2">
                <h1 className="text-sm font-semibold m-0 leading-tight">AgentGate</h1>
                <span
                  className="text-[11px] font-mono-code px-1.5 py-0.5 whitespace-nowrap"
                  style={{
                    background: 'var(--surface-subtle)',
                    border: '1px solid var(--border)',
                    borderRadius: 4,
                    color: 'var(--text-muted)',
                  }}
                >
                  GenHacks 2026
                </span>
              </div>
              <div className="text-xs truncate" style={{ color: 'var(--text-muted)' }}>
                Stops AI agents from leaking secrets or running malicious tool calls
              </div>
            </div>
          </div>

          <div className="flex items-center gap-1.5" title={MODE_HINTS[policy.mode]}>
            <span className="text-xs" style={{ color: 'var(--text-muted)' }}>
              Mode:
            </span>
            {(['strict', 'balanced', 'audit'] as const).map((m) => (
              <button
                key={m}
                type="button"
                title={MODE_HINTS[m]}
                onClick={() => updatePolicy({ ...policy, mode: m })}
                className="text-xs px-2.5 py-1 capitalize cursor-pointer font-medium"
                style={{
                  background: policy.mode === m ? 'var(--accent)' : 'var(--surface)',
                  color: policy.mode === m ? 'var(--accent-fg)' : 'var(--text)',
                  border: `1px solid ${policy.mode === m ? 'var(--accent)' : 'var(--border)'}`,
                  borderRadius: 'var(--radius)',
                }}
              >
                {m}
              </button>
            ))}
          </div>
        </div>
      </header>

      <main className="flex-1 max-w-7xl w-full mx-auto px-4 sm:px-6 py-4 space-y-4">
        <div
          className="card px-4 py-3 flex flex-wrap items-center justify-between gap-2 text-xs"
          style={{ background: 'var(--surface-subtle)' }}
        >
          <div className="min-w-0">
            <span className="font-semibold" style={{ color: 'var(--text)' }}>
              How it works:
            </span>{' '}
            <span style={{ color: 'var(--text-muted)' }}>
              AgentGate sits in front of an AI agent&apos;s tools, decoding hidden prompts and blocking the{' '}
              <strong style={{ color: 'var(--text)' }}>Lethal Trifecta</strong> (untrusted input + private data + external network). Tap{' '}
              <strong style={{ color: 'var(--text)' }}>Run attack trace</strong> below to see it intercept a real attack in under 1ms.
            </span>
          </div>
          <span className="font-mono-code text-[11px] shrink-0" style={{ color: 'var(--text-muted)' }}>
            {MODE_HINTS[policy.mode].split(':')[0]} mode
          </span>
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
          <div className="card px-3.5 py-2.5">
            <div className="text-xs" style={{ color: 'var(--text-muted)' }}>
              Tool calls inspected
            </div>
            <div className="text-lg font-semibold font-mono-code mt-0.5">{stats.total}</div>
          </div>
          <div className="card px-3.5 py-2.5">
            <div className="text-xs" style={{ color: 'var(--text-muted)' }}>
              Blocked threats
            </div>
            <div className="text-lg font-semibold font-mono-code mt-0.5" style={{ color: 'var(--danger)' }}>
              {stats.blocked}
            </div>
          </div>
          <div className="card px-3.5 py-2.5">
            <div className="text-xs" style={{ color: 'var(--text-muted)' }}>
              Lethal Trifectas stopped
            </div>
            <div className="text-lg font-semibold font-mono-code mt-0.5" style={{ color: 'var(--warn)' }}>
              {stats.trifectaCaught}
            </div>
          </div>
          <div className="card px-3.5 py-2.5">
            <div className="text-xs" style={{ color: 'var(--text-muted)' }}>
              Avg inspection latency
            </div>
            <div className="text-lg font-semibold font-mono-code mt-0.5">
              {stats.avgLatencyMs > 0 ? `${stats.avgLatencyMs}ms` : '<1ms'}
            </div>
          </div>
        </div>

        <nav
          className="flex flex-wrap gap-1 border-b pb-2"
          style={{ borderColor: 'var(--border)' }}
          aria-label="Workbench sections"
        >
          {navItems.map(({ key, label, icon: Icon }) => {
            const active = tab === key;
            return (
              <button
                key={key}
                type="button"
                onClick={() => setTab(key)}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-[13px] font-medium cursor-pointer"
                style={{
                  background: active ? 'var(--surface)' : 'transparent',
                  color: active ? 'var(--accent)' : 'var(--text-muted)',
                  border: `1px solid ${active ? 'var(--border)' : 'transparent'}`,
                  borderRadius: 'var(--radius)',
                }}
              >
                <Icon size={14} />
                {label}
              </button>
            );
          })}
        </nav>

        {tab === 'simulator' && scenarios.length > 0 && (
          <RedTeamTab scenarios={scenarios} onLogsChanged={refreshLogs} />
        )}
        {tab === 'playground' && <PlaygroundTab onLogsChanged={refreshLogs} />}
        {tab === 'mcp' && (
          <McpAuditTab
            sampleConfig={sampleMcpConfig}
            configText={mcpConfigText}
            setConfigText={setMcpConfigText}
            report={mcpReport}
            setReport={setMcpReport}
            onApplyPolicy={updatePolicy}
          />
        )}
        {tab === 'policy' && (
          <PolicyLogsTab
            policy={policy}
            logs={logs}
            onSavePolicy={updatePolicy}
            onResetPolicy={resetPolicy}
            onClearLogs={clearLogs}
          />
        )}
      </main>

      <footer
        className="px-4 sm:px-6 py-3 text-xs"
        style={{ borderTop: '1px solid var(--border)', color: 'var(--text-muted)' }}
      >
        <div className="max-w-7xl mx-auto flex flex-wrap items-center justify-between gap-2">
          <span>AgentGate — GenHacks 2026 (AI, Agentic Systems, Cybersecurity &amp; Dev Tools track)</span>
          <a
            href="https://github.com/Kazybekkh/agentgate"
            target="_blank"
            rel="noreferrer"
            className="inline-flex items-center gap-1"
            style={{ color: 'var(--text-muted)', textDecoration: 'underline' }}
          >
            GitHub: Kazybekkh/agentgate
            <ExternalLink size={12} />
          </a>
        </div>
      </footer>
    </div>
  );
}
