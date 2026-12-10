import { FileCode2, Play, Shield, SlidersHorizontal, Terminal } from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';
import { McpAuditTab } from './components/McpAuditTab';
import { PlaygroundTab } from './components/PlaygroundTab';
import { PolicyLogsTab } from './components/PolicyLogsTab';
import { RedTeamTab } from './components/RedTeamTab';
import { DEFAULT_POLICY, type AuditLogEntry, type PolicyConfig, type RedTeamScenario } from './engine/types';

type TabKey = 'simulator' | 'playground' | 'mcp' | 'policy';

interface LogStats {
  total: number;
  blocked: number;
  approval: number;
  allowed: number;
  trifectaCaught: number;
  avgLatencyMs: number;
}

export default function App() {
  const [tab, setTab] = useState<TabKey>('simulator');
  const [policy, setPolicy] = useState<PolicyConfig>(DEFAULT_POLICY);
  const [scenarios, setScenarios] = useState<RedTeamScenario[]>([]);
  const [sampleMcpConfig, setSampleMcpConfig] = useState('');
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
    const res = await fetch('/api/logs');
    if (!res.ok) return;
    const data = (await res.json()) as { entries: AuditLogEntry[]; stats: LogStats };
    setLogs(data.entries);
    setStats(data.stats);
  }, []);

  useEffect(() => {
    async function init() {
      const [polRes, scRes] = await Promise.all([fetch('/api/policy'), fetch('/api/scenarios')]);
      if (polRes.ok) setPolicy((await polRes.json()) as PolicyConfig);
      if (scRes.ok) {
        const scData = (await scRes.json()) as {
          scenarios: RedTeamScenario[];
          sampleMcpConfig: string;
        };
        setScenarios(scData.scenarios);
        setSampleMcpConfig(scData.sampleMcpConfig);
      }
      await refreshLogs();
    }
    init();
  }, [refreshLogs]);

  async function updatePolicy(next: PolicyConfig) {
    const res = await fetch('/api/policy', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(next),
    });
    if (res.ok) setPolicy((await res.json()) as PolicyConfig);
  }

  async function resetPolicy() {
    const res = await fetch('/api/policy/reset', { method: 'POST' });
    if (res.ok) setPolicy((await res.json()) as PolicyConfig);
  }

  async function clearLogs() {
    await fetch('/api/logs', { method: 'DELETE' });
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
          <div className="flex items-center gap-2.5">
            <div
              className="w-8 h-8 flex items-center justify-center"
              style={{ background: '#191919', color: '#FFFFFF', borderRadius: 'var(--radius)' }}
            >
              <Shield size={17} color="#317CFF" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h1 className="text-sm font-semibold m-0 leading-tight">AgentGate</h1>
                <span
                  className="text-[11px] font-mono-code px-1.5 py-0.5"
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
              <div className="text-xs" style={{ color: 'var(--text-muted)' }}>
                Runtime firewall, Lethal Trifecta taint tracker &amp; MCP auditor
              </div>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <span className="text-xs" style={{ color: 'var(--text-muted)' }}>
              Mode:
            </span>
            {(['strict', 'balanced', 'audit'] as const).map((m) => (
              <button
                key={m}
                type="button"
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
          <McpAuditTab sampleConfig={sampleMcpConfig} onApplyPolicy={updatePolicy} />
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
            href="https://app.devin.ai/sessions/a59e83d75c334997abf90d9b445fd25b"
            target="_blank"
            rel="noreferrer"
            style={{ color: 'var(--text-muted)', textDecoration: 'underline' }}
          >
            Request changes
          </a>
        </div>
      </footer>
    </div>
  );
}
