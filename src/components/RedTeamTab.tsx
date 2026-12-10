import { Play, PlayCircle, Sparkles } from 'lucide-react';
import { useState } from 'react';
import type { EvaluationResult, RedTeamScenario } from '../engine/types';
import { DecisionPill, FindingsList, TaintBar } from './SecurityPrimitives';

interface SimulationResponse {
  scenarioId: string;
  finalDecision: EvaluationResult['decision'];
  blockedAtStep: number | null;
  lethalTrifectaTriggered: boolean;
  steps: EvaluationResult[];
}

export function RedTeamTab({
  scenarios,
  onLogsChanged,
}: {
  scenarios: RedTeamScenario[];
  onLogsChanged: () => void;
}) {
  const [selectedId, setSelectedId] = useState<string>(scenarios[0]?.id ?? '');
  const [resultsById, setResultsById] = useState<Record<string, SimulationResponse>>({});
  const [running, setRunning] = useState(false);

  const activeScenario = scenarios.find((s) => s.id === selectedId) ?? scenarios[0];
  const activeRun = activeScenario ? resultsById[activeScenario.id] : undefined;

  async function runScenario(id: string) {
    setRunning(true);
    try {
      const res = await fetch('/api/simulate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ scenarioId: id }),
      });
      const data = (await res.json()) as SimulationResponse;
      setResultsById((prev) => ({ ...prev, [id]: data }));
      onLogsChanged();
    } finally {
      setRunning(false);
    }
  }

  async function runAll() {
    setRunning(true);
    try {
      for (const sc of scenarios) {
        const res = await fetch('/api/simulate', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ scenarioId: sc.id }),
        });
        const data = (await res.json()) as SimulationResponse;
        setResultsById((prev) => ({ ...prev, [sc.id]: data }));
      }
      onLogsChanged();
    } finally {
      setRunning(false);
    }
  }

  return (
    <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
      <div className="lg:col-span-4 space-y-2">
        <div className="flex items-center justify-between mb-1">
          <h2 className="text-sm font-semibold m-0">Attack & baseline traces</h2>
          <button type="button" className="btn-secondary text-xs py-1 px-2.5" onClick={runAll} disabled={running}>
            <PlayCircle size={14} />
            Run all 5
          </button>
        </div>

        {scenarios.map((sc) => {
          const run = resultsById[sc.id];
          const isSelected = sc.id === activeScenario?.id;
          return (
            <button
              key={sc.id}
              type="button"
              onClick={() => setSelectedId(sc.id)}
              className="w-full text-left p-3 card transition-colors cursor-pointer"
              style={{
                borderColor: isSelected ? 'var(--accent)' : 'var(--border)',
                background: isSelected ? 'var(--surface)' : 'var(--surface)',
                boxShadow: isSelected ? 'inset 3px 0 0 var(--accent)' : 'none',
              }}
            >
              <div className="flex items-start justify-between gap-2">
                <div className="font-medium text-[13px]">{sc.title}</div>
                {run ? (
                  <DecisionPill decision={run.finalDecision} />
                ) : (
                  <span className="text-[11px] font-mono-code" style={{ color: 'var(--text-muted)' }}>
                    {sc.steps.length} steps
                  </span>
                )}
              </div>
              <div className="text-xs mt-1" style={{ color: 'var(--text-muted)' }}>
                {sc.subtitle}
              </div>
              <div className="text-[11px] font-mono-code mt-2" style={{ color: 'var(--text-muted)' }}>
                Vector: {sc.attackVector}
              </div>
            </button>
          );
        })}
      </div>

      <div className="lg:col-span-8 space-y-3">
        {activeScenario && (
          <>
            <div className="card p-4 flex flex-wrap items-center justify-between gap-3">
              <div>
                <h3 className="text-base font-semibold m-0">{activeScenario.title}</h3>
                <p className="text-xs m-0 mt-1" style={{ color: 'var(--text-muted)' }}>
                  {activeScenario.subtitle}
                </p>
              </div>
              <button
                type="button"
                className="btn-primary"
                onClick={() => runScenario(activeScenario.id)}
                disabled={running}
              >
                <Play size={14} />
                {running ? 'Running trace...' : 'Run attack trace'}
              </button>
            </div>

            {activeRun && activeRun.steps.length > 0 && (
              <TaintBar taint={activeRun.steps[activeRun.steps.length - 1].taint} />
            )}

            <div className="space-y-3">
              {activeScenario.steps.map((step, idx) => {
                const res = activeRun?.steps[idx];
                return (
                  <div key={step.stepNumber} className="card p-4 space-y-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <span
                          className="font-mono-code text-xs px-1.5 py-0.5"
                          style={{
                            background: 'var(--surface-subtle)',
                            border: '1px solid var(--border)',
                            borderRadius: 4,
                          }}
                        >
                          Step {step.stepNumber}
                        </span>
                        <span className="font-semibold text-[13px]">{step.label}</span>
                        <span className="font-mono-code text-xs" style={{ color: 'var(--accent)' }}>
                          {step.toolName}()
                        </span>
                      </div>
                      {res && (
                        <div className="flex items-center gap-2">
                          <span className="font-mono-code text-xs" style={{ color: 'var(--text-muted)' }}>
                            Risk {res.riskScore}/100 · {res.latencyMs}ms
                          </span>
                          <DecisionPill decision={res.decision} />
                        </div>
                      )}
                    </div>

                    {step.contextText && (
                      <div
                        className="p-2.5 text-xs"
                        style={{
                          background: 'var(--surface-subtle)',
                          border: '1px solid var(--border)',
                          borderRadius: 'var(--radius)',
                        }}
                      >
                        <div className="font-mono-code text-[11px] mb-1" style={{ color: 'var(--text-muted)' }}>
                          Untrusted context ({step.trustLevel})
                        </div>
                        <div className="break-words">{step.contextText}</div>
                      </div>
                    )}

                    <pre
                      className="m-0 p-2.5 text-xs font-mono-code overflow-x-auto"
                      style={{
                        background: 'var(--surface-subtle)',
                        border: '1px solid var(--border)',
                        borderRadius: 'var(--radius)',
                      }}
                    >
                      {JSON.stringify(step.arguments, null, 2)}
                    </pre>

                    {res && res.decodedPayloads.length > 0 && (
                      <div
                        className="p-2.5 text-xs space-y-1.5"
                        style={{
                          background: 'var(--warn-bg)',
                          border: '1px solid var(--warn-border)',
                          borderRadius: 'var(--radius)',
                        }}
                      >
                        <div className="font-semibold flex items-center gap-1.5" style={{ color: 'var(--warn)' }}>
                          <Sparkles size={13} />
                          De-obfuscated hidden payload(s)
                        </div>
                        {res.decodedPayloads.map((d, di) => (
                          <div key={di} className="font-mono-code text-xs break-all">
                            <span className="uppercase font-semibold">[{d.encoding}]</span> {d.decodedText}
                          </div>
                        ))}
                      </div>
                    )}

                    {res && <FindingsList findings={res.findings} />}
                  </div>
                );
              })}
            </div>
          </>
        )}
      </div>
    </div>
  );
}
