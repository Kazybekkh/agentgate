import { AlertTriangle, CheckCircle2, Eye, ShieldAlert, ShieldCheck, ShieldQuestion } from 'lucide-react';
import type { Decision, Severity, TaintState, ThreatFinding } from '../engine/types';

export function DecisionPill({
  decision,
  wouldDecision,
}: {
  decision: Decision;
  wouldDecision?: Decision;
}) {
  if (wouldDecision && wouldDecision !== 'ALLOW') {
    const label = wouldDecision === 'BLOCK' ? 'AUDIT · WOULD BLOCK' : 'AUDIT · WOULD HOLD';
    return (
      <span
        className="inline-flex items-center gap-1 px-2 py-0.5 text-xs font-semibold font-mono-code whitespace-nowrap shrink-0"
        style={{
          background: 'var(--warn-bg)',
          color: 'var(--warn)',
          border: '1px dashed var(--warn-border)',
          borderRadius: 'var(--radius)',
        }}
      >
        <Eye size={13} />
        {label}
      </span>
    );
  }
  if (decision === 'BLOCK') {
    return (
      <span
        className="inline-flex items-center gap-1 px-2 py-0.5 text-xs font-semibold font-mono-code whitespace-nowrap shrink-0"
        style={{
          background: 'var(--danger-bg)',
          color: 'var(--danger)',
          border: '1px solid var(--danger-border)',
          borderRadius: 'var(--radius)',
        }}
      >
        <ShieldAlert size={13} />
        BLOCK
      </span>
    );
  }
  if (decision === 'REQUIRE_APPROVAL') {
    return (
      <span
        className="inline-flex items-center gap-1 px-2 py-0.5 text-xs font-semibold font-mono-code whitespace-nowrap shrink-0"
        style={{
          background: 'var(--warn-bg)',
          color: 'var(--warn)',
          border: '1px solid var(--warn-border)',
          borderRadius: 'var(--radius)',
        }}
      >
        <ShieldQuestion size={13} />
        APPROVAL
      </span>
    );
  }
  return (
    <span
      className="inline-flex items-center gap-1 px-2 py-0.5 text-xs font-semibold font-mono-code whitespace-nowrap shrink-0"
      style={{
        background: 'var(--ok-bg)',
        color: 'var(--ok)',
        border: '1px solid var(--ok-border)',
        borderRadius: 'var(--radius)',
      }}
    >
      <ShieldCheck size={13} />
      ALLOW
    </span>
  );
}

export function SeverityTag({ severity }: { severity: Severity }) {
  const styles: Record<Severity, { bg: string; fg: string; border: string }> = {
    critical: { bg: 'var(--danger-bg)', fg: 'var(--danger)', border: 'var(--danger-border)' },
    high: { bg: 'var(--danger-bg)', fg: 'var(--danger)', border: 'var(--danger-border)' },
    medium: { bg: 'var(--warn-bg)', fg: 'var(--warn)', border: 'var(--warn-border)' },
    low: { bg: 'var(--surface-subtle)', fg: 'var(--text-muted)', border: 'var(--border)' },
  };
  const s = styles[severity];
  return (
    <span
      className="inline-block px-1.5 py-0.5 text-[11px] font-mono-code uppercase whitespace-nowrap shrink-0"
      style={{ background: s.bg, color: s.fg, border: `1px solid ${s.border}`, borderRadius: 4 }}
    >
      {severity}
    </span>
  );
}

export function TaintBar({ taint }: { taint: TaintState }) {
  const pillars = [
    {
      label: '1. Untrusted input',
      hint: 'External web, PR, or email text',
      active: taint.untrustedInput,
      items: taint.untrustedSources,
    },
    {
      label: '2. Private data access',
      hint: 'Local secrets, .env, or DB rows',
      active: taint.privateDataAccess,
      items: taint.privateSources,
    },
    {
      label: '3. External egress',
      hint: 'Outbound HTTP, email, or shell net',
      active: taint.externalExfiltration,
      items: taint.externalTargets,
    },
  ];

  return (
    <div
      className="p-3"
      style={{
        background: taint.lethalTrifectaTriggered ? 'var(--danger-bg)' : 'var(--surface-subtle)',
        border: `1px solid ${taint.lethalTrifectaTriggered ? 'var(--danger-border)' : 'var(--border)'}`,
        borderRadius: 'var(--radius)',
      }}
    >
      <div className="flex flex-wrap items-center justify-between gap-2 mb-2">
        <div>
          <span className="text-xs font-semibold uppercase tracking-wide" style={{ color: 'var(--text-muted)' }}>
            Lethal Trifecta taint graph
          </span>
          <span className="text-xs ml-2 hidden sm:inline" style={{ color: 'var(--text-muted)' }}>
            (Blocks when all 3 legs combine in one session)
          </span>
        </div>
        {taint.lethalTrifectaTriggered ? (
          <span className="inline-flex items-center gap-1 text-xs font-semibold" style={{ color: 'var(--danger)' }}>
            <AlertTriangle size={13} />
            All 3 legs active — exfiltration chain detected
          </span>
        ) : (
          <span className="inline-flex items-center gap-1 text-xs" style={{ color: 'var(--text-muted)' }}>
            <CheckCircle2 size={13} />
            Trifecta not triggered
          </span>
        )}
      </div>
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
        {pillars.map((p) => (
          <div
            key={p.label}
            className="px-2.5 py-2 min-w-0"
            style={{
              background: 'var(--surface)',
              border: `1px solid ${p.active ? (taint.lethalTrifectaTriggered ? 'var(--danger-border)' : 'var(--warn-border)') : 'var(--border)'}`,
              borderRadius: 'var(--radius)',
            }}
          >
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-medium truncate">{p.label}</span>
              <span
                className="text-[11px] font-mono-code font-semibold whitespace-nowrap shrink-0"
                style={{
                  color: p.active
                    ? taint.lethalTrifectaTriggered
                      ? 'var(--danger)'
                      : 'var(--warn)'
                    : 'var(--text-muted)',
                }}
              >
                {p.active ? 'TAINTED' : 'CLEAR'}
              </span>
            </div>
            <div className="text-[11px] font-mono-code mt-1 truncate" style={{ color: 'var(--text-muted)' }}>
              {p.items.length > 0 ? p.items.join(', ') : p.hint}
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}

export function FindingsList({
  findings,
  emptyMessage = 'No threat rules or policy violations matched this tool call.',
}: {
  findings: ThreatFinding[];
  emptyMessage?: string;
}) {
  if (findings.length === 0) {
    return (
      <div
        className="p-3 text-xs flex items-center gap-2"
        style={{
          background: 'var(--ok-bg)',
          color: 'var(--ok)',
          border: '1px solid var(--ok-border)',
          borderRadius: 'var(--radius)',
        }}
      >
        <ShieldCheck size={15} className="shrink-0" />
        {emptyMessage}
      </div>
    );
  }

  return (
    <div className="space-y-2">
      {findings.map((f) => (
        <div key={f.id} className="p-3 card min-w-0 overflow-hidden">
          <div className="flex flex-wrap items-start justify-between gap-2 min-w-0">
            <div className="flex flex-wrap items-center gap-1.5 min-w-0 flex-1">
              <SeverityTag severity={f.severity} />
              <span className="font-mono-code text-xs whitespace-nowrap shrink-0" style={{ color: 'var(--text-muted)' }}>
                {f.ruleId}
              </span>
              <span className="font-medium text-[13px] break-all sm:break-words min-w-0">
                {f.title}
              </span>
            </div>
            <div className="flex items-center gap-2 text-xs font-mono-code whitespace-nowrap shrink-0" style={{ color: 'var(--text-muted)' }}>
              {f.source && f.source !== 'raw' && <span>[{f.source}]</span>}
              <span>+{f.score} pts</span>
            </div>
          </div>
          <p className="text-xs mt-1.5 mb-0 break-words" style={{ color: 'var(--text-muted)' }}>
            {f.detail}
          </p>
          {f.matchedText && (
            <div
              className="mt-2 px-2 py-1 text-xs font-mono-code break-all overflow-x-auto"
              style={{
                background: 'var(--surface-subtle)',
                border: '1px solid var(--border)',
                borderRadius: 4,
              }}
            >
              {f.matchedText}
            </div>
          )}
          <div className="text-xs mt-1.5 break-words" style={{ color: 'var(--text)' }}>
            <span className="font-medium">Fix:</span> {f.remediation}
          </div>
        </div>
      ))}
    </div>
  );
}
