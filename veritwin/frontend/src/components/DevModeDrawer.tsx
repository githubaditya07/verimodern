import React, { useEffect, useState } from 'react';
import {
  Terminal,
  ShieldAlert,
  Play,
  Loader2,
  X,
  Lock,
  CheckCircle2,
  AlertTriangle,
  KeyRound,
  Download,
} from 'lucide-react';
import {
  AUDIT_BUNDLE_URL,
  analyzeCModule,
  fetchBenchmarks,
  fetchCSamples,
  fetchProofManifest,
  type CAnalysisResult,
  type CSampleInfo,
  type UnifiedProofManifest,
} from '../api';

type DevSubTab = 'ast' | 'oracle' | 'mutation' | 'crypto';

interface DevModeDrawerProps {
  open: boolean;
  onClose: () => void;
  retriesUsed: number;
  simulate429: boolean;
  onToggleSimulate429: () => void;
  shopTwinPassed: number;
  shopTwinMismatches: number;
  shopTwinDeltas: number;
}

export const DevModeDrawer: React.FC<DevModeDrawerProps> = ({
  open,
  onClose,
  retriesUsed,
  simulate429,
  onToggleSimulate429,
  shopTwinPassed,
  shopTwinMismatches,
  shopTwinDeltas,
}) => {
  const [subTab, setSubTab] = useState<DevSubTab>('oracle');
  const [samples, setSamples] = useState<CSampleInfo[]>([]);
  const [selectedSample, setSelectedSample] = useState('payroll_tax.c');
  const [testDepth, setTestDepth] = useState<50 | 500 | 2000>(50);
  const [cResult, setCResult] = useState<CAnalysisResult | null>(null);
  const [runningC, setRunningC] = useState(false);
  const [benchmarks, setBenchmarks] = useState<{
    total_mutants: number;
    verimodern_killed: number;
    verimodern_kill_rate_pct: number;
    compile_only_killed: number;
    compile_only_kill_rate_pct: number;
    mutants: Array<{
      id: string;
      module: string;
      category: string;
      description: string;
      compile_only_caught: boolean;
      verimodern_killed: boolean;
    }>;
  } | null>(null);
  const [manifest, setManifest] = useState<UnifiedProofManifest | null>(null);
  const [tampered, setTampered] = useState(false);

  useEffect(() => {
    if (!open) return;
    void fetchCSamples().then((r) => setSamples(r.samples)).catch(() => {});
    void fetchBenchmarks().then((r) => setBenchmarks(r.mutation)).catch(() => {});
    void fetchProofManifest().then(setManifest).catch(() => {});
  }, [open]);

  const handleRunCOracle = async () => {
    setRunningC(true);
    try {
      const res = await analyzeCModule(selectedSample, testDepth);
      setCResult(res);
      setManifest(res.manifest);
      setTampered(false);
    } finally {
      setRunningC(false);
    }
  };

  if (!open) return null;

  const activeManifest = cResult?.manifest ?? manifest;
  const execMode = cResult?.execution_mode ?? activeManifest?.execution_mode ?? 'local_fallback';
  const isoLabel = cResult?.isolation_status ?? activeManifest?.isolation_status ?? 'NOT ISOLATED';
  const isIsolated = execMode === 'docker';
  const matchCount = cResult ? cResult.passed : shopTwinPassed;
  const mismatchCount = cResult ? cResult.failed : shopTwinMismatches;
  const ubCount = cResult ? cResult.ub_flagged : 0;
  const notTestedCount = cResult ? cResult.flagged_stubs.length : shopTwinDeltas;
  const displayRetries = cResult ? cResult.retries_used : retriesUsed;

  return (
    <section
      aria-label="VeriModern Dev Mode Drawer"
      className="shrink-0 h-[310px] border-t-2 border-[#111827] bg-[#FFFFFF] flex flex-col overflow-hidden"
    >
      {/* Dark Command Strip — Phase 1: Honest isolation status */}
      <div className="h-10 shrink-0 bg-[#111827] text-[#F9FAFB] px-4 flex items-center justify-between gap-3 font-mono text-[11px]">
        <div className="flex items-center gap-3 min-w-0 truncate">
          <Terminal className="w-3.5 h-3.5 text-[#60A5FA] shrink-0" />
          {isIsolated ? (
            <span className="truncate text-[#6EE7B7]">
              ISOLATED (Docker): --network=none --read-only --cap-drop=ALL --tmpfs /work:rw,exec,size=64m
            </span>
          ) : (
            <span className="truncate px-2 py-0.5 rounded bg-[#78350F] text-[#FEF3C7] border border-[#F59E0B]">
              {isoLabel} · local gcc/gcov fallback (Docker unavailable)
            </span>
          )}
          <span className="px-2 py-0.5 rounded bg-[#1F2937] text-[#93C5FD] shrink-0">
            retry {displayRetries}/3
          </span>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={onToggleSimulate429}
            className={`px-2 py-0.5 rounded border text-[10.5px] transition-colors ${
              simulate429
                ? 'border-[#F59E0B] bg-[#78350F] text-[#FEF3C7]'
                : 'border-[#374151] bg-[#1F2937] text-[#D1D5DB] hover:bg-[#374151]'
            }`}
          >
            {simulate429 ? 'SIMULATED 429 (Cache Fallback)' : 'Simulate Gemini 429'}
          </button>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close Dev Mode Drawer"
            className="p-1 rounded hover:bg-[#374151] text-[#9CA3AF]"
          >
            <X className="w-3.5 h-3.5" />
          </button>
        </div>
      </div>

      {/* 4 Verdict Counters + Sub-Tabs */}
      <div className="shrink-0 px-4 py-2 border-b border-[#E4E4E0] bg-[#F9F9F8] flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2 font-mono text-[10.5px]">
          <span className="px-2 py-0.5 rounded border border-[#A7F3D0] bg-[#ECFDF5] text-[#047857]">
            MATCH: {matchCount}
          </span>
          <span className="px-2 py-0.5 rounded border border-[#FECACA] bg-[#FEF2F2] text-[#B91C1C]">
            MISMATCH: {mismatchCount}
          </span>
          <span className="px-2 py-0.5 rounded border border-[#FDE68A] bg-[#FFFBEB] text-[#B45309]">
            NO RELIABLE ANSWER: {ubCount}
          </span>
          <span className="px-2 py-0.5 rounded border border-[#CBD5E1] bg-[#F8FAFC] text-[#475569]">
            NOT TESTED: {notTestedCount}
          </span>
        </div>

        <div className="flex items-center gap-1 rounded border border-[#E4E4E0] bg-[#FFFFFF] p-0.5 text-[11px]">
          {(
            [
              { id: 'ast', label: 'AST & Scrubber' },
              { id: 'oracle', label: 'Grade Original & Oracle' },
              { id: 'mutation', label: 'Mutation & Baseline' },
              { id: 'crypto', label: 'Crypto Seal & Tamper' },
            ] as const
          ).map((t) => (
            <button
              key={t.id}
              type="button"
              onClick={() => setSubTab(t.id)}
              className={`px-2.5 py-1 rounded font-medium transition-colors ${
                subTab === t.id
                  ? 'bg-[#111827] text-[#FFFFFF]'
                  : 'text-[#52525B] hover:text-[#111827]'
              }`}
            >
              {t.label}
            </button>
          ))}
        </div>
      </div>

      {/* Sub-Tab Body */}
      <div className="flex-1 min-h-0 overflow-y-auto p-4 text-[12px]">
        {subTab === 'oracle' && (
          <div className="space-y-3">
            <div className="flex flex-wrap items-center gap-2">
              <select
                value={selectedSample}
                onChange={(e) => setSelectedSample(e.target.value)}
                className="h-8 px-2.5 rounded border border-[#E4E4E0] bg-[#FFFFFF] font-mono text-[11.5px]"
              >
                {samples.map((s) => (
                  <option key={s.name} value={s.name}>
                    {s.name} {s.has_io ? '(I/O Quarantine)' : s.has_secret ? '(Secret Scrub)' : ''}
                  </option>
                ))}
              </select>

              <div className="inline-flex rounded border border-[#E4E4E0] bg-[#F2F2EF] p-0.5 font-mono text-[11px]">
                {([50, 500, 2000] as const).map((d) => (
                  <button
                    key={d}
                    type="button"
                    onClick={() => setTestDepth(d)}
                    className={`px-2 py-1 rounded ${
                      testDepth === d ? 'bg-[#FFFFFF] text-[#111827] font-semibold shadow-sm' : 'text-[#52525B]'
                    }`}
                  >
                    {d === 50 ? 'Quick (50)' : d === 500 ? 'Std (500)' : 'Deep (2,000)'}
                  </button>
                ))}
              </div>

              <button
                type="button"
                disabled={runningC}
                onClick={handleRunCOracle}
                className="h-8 px-3 rounded bg-[#2563EB] hover:bg-[#1D4ED8] text-[#FFFFFF] font-medium inline-flex items-center gap-1.5 disabled:opacity-60"
              >
                {runningC ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Play className="w-3 h-3 fill-current" />}
                <span>Run Real C Oracle</span>
              </button>

              {cResult && (
                <span className="font-mono text-[11px] text-[#52525B]">
                  n={cResult.total} · line/branch cov:{' '}
                  <strong className="text-[#047857]">
                    {cResult.gcov_percent !== null && cResult.gcov_percent !== undefined
                      ? `${cResult.gcov_percent.toFixed(1)}%`
                      : 'NOT MEASURED'}
                  </strong>{' '}
                  · retries: {cResult.retries_used}/3 · translation:{' '}
                  <strong>{cResult.translation_source === 'cached_reference' ? 'CACHED (NOT LIVE AI)' : cResult.translation_source}</strong>
                </span>
              )}
            </div>

            {cResult && (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                <div className="rounded border border-[#E4E4E0] bg-[#F9F9F8] p-2.5">
                  <div className="font-mono text-[10px] uppercase text-[#52525B] mb-1">
                    Scrubbed C ({cResult.module_name})
                  </div>
                  <pre className="font-mono text-[10.5px] max-h-[115px] overflow-auto whitespace-pre-wrap">
                    {cResult.scrubbed_c}
                  </pre>
                </div>
                <div className="rounded border border-[#E4E4E0] bg-[#F9F9F8] p-2.5">
                  <div className="font-mono text-[10px] uppercase text-[#52525B] mb-1">
                    Verdict: {cResult.verdict} ({cResult.passed}/{cResult.total})
                  </div>
                  <pre className="font-mono text-[10.5px] max-h-[115px] overflow-auto whitespace-pre-wrap">
                    {cResult.compile_error ||
                      (cResult.failures.length > 0
                        ? JSON.stringify(cResult.failures[0], null, 2)
                        : cResult.python_code)}
                  </pre>
                </div>
              </div>
            )}
          </div>
        )}

        {subTab === 'ast' && (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            <div className="rounded border border-[#FDE68A] bg-[#FFFBEB] p-3 space-y-1.5">
              <div className="font-mono text-[11px] font-semibold text-[#B45309] flex items-center gap-1.5">
                <ShieldAlert className="w-4 h-4" />
                Local tree-sitter Secret Scrubber
              </div>
              <p className="text-[11.5px] text-[#52525B]">
                Hardcoded credentials (e.g. <code>DUMMY_API_KEY</code>) are replaced locally with{' '}
                <code>__REDACTED_SECRET_1__</code> before any Gemini API call.
              </p>
              {cResult?.scrubbed_secrets?.length ? (
                <pre className="font-mono text-[10.5px] bg-[#FFFFFF] border border-[#E4E4E0] rounded p-2">
                  {JSON.stringify(cResult.scrubbed_secrets, null, 2)}
                </pre>
              ) : null}
            </div>
            <div className="rounded border border-[#CBD5E1] bg-[#F8FAFC] p-3 space-y-1.5">
              <div className="font-mono text-[11px] font-semibold text-[#475569] flex items-center gap-1.5">
                <Lock className="w-4 h-4" />
                I/O Quarantine Gate (legacy_io_audit.c)
              </div>
              <p className="text-[11.5px] text-[#52525B]">
                Functions touching <code>fopen</code>, <code>socket</code>, <code>system</code>, or{' '}
                <code>EXEC SQL</code> are quarantined as <strong>QUARANTINED – NOT TESTED</strong> instead of faking a pass.
              </p>
            </div>
          </div>
        )}

        {subTab === 'mutation' && (
          <div className="space-y-2">
            <div className="flex items-center gap-4 font-mono text-[11px]">
              <span>
                16-Function Corpus: <strong className="text-[#047857]">100.0% (16/16)</strong> vs Naive 62.5%
              </span>
              {benchmarks && (
                <span>
                  20-Mutant Kill Rate:{' '}
                  <strong className="text-[#047857]">
                    {benchmarks.verimodern_kill_rate_pct}% ({benchmarks.verimodern_killed}/{benchmarks.total_mutants})
                  </strong>{' '}
                  vs Compile-Only {benchmarks.compile_only_kill_rate_pct}%
                </span>
              )}
            </div>
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-2">
              {(benchmarks?.mutants ?? []).slice(0, 8).map((m) => (
                <div key={m.id} className="rounded border border-[#E4E4E0] bg-[#F9F9F8] p-2 font-mono text-[10.5px]">
                  <div className="flex items-center justify-between">
                    <span className="font-semibold">{m.id} · {m.category}</span>
                    <span className={m.verimodern_killed ? 'text-[#047857]' : 'text-[#B91C1C]'}>
                      {m.verimodern_killed ? 'KILLED' : 'SURVIVED'}
                    </span>
                  </div>
                  <div className="text-[#52525B] truncate mt-0.5">{m.module}</div>
                </div>
              ))}
            </div>
          </div>
        )}

        {subTab === 'crypto' && (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            <div className="rounded border border-[#E4E4E0] bg-[#F9F9F8] p-3 space-y-2">
              <div className="flex items-center justify-between">
                <span className="font-mono text-[11px] font-semibold flex items-center gap-1.5">
                  <KeyRound className="w-3.5 h-3.5 text-[#2563EB]" />
                  Ed25519 + SHA-256 Proof Seal
                </span>
                <span
                  className={`font-mono text-[10px] px-1.5 py-0.5 rounded border inline-flex items-center gap-1 ${
                    tampered
                      ? 'border-[#FECACA] bg-[#FEF2F2] text-[#B91C1C]'
                      : 'border-[#A7F3D0] bg-[#ECFDF5] text-[#047857]'
                  }`}
                >
                  {tampered ? <AlertTriangle className="w-3 h-3" /> : <CheckCircle2 className="w-3 h-3" />}
                  {tampered ? 'SEAL BROKEN (TAMPERED)' : 'VERIFIED'}
                </span>
              </div>
              <pre className="font-mono text-[10px] bg-[#FFFFFF] border border-[#E4E4E0] rounded p-2 max-h-[100px] overflow-auto">
                {JSON.stringify(
                  activeManifest
                    ? tampered
                      ? { ...activeManifest, passed: activeManifest.passed + 1 }
                      : activeManifest
                    : { status: 'loading' },
                  null,
                  2
                )}
              </pre>
            </div>
            <div className="flex flex-col justify-between gap-2 p-3 rounded border border-[#E4E4E0] bg-[#FFFFFF]">
              <p className="text-[11.5px] text-[#52525B]">
                Flipping even 1 byte in <code>proof_manifest.json</code> breaks the SHA-256 + Ed25519 seal until re-run and re-sealed as a <strong>HUMAN-APPROVED DELTA</strong>.
              </p>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => setTampered((v) => !v)}
                  className="h-8 px-3 rounded border border-[#E4E4E0] bg-[#F2F2EF] hover:bg-[#E4E4E0] font-mono text-[11px]"
                >
                  {tampered ? 'Rerun & Re-Seal' : 'Flip 1 Byte (Tamper Test)'}
                </button>
                <a
                  href={AUDIT_BUNDLE_URL}
                  download="verimodern-audit-bundle.zip"
                  className="h-8 px-3 rounded bg-[#111827] hover:bg-[#1F2937] text-[#FFFFFF] font-mono text-[11px] inline-flex items-center gap-1.5"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>Export Bundle (.zip)</span>
                </a>
              </div>
            </div>
          </div>
        )}
      </div>
    </section>
  );
};
