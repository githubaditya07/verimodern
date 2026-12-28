import React, { useRef, useState } from 'react';
import { Copy, Check, Download, Upload, Play, Loader2, ShieldCheck, AlertTriangle, Lock } from 'lucide-react';
import type { CAnalysisResult, CSampleInfo } from '../api';

interface UserModeViewProps {
  samples: CSampleInfo[];
  selectedSample: string;
  onSelectSample: (name: string) => void;
  testDepth: 50 | 500 | 2000;
  onChangeTestDepth: (d: 50 | 500 | 2000) => void;
  result: CAnalysisResult | null;
  isRunning: boolean;
  onRunSample: () => void;
  onUploadFile: (filename: string, cCode: string) => void;
}

export const UserModeView: React.FC<UserModeViewProps> = ({
  samples,
  selectedSample,
  onSelectSample,
  testDepth,
  onChangeTestDepth,
  result,
  isRunning,
  onRunSample,
  onUploadFile,
}) => {
  const fileRef = useRef<HTMLInputElement | null>(null);
  const [copied, setCopied] = useState(false);

  const handleFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const text = await file.text();
    onUploadFile(file.name, text);
    e.target.value = '';
  };

  const handleCopy = async () => {
    if (!result?.python_code) return;
    await navigator.clipboard.writeText(result.python_code);
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1800);
  };

  const handleDownload = () => {
    if (!result?.python_code) return;
    const blob = new Blob([result.python_code], { type: 'text/x-python' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = result.module_name.replace(/\.c$/i, '.py');
    a.click();
    URL.revokeObjectURL(url);
  };

  const isFullMatch =
    result !== null &&
    result.verdict === 'MATCH' &&
    result.total > 0 &&
    result.passed === result.total &&
    result.failed === 0 &&
    result.ub_flagged === 0;

  const covLabel =
    result?.gcov_percent !== null && result?.gcov_percent !== undefined
      ? `${result.gcov_percent.toFixed(1)}% line/branch coverage`
      : 'coverage NOT MEASURED';

  const statusLine = !result
    ? null
    : result.verdict === 'QUARANTINED_NOT_TESTED'
    ? `QUARANTINED – NOT TESTED (${result.flagged_stubs.length} side-effecting I/O call(s) detected)`
    : isFullMatch
    ? `Verified on ${result.total} inputs, ${covLabel}`
    : result.verdict === 'NO_RELIABLE_ANSWER'
    ? `NOT VERIFIED — ${result.passed}/${result.total} matched, ${result.ub_flagged} overflow trap(s) (NO RELIABLE ANSWER)`
    : `NOT VERIFIED — ${result.passed}/${result.total} matched (${result.failed} mismatch, ${result.ub_flagged} UB flagged)`;

  return (
    <div className="flex-1 min-h-0 overflow-y-auto bg-[#F9F9F8] p-6">
      <div className="max-w-[820px] mx-auto space-y-5">
        {/* Upload / Pick Sample Card */}
        <div className="rounded-md border border-[#E4E4E0] bg-[#FFFFFF] p-5 space-y-4">
          <div>
            <div className="font-mono text-[10.5px] uppercase tracking-wider text-[#52525B]">
              Legacy C → Verified Python 3
            </div>
            <h1 className="text-[20px] font-semibold tracking-tight text-[#111827] mt-0.5">
              Upload a C file or pick a sample
            </h1>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <select
              aria-label="Select C sample"
              value={selectedSample}
              onChange={(e) => onSelectSample(e.target.value)}
              className="h-9 px-3 rounded-md border border-[#E4E4E0] bg-[#FFFFFF] font-mono text-[12px] text-[#111827]"
            >
              {samples.map((s) => (
                <option key={s.name} value={s.name}>
                  {s.name}
                  {s.name === 'legacy_checkout.c' ? ' (ShopTwin sample we wrote)' : ''}
                </option>
              ))}
            </select>

            <div className="inline-flex rounded-md border border-[#E4E4E0] bg-[#F2F2EF] p-0.5 font-mono text-[11px]">
              {([50, 500, 2000] as const).map((d) => (
                <button
                  key={d}
                  type="button"
                  onClick={() => onChangeTestDepth(d)}
                  className={`px-2.5 py-1 rounded ${
                    testDepth === d ? 'bg-[#FFFFFF] text-[#111827] font-semibold shadow-sm' : 'text-[#52525B]'
                  }`}
                >
                  {d === 50 ? '50' : d === 500 ? '500' : '2,000'}
                </button>
              ))}
            </div>

            <button
              type="button"
              disabled={isRunning}
              onClick={onRunSample}
              className="h-9 px-4 rounded-md bg-[#111827] hover:bg-[#1F2937] text-[#FFFFFF] text-[12.5px] font-medium inline-flex items-center gap-2 disabled:opacity-60"
            >
              {isRunning ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Play className="w-3 h-3 fill-current" />}
              <span>{isRunning ? 'Verifying…' : 'Convert & Verify'}</span>
            </button>

            <input ref={fileRef} type="file" accept=".c,.h" className="hidden" onChange={handleFile} />
            <button
              type="button"
              disabled={isRunning}
              onClick={() => fileRef.current?.click()}
              className="h-9 px-3.5 rounded-md border border-[#E4E4E0] bg-[#FFFFFF] hover:bg-[#F2F2EF] text-[12.5px] font-medium text-[#111827] inline-flex items-center gap-1.5"
            >
              <Upload className="w-3.5 h-3.5" />
              <span>Upload .c</span>
            </button>
          </div>
        </div>

        {/* Result: ONLY ONE honest status line + final modern Python code */}
        {result && statusLine && (
          <div className="rounded-md border border-[#E4E4E0] bg-[#FFFFFF] overflow-hidden">
            <div
              data-testid="user-mode-status"
              className={`px-5 py-3 border-b flex items-center justify-between gap-3 text-[13px] font-medium ${
                isFullMatch
                  ? 'bg-[#ECFDF5] border-[#A7F3D0] text-[#047857]'
                  : result.verdict === 'QUARANTINED_NOT_TESTED'
                  ? 'bg-[#F8FAFC] border-[#CBD5E1] text-[#475569]'
                  : 'bg-[#FEF2F2] border-[#FECACA] text-[#B91C1C]'
              }`}
            >
              <span className="inline-flex items-center gap-2">
                {isFullMatch ? (
                  <ShieldCheck className="w-4 h-4 shrink-0" />
                ) : result.verdict === 'QUARANTINED_NOT_TESTED' ? (
                  <Lock className="w-4 h-4 shrink-0" />
                ) : (
                  <AlertTriangle className="w-4 h-4 shrink-0" />
                )}
                <span>{statusLine}</span>
              </span>

              <div className="flex items-center gap-2 shrink-0">
                <button
                  type="button"
                  onClick={handleCopy}
                  className="h-7 px-2.5 rounded border border-[#E4E4E0] bg-[#FFFFFF] hover:bg-[#F2F2EF] text-[#111827] text-[11.5px] font-medium inline-flex items-center gap-1"
                >
                  {copied ? <Check className="w-3.5 h-3.5 text-[#047857]" /> : <Copy className="w-3.5 h-3.5" />}
                  <span>{copied ? 'Copied' : 'Copy'}</span>
                </button>
                <button
                  type="button"
                  onClick={handleDownload}
                  className="h-7 px-2.5 rounded bg-[#111827] hover:bg-[#1F2937] text-[#FFFFFF] text-[11.5px] font-medium inline-flex items-center gap-1"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>Download .py</span>
                </button>
              </div>
            </div>

            <pre className="p-5 bg-[#F2F2EF] font-mono text-[12.5px] text-[#111827] overflow-x-auto leading-relaxed min-h-[180px]">
              {result.python_code}
            </pre>
          </div>
        )}
      </div>
    </div>
  );
};
