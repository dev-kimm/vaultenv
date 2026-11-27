import { useMemo, useState } from 'react';
import { AlertTriangle, Check, Lock, RotateCcw } from 'lucide-react';
import type { DecryptedSecret, Environment } from '../types/vault';
import { parseDotEnv, serializeDotEnv } from '../lib/envParser';
import { ENVIRONMENT_LABELS } from '../lib/rbac';

interface RawEnvEditorProps {
  projectSlug: string;
  environment: Environment;
  secrets: DecryptedSecret[];
  canWrite: boolean;
  onApplyBatch: (entries: Array<{ key: string; value: string; note: string }>) => Promise<void>;
  onSwitchToTable: () => void;
}

export function RawEnvEditor({
  projectSlug,
  environment,
  secrets,
  canWrite,
  onApplyBatch,
  onSwitchToTable,
}: RawEnvEditorProps) {
  const initialText = useMemo(
    () =>
      serializeDotEnv(secrets, {
        includeHeader: `${projectSlug} · ${ENVIRONMENT_LABELS[environment]}`,
        includeNotes: true,
      }),
    [secrets, projectSlug, environment]
  );

  const [draft, setDraft] = useState(initialText);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const parsed = useMemo(() => parseDotEnv(draft), [draft]);

  const diffChanges = useMemo(() => {
    const existingMap = new Map(secrets.map((s) => [s.keyName, s]));
    const changed: Array<{ key: string; value: string; note: string }> = [];
    let added = 0;
    let updated = 0;
    let unchanged = 0;

    for (const entry of parsed.entries) {
      const prev = existingMap.get(entry.key);
      if (!prev) {
        added += 1;
        changed.push(entry);
      } else if (prev.value !== entry.value || (entry.note && entry.note !== prev.note)) {
        updated += 1;
        changed.push({
          key: entry.key,
          value: entry.value,
          note: entry.note || prev.note,
        });
      } else {
        unchanged += 1;
      }
    }

    return { changed, added, updated, unchanged };
  }, [parsed.entries, secrets]);

  const lineCount = Math.max(8, draft.split('\n').length);

  async function handleSave() {
    if (!canWrite || diffChanges.changed.length === 0) return;
    setSaving(true);
    setError(null);
    try {
      await onApplyBatch(diffChanges.changed);
      onSwitchToTable();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to save encrypted batch.');
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#11161D] overflow-hidden">
      <div className="flex flex-wrap items-center justify-between gap-2 px-4 py-2.5 border-b border-slate-200 dark:border-slate-800 bg-slate-50/80 dark:bg-slate-900/50 text-xs">
        <div className="flex flex-wrap items-center gap-2 text-slate-600 dark:text-slate-300">
          <Lock className="h-3.5 w-3.5 text-teal-700 dark:text-teal-400" aria-hidden="true" />
          <span className="font-medium">Raw .env Editor</span>
          <span className="text-slate-400">·</span>
          <span className="tabular-nums text-emerald-700 dark:text-emerald-400">
            +{diffChanges.added} new
          </span>
          <span className="tabular-nums text-amber-700 dark:text-amber-400">
            ~{diffChanges.updated} modified
          </span>
          <span className="tabular-nums text-slate-500 dark:text-slate-400">
            {diffChanges.unchanged} unchanged
          </span>
          {parsed.errors.length > 0 && (
            <span className="inline-flex items-center gap-1 text-red-600 dark:text-red-400 font-medium">
              <AlertTriangle className="h-3 w-3" aria-hidden="true" />
              {parsed.errors.length} syntax issue{parsed.errors.length === 1 ? '' : 's'}
            </span>
          )}
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            disabled={draft === initialText || saving}
            onClick={() => {
              setDraft(initialText);
              setError(null);
            }}
            className="inline-flex items-center gap-1 px-2.5 py-1 rounded text-xs font-medium text-slate-600 dark:text-slate-300 hover:bg-slate-200/70 dark:hover:bg-slate-800 disabled:opacity-40 transition-colors"
          >
            <RotateCcw className="h-3 w-3" aria-hidden="true" />
            Reset
          </button>

          {canWrite && (
            <button
              type="button"
              disabled={saving || diffChanges.changed.length === 0 || parsed.errors.length > 0}
              onClick={handleSave}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium bg-teal-700 text-white hover:bg-teal-800 disabled:opacity-50 transition-colors"
            >
              <Check className="h-3.5 w-3.5" aria-hidden="true" />
              {saving
                ? 'Encrypting...'
                : `Encrypt & Save (${diffChanges.changed.length})`}
            </button>
          )}
        </div>
      </div>

      <div className="flex bg-slate-950 text-slate-100 font-mono text-xs leading-6">
        <div
          aria-hidden="true"
          className="select-none py-3 px-3 text-right text-slate-600 border-r border-slate-800/90 bg-slate-950 min-w-[3rem]"
        >
          {Array.from({ length: lineCount }, (_, idx) => (
            <div key={idx}>{idx + 1}</div>
          ))}
        </div>
        <textarea
          value={draft}
          readOnly={!canWrite}
          onChange={(e) => setDraft(e.target.value)}
          spellCheck={false}
          aria-label={`Raw .env editor for ${ENVIRONMENT_LABELS[environment]}`}
          rows={Math.min(24, Math.max(10, lineCount + 1))}
          className="flex-1 w-full py-3 px-3.5 bg-transparent text-slate-100 focus:outline-none resize-y leading-6 thin-scrollbar"
        />
      </div>

      {(parsed.errors.length > 0 || error) && (
        <div className="px-4 py-2.5 border-t border-slate-200 dark:border-slate-800 bg-red-50/70 dark:bg-red-950/30 text-xs text-red-700 dark:text-red-300 space-y-1">
          {error && <div>{error}</div>}
          {parsed.errors.slice(0, 3).map((err) => (
            <div key={err.line}>{err.message}</div>
          ))}
        </div>
      )}
    </div>
  );
}
