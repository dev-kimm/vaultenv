import { useDeferredValue, useMemo, useState } from 'react';
import {
  ArrowLeftRight,
  ArrowRight,
  Check,
  Columns2,
  Copy,
  Download,
  Eye,
  EyeOff,
  Grid3X3,
  Minus,
  RefreshCw,
  Search,
} from 'lucide-react';
import type { DecryptedSecret, DiffStatus, Environment, ProjectSummary } from '../types/vault';
import { computeEnvDiff, serializeDotEnv } from '../lib/envParser';
import {
  canReadEnvironment,
  canWriteEnvironment,
  ENVIRONMENT_LABELS,
  ENVIRONMENTS,
} from '../lib/rbac';
import { maskSecretValue } from '../lib/format';

interface DiffViewProps {
  project: ProjectSummary;
  allSecrets: Record<Environment, DecryptedSecret[]>;
  loading: boolean;
  onSyncSecrets: (
    targetEnv: Environment,
    entries: Array<{ key: string; value: string; note: string }>
  ) => Promise<void>;
  onNotify: (message: string) => void;
}

type DiffFilter = 'all' | 'differences' | 'modified' | 'missing';
type ViewMode = 'compare' | 'matrix';

export function DiffView({
  project,
  allSecrets,
  loading,
  onSyncSecrets,
  onNotify,
}: DiffViewProps) {
  const readableEnvs = ENVIRONMENTS.filter((e) =>
    canReadEnvironment(project.role, project.envScopes, e)
  );

  const [viewMode, setViewMode] = useState<ViewMode>('compare');
  const [sourceEnv, setSourceEnv] = useState<Environment>(() =>
    readableEnvs.includes('staging') ? 'staging' : readableEnvs[0] ?? 'development'
  );
  const [targetEnv, setTargetEnv] = useState<Environment>(() => {
    if (readableEnvs.includes('production')) return 'production';
    return readableEnvs.find((e) => e !== sourceEnv) ?? readableEnvs[0] ?? 'staging';
  });

  const [filter, setFilter] = useState<DiffFilter>('all');
  const [search, setSearch] = useState('');
  const deferredSearch = useDeferredValue(search);
  const [revealValues, setRevealValues] = useState(false);
  const [syncingKey, setSyncingKey] = useState<string | null>(null);
  const [selectedKeys, setSelectedKeys] = useState<Set<string>>(new Set());

  const effectiveSource = readableEnvs.includes(sourceEnv)
    ? sourceEnv
    : readableEnvs[0] ?? 'development';
  const effectiveTarget = readableEnvs.includes(targetEnv)
    ? targetEnv
    : readableEnvs.find((e) => e !== effectiveSource) ?? effectiveSource;

  const canWriteTarget = canWriteEnvironment(project.role, project.envScopes, effectiveTarget);
  const canWriteSource = canWriteEnvironment(project.role, project.envScopes, effectiveSource);

  const { rows, summary } = useMemo(
    () => computeEnvDiff(allSecrets[effectiveSource] ?? [], allSecrets[effectiveTarget] ?? []),
    [allSecrets, effectiveSource, effectiveTarget]
  );

  const filteredRows = useMemo(() => {
    const q = deferredSearch.trim().toLowerCase();
    return rows.filter((r) => {
      if (filter === 'differences' && r.status === 'identical') return false;
      if (filter === 'modified' && r.status !== 'modified') return false;
      if (
        filter === 'missing' &&
        r.status !== 'missing_in_target' &&
        r.status !== 'missing_in_source'
      ) {
        return false;
      }
      if (q && !r.keyName.toLowerCase().includes(q)) return false;
      return true;
    });
  }, [rows, filter, deferredSearch]);

  const matrixRows = useMemo(() => {
    const q = deferredSearch.trim().toLowerCase();
    const mapByEnv: Record<Environment, Map<string, DecryptedSecret>> = {
      development: new Map((allSecrets.development ?? []).map((s) => [s.keyName, s])),
      staging: new Map((allSecrets.staging ?? []).map((s) => [s.keyName, s])),
      production: new Map((allSecrets.production ?? []).map((s) => [s.keyName, s])),
    };
    const keySet = new Set<string>();
    for (const env of readableEnvs) {
      for (const s of allSecrets[env] ?? []) {
        if (!q || s.keyName.toLowerCase().includes(q)) {
          keySet.add(s.keyName);
        }
      }
    }
    return Array.from(keySet)
      .sort((a, b) => a.localeCompare(b))
      .map((keyName) => ({
        keyName,
        development: mapByEnv.development.get(keyName),
        staging: mapByEnv.staging.get(keyName),
        production: mapByEnv.production.get(keyName),
      }));
  }, [allSecrets, readableEnvs, deferredSearch]);

  const missingInTargetRows = rows.filter((r) => r.status === 'missing_in_target' && r.source);

  const promotableVisibleKeys = useMemo(() => {
    if (!canWriteTarget || effectiveSource === effectiveTarget) return [];
    return filteredRows
      .filter((r) => (r.status === 'missing_in_target' || r.status === 'modified') && r.source)
      .map((r) => r.keyName);
  }, [filteredRows, canWriteTarget, effectiveSource, effectiveTarget]);

  const selectedSyncRows = useMemo(
    () =>
      filteredRows.filter(
        (r) =>
          selectedKeys.has(r.keyName) &&
          r.source &&
          (r.status === 'missing_in_target' || r.status === 'modified')
      ),
    [filteredRows, selectedKeys]
  );

  async function handleSyncSingle(target: Environment, secret: DecryptedSecret) {
    setSyncingKey(`${target}:${secret.keyName}`);
    try {
      await onSyncSecrets(target, [
        { key: secret.keyName, value: secret.value, note: secret.note },
      ]);
      setSelectedKeys((prev) => {
        const next = new Set(prev);
        next.delete(secret.keyName);
        return next;
      });
    } finally {
      setSyncingKey(null);
    }
  }

  async function handleSyncSelected() {
    if (selectedSyncRows.length === 0) return;
    setSyncingKey('__selected__');
    try {
      await onSyncSecrets(
        effectiveTarget,
        selectedSyncRows.map((r) => ({
          key: r.source!.keyName,
          value: r.source!.value,
          note: r.source!.note,
        }))
      );
      setSelectedKeys(new Set());
    } finally {
      setSyncingKey(null);
    }
  }

  async function handleSyncAllMissing() {
    if (missingInTargetRows.length === 0) return;
    setSyncingKey('__all__');
    try {
      await onSyncSecrets(
        effectiveTarget,
        missingInTargetRows.map((r) => ({
          key: r.source!.keyName,
          value: r.source!.value,
          note: r.source!.note,
        }))
      );
      setSelectedKeys(new Set());
    } finally {
      setSyncingKey(null);
    }
  }

  function handleExportPatch() {
    const candidates = rows
      .filter((r) => (r.status === 'missing_in_target' || r.status === 'modified') && r.source)
      .map((r) => r.source!);
    if (candidates.length === 0) {
      onNotify('No differing keys to export as patch.');
      return;
    }
    const content = serializeDotEnv(candidates, {
      includeHeader: `VaultEnv diff patch (${effectiveSource} -> ${effectiveTarget}) · ${project.slug}`,
      includeNotes: true,
    });
    const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `${project.slug}.${effectiveSource}-to-${effectiveTarget}.patch.env`;
    link.click();
    URL.revokeObjectURL(url);
    onNotify(`Exported ${candidates.length} differing keys as .env patch`);
  }

  function toggleRowSelection(keyName: string) {
    setSelectedKeys((prev) => {
      const next = new Set(prev);
      if (next.has(keyName)) next.delete(keyName);
      else next.add(keyName);
      return next;
    });
  }

  function renderStatusLabel(status: DiffStatus) {
    if (status === 'identical') {
      return (
        <span className="inline-flex items-center px-2 py-0.5 rounded-full text-[11px] font-medium bg-emerald-500/10 text-emerald-700 dark:text-emerald-400">
          Identical
        </span>
      );
    }
    if (status === 'modified') {
      return (
        <span className="inline-flex items-center px-2 py-0.5 rounded-full text-[11px] font-medium bg-amber-500/10 text-amber-700 dark:text-amber-400">
          Modified
        </span>
      );
    }
    if (status === 'missing_in_target') {
      return (
        <span className="inline-flex items-center px-2 py-0.5 rounded-full text-[11px] font-medium bg-red-500/10 text-red-700 dark:text-red-400">
          Missing in {ENVIRONMENT_LABELS[effectiveTarget]}
        </span>
      );
    }
    return (
      <span className="inline-flex items-center px-2 py-0.5 rounded-full text-[11px] font-medium bg-slate-500/10 text-slate-600 dark:text-slate-300">
        Only in {ENVIRONMENT_LABELS[effectiveTarget]}
      </span>
    );
  }

  if (readableEnvs.length < 2) {
    return (
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#11161D] p-8 text-center">
        <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
          Two readable environments required for diff
        </h2>
        <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
          Your current role only has access to {readableEnvs.length} environment in {project.name}.
        </p>
      </div>
    );
  }

  return (
    <div className="space-y-4">
      {/* Mode Switch + Search + Reveal Toggle */}
      <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
        <div className="flex flex-wrap items-center gap-2.5">
          <div
            className="inline-flex items-center p-1 rounded-lg bg-slate-100 dark:bg-slate-800/80 border border-slate-200/80 dark:border-slate-700/80"
            role="tablist"
            aria-label="Diff view mode"
          >
            <button
              type="button"
              role="tab"
              aria-selected={viewMode === 'compare'}
              onClick={() => setViewMode('compare')}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium transition-colors whitespace-nowrap ${
                viewMode === 'compare'
                  ? 'bg-white dark:bg-[#11161D] text-slate-900 dark:text-slate-100 shadow-xs'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
              }`}
            >
              <Columns2 className="h-3.5 w-3.5" aria-hidden="true" />
              Side-by-Side Diff
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={viewMode === 'matrix'}
              onClick={() => setViewMode('matrix')}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium transition-colors whitespace-nowrap ${
                viewMode === 'matrix'
                  ? 'bg-white dark:bg-[#11161D] text-slate-900 dark:text-slate-100 shadow-xs'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
              }`}
            >
              <Grid3X3 className="h-3.5 w-3.5" aria-hidden="true" />
              3-Env Matrix
            </button>
          </div>

          <div className="relative w-full sm:w-60">
            <Search
              className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 h-3.5 w-3.5 text-slate-400"
              aria-hidden="true"
            />
            <input
              type="search"
              data-global-search="true"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              aria-label="Filter diff keys"
              placeholder="Filter keys..."
              className="w-full pl-8 pr-3 py-1.5 text-xs rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#11161D] text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-teal-700/30"
            />
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {viewMode === 'compare' &&
            effectiveSource !== effectiveTarget &&
            (summary.modified > 0 || summary.missingInTarget > 0) && (
              <button
                type="button"
                onClick={handleExportPatch}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#11161D] text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap"
              >
                <Download className="h-3.5 w-3.5" aria-hidden="true" />
                Export Patch
              </button>
            )}

          <button
            type="button"
            onClick={() => setRevealValues((v) => !v)}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#11161D] text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap"
          >
            {revealValues ? (
              <>
                <EyeOff className="h-3.5 w-3.5" aria-hidden="true" />
                Mask values
              </>
            ) : (
              <>
                <Eye className="h-3.5 w-3.5" aria-hidden="true" />
                Reveal values
              </>
            )}
          </button>
        </div>
      </div>

      {viewMode === 'matrix' ? (
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#11161D] overflow-hidden">
          {loading ? (
            <div className="p-6 text-xs text-slate-500">Decrypting environment matrix...</div>
          ) : matrixRows.length === 0 ? (
            <div className="py-12 px-6 text-center text-xs text-slate-500 dark:text-slate-400">
              No keys match your filter.
            </div>
          ) : (
            <>
              <div className="sm:hidden divide-y divide-slate-100 dark:divide-slate-800/80">
                {matrixRows.map((row) => (
                  <div key={row.keyName} className="p-4 space-y-2">
                    <div className="font-mono text-[13px] font-medium text-slate-900 dark:text-slate-100">
                      {row.keyName}
                    </div>
                    <div className="grid grid-cols-3 gap-2">
                      {readableEnvs.map((env) => {
                        const sec = row[env];
                        return (
                          <div
                            key={env}
                            className="rounded bg-slate-50 dark:bg-[#0B0F14] px-2 py-1.5 text-[11px]"
                          >
                            <div className="text-slate-400 dark:text-slate-500">
                              {ENVIRONMENT_LABELS[env]}
                            </div>
                            {sec ? (
                              <div className="font-mono text-emerald-700 dark:text-emerald-400 truncate mt-0.5">
                                {revealValues ? sec.value : `Set · v${sec.version}`}
                              </div>
                            ) : (
                              <div className="text-red-600 dark:text-red-400 mt-0.5">Missing</div>
                            )}
                          </div>
                        );
                      })}
                    </div>
                  </div>
                ))}
              </div>

              <div className="hidden sm:block overflow-x-auto">
                <table className="w-full text-left border-collapse">
                  <thead>
                    <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50/80 dark:bg-slate-900/50 text-xs font-medium text-slate-500 dark:text-slate-400">
                      <th className="py-2.5 pl-4 pr-3 font-medium">Key</th>
                      {readableEnvs.map((env) => (
                        <th key={env} className="py-2.5 px-3 font-medium">
                          {ENVIRONMENT_LABELS[env]}
                        </th>
                      ))}
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80 text-xs">
                    {matrixRows.map((row) => (
                      <tr
                        key={row.keyName}
                        className="hover:bg-slate-50/70 dark:hover:bg-slate-800/30 transition-colors"
                      >
                        <td className="py-2.5 pl-4 pr-3 font-mono text-[13px] font-medium text-slate-900 dark:text-slate-100 whitespace-nowrap">
                          {row.keyName}
                        </td>
                        {readableEnvs.map((env) => {
                          const sec = row[env];
                          return (
                            <td key={env} className="py-2.5 px-3 max-w-[240px]">
                              {sec ? (
                                <div className="flex items-center justify-between gap-2 group">
                                  <div className="flex items-center gap-1.5 min-w-0">
                                    <Check
                                      className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400 shrink-0"
                                      aria-hidden="true"
                                    />
                                    <span className="font-mono text-slate-700 dark:text-slate-200 truncate">
                                      {revealValues ? sec.value : `v${sec.version} · Set`}
                                    </span>
                                  </div>
                                  <button
                                    type="button"
                                    onClick={() => {
                                      navigator.clipboard.writeText(sec.value).catch(() => {});
                                      onNotify(`Copied ${sec.keyName} (${ENVIRONMENT_LABELS[env]})`);
                                    }}
                                    aria-label={`Copy ${sec.keyName} from ${ENVIRONMENT_LABELS[env]}`}
                                    className="opacity-0 group-hover:opacity-100 focus:opacity-100 p-1 rounded text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 transition-opacity shrink-0"
                                  >
                                    <Copy className="h-3 w-3" aria-hidden="true" />
                                  </button>
                                </div>
                              ) : (
                                <span className="inline-flex items-center gap-1 text-red-600 dark:text-red-400">
                                  <Minus className="h-3.5 w-3.5" aria-hidden="true" />
                                  Missing
                                </span>
                              )}
                            </td>
                          );
                        })}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          )}
        </div>
      ) : (
        <>
          {/* Side-by-Side Diff Controls */}
          <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
            <div className="flex flex-wrap items-center gap-2">
              <label className="sr-only" htmlFor="diff-source-env">
                Source environment
              </label>
              <select
                id="diff-source-env"
                value={effectiveSource}
                onChange={(e) => {
                  setSourceEnv(e.target.value as Environment);
                  setSelectedKeys(new Set());
                }}
                className="px-3 py-1.5 rounded-md text-xs font-medium border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#11161D] text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-teal-700/30"
              >
                {readableEnvs.map((env) => (
                  <option key={env} value={env}>
                    Source: {ENVIRONMENT_LABELS[env]}
                  </option>
                ))}
              </select>

              <button
                type="button"
                onClick={() => {
                  const prevSrc = effectiveSource;
                  setSourceEnv(effectiveTarget);
                  setTargetEnv(prevSrc);
                  setSelectedKeys(new Set());
                }}
                aria-label="Swap source and target environments"
                className="p-1.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#11161D] text-slate-600 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors"
              >
                <ArrowLeftRight className="h-3.5 w-3.5" aria-hidden="true" />
              </button>

              <label className="sr-only" htmlFor="diff-target-env">
                Target environment
              </label>
              <select
                id="diff-target-env"
                value={effectiveTarget}
                onChange={(e) => {
                  setTargetEnv(e.target.value as Environment);
                  setSelectedKeys(new Set());
                }}
                className="px-3 py-1.5 rounded-md text-xs font-medium border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#11161D] text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-teal-700/30"
              >
                {readableEnvs.map((env) => (
                  <option key={env} value={env}>
                    Target: {ENVIRONMENT_LABELS[env]}
                  </option>
                ))}
              </select>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <div
                className="inline-flex items-center p-1 rounded-lg bg-slate-100 dark:bg-slate-800/80 border border-slate-200/80 dark:border-slate-700/80"
                role="tablist"
                aria-label="Filter diff rows"
              >
                {(
                  [
                    ['all', 'All'],
                    ['differences', 'Differences'],
                    ['modified', 'Modified'],
                    ['missing', 'Missing'],
                  ] as const
                ).map(([id, label]) => (
                  <button
                    key={id}
                    type="button"
                    role="tab"
                    aria-selected={filter === id}
                    onClick={() => setFilter(id)}
                    className={`px-2.5 py-1 rounded-md text-xs font-medium transition-colors whitespace-nowrap ${
                      filter === id
                        ? 'bg-white dark:bg-[#11161D] text-slate-900 dark:text-slate-100 shadow-xs'
                        : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                    }`}
                  >
                    {label}
                  </button>
                ))}
              </div>

              {selectedSyncRows.length > 0 && canWriteTarget && (
                <button
                  type="button"
                  disabled={syncingKey !== null}
                  onClick={handleSyncSelected}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 hover:bg-slate-800 dark:hover:bg-white disabled:opacity-50 transition-colors whitespace-nowrap"
                >
                  <RefreshCw
                    className={`h-3.5 w-3.5 ${syncingKey === '__selected__' ? 'animate-spin' : ''}`}
                    aria-hidden="true"
                  />
                  Sync {selectedSyncRows.length} Selected
                </button>
              )}

              {canWriteTarget &&
                missingInTargetRows.length > 0 &&
                effectiveSource !== effectiveTarget && (
                  <button
                    type="button"
                    disabled={syncingKey !== null}
                    onClick={handleSyncAllMissing}
                    className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-md text-xs font-medium bg-teal-700 text-white hover:bg-teal-800 disabled:opacity-50 transition-colors whitespace-nowrap"
                  >
                    <RefreshCw
                      className={`h-3.5 w-3.5 ${syncingKey === '__all__' ? 'animate-spin' : ''}`}
                      aria-hidden="true"
                    />
                    Sync {missingInTargetRows.length} Missing to{' '}
                    {ENVIRONMENT_LABELS[effectiveTarget]}
                  </button>
                )}
            </div>
          </div>

          {/* Clickable Summary Strip */}
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-slate-500 dark:text-slate-400">
            <button
              type="button"
              onClick={() => setFilter('all')}
              className="tabular-nums font-medium text-slate-800 dark:text-slate-200 hover:underline"
            >
              {summary.total} keys compared
            </button>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums text-emerald-700 dark:text-emerald-400">
              {summary.identical} identical
            </span>
            <span aria-hidden="true">·</span>
            <button
              type="button"
              onClick={() => setFilter('modified')}
              className="tabular-nums text-amber-700 dark:text-amber-400 hover:underline"
            >
              {summary.modified} modified
            </button>
            <span aria-hidden="true">·</span>
            <button
              type="button"
              onClick={() => setFilter('missing')}
              className="tabular-nums text-red-700 dark:text-red-400 hover:underline"
            >
              {summary.missingInTarget} missing in {ENVIRONMENT_LABELS[effectiveTarget]}
            </button>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums">
              {summary.missingInSource} only in {ENVIRONMENT_LABELS[effectiveTarget]}
            </span>
          </div>

          {/* Diff Container */}
          <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#11161D] overflow-hidden">
            {loading ? (
              <div className="p-6 text-xs text-slate-500">
                Decrypting environments for comparison...
              </div>
            ) : filteredRows.length === 0 ? (
              <div className="py-12 px-6 text-center">
                <p className="text-sm font-medium text-slate-900 dark:text-slate-100">
                  No differences match the current filter
                </p>
                <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                  {ENVIRONMENT_LABELS[effectiveSource]} and {ENVIRONMENT_LABELS[effectiveTarget]}{' '}
                  are aligned for this selection.
                </p>
              </div>
            ) : (
              <>
                <div className="sm:hidden divide-y divide-slate-100 dark:divide-slate-800/80">
                  {filteredRows.map((row) => (
                    <div key={row.keyName} className="p-4 space-y-2.5">
                      <div className="flex items-start justify-between gap-2">
                        <span className="font-mono text-[13px] font-medium text-slate-900 dark:text-slate-100 break-all">
                          {row.keyName}
                        </span>
                        <span className="shrink-0">{renderStatusLabel(row.status)}</span>
                      </div>

                      <div className="grid grid-cols-1 gap-1.5 text-xs">
                        <div className="rounded bg-slate-50 dark:bg-[#0B0F14] px-2.5 py-1.5">
                          <span className="text-[10px] text-slate-400 dark:text-slate-500 block">
                            {ENVIRONMENT_LABELS[effectiveSource]}
                            {row.source ? ` · v${row.source.version}` : ''}
                          </span>
                          {row.source ? (
                            <code className="font-mono text-slate-700 dark:text-slate-200 break-all">
                              {revealValues ? row.source.value : maskSecretValue(row.source.value)}
                            </code>
                          ) : (
                            <span className="italic text-slate-400">Not set</span>
                          )}
                        </div>
                        <div className="rounded bg-slate-50 dark:bg-[#0B0F14] px-2.5 py-1.5">
                          <span className="text-[10px] text-slate-400 dark:text-slate-500 block">
                            {ENVIRONMENT_LABELS[effectiveTarget]}
                            {row.target ? ` · v${row.target.version}` : ''}
                          </span>
                          {row.target ? (
                            <code className="font-mono text-slate-700 dark:text-slate-200 break-all">
                              {revealValues ? row.target.value : maskSecretValue(row.target.value)}
                            </code>
                          ) : (
                            <span className="italic text-slate-400">Not set</span>
                          )}
                        </div>
                      </div>

                      {row.status === 'missing_in_target' && row.source && canWriteTarget && (
                        <button
                          type="button"
                          disabled={syncingKey !== null}
                          onClick={() => handleSyncSingle(effectiveTarget, row.source!)}
                          className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-md text-xs font-medium text-teal-700 dark:text-teal-400 bg-teal-700/10 hover:bg-teal-700/15 transition-colors"
                        >
                          Sync to {ENVIRONMENT_LABELS[effectiveTarget]}
                          <ArrowRight className="h-3 w-3" aria-hidden="true" />
                        </button>
                      )}
                      {row.status === 'modified' && row.source && canWriteTarget && (
                        <button
                          type="button"
                          disabled={syncingKey !== null}
                          onClick={() => handleSyncSingle(effectiveTarget, row.source!)}
                          className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-md text-xs font-medium text-slate-700 dark:text-slate-200 bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 transition-colors"
                        >
                          Promote to {ENVIRONMENT_LABELS[effectiveTarget]}
                        </button>
                      )}
                    </div>
                  ))}
                </div>

                <div className="hidden sm:block overflow-x-auto">
                  <table className="w-full text-left border-collapse">
                    <thead>
                      <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50/80 dark:bg-slate-900/50 text-xs font-medium text-slate-500 dark:text-slate-400">
                        {promotableVisibleKeys.length > 0 && (
                          <th className="py-2.5 pl-4 pr-2 w-9">
                            <input
                              type="checkbox"
                              aria-label="Select all promotable keys"
                              checked={
                                promotableVisibleKeys.length > 0 &&
                                promotableVisibleKeys.every((k) => selectedKeys.has(k))
                              }
                              onChange={() => {
                                const allSel = promotableVisibleKeys.every((k) =>
                                  selectedKeys.has(k)
                                );
                                if (allSel) setSelectedKeys(new Set());
                                else setSelectedKeys(new Set(promotableVisibleKeys));
                              }}
                              className="rounded border-slate-300 dark:border-slate-600 text-teal-700 focus:ring-teal-700/30"
                            />
                          </th>
                        )}
                        <th
                          className={`py-2.5 ${
                            promotableVisibleKeys.length > 0 ? 'px-3' : 'pl-4 pr-3'
                          } font-medium`}
                        >
                          Key
                        </th>
                        <th className="py-2.5 px-3 font-medium">Status</th>
                        <th className="py-2.5 px-3 font-medium">
                          {ENVIRONMENT_LABELS[effectiveSource]}
                        </th>
                        <th className="py-2.5 px-3 font-medium">
                          {ENVIRONMENT_LABELS[effectiveTarget]}
                        </th>
                        <th className="py-2.5 pl-3 pr-4 font-medium text-right">Sync</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80 text-sm">
                      {filteredRows.map((row) => {
                        const isSelectable =
                          canWriteTarget &&
                          effectiveSource !== effectiveTarget &&
                          (row.status === 'missing_in_target' || row.status === 'modified') &&
                          Boolean(row.source);
                        return (
                          <tr
                            key={row.keyName}
                            className={`transition-colors ${
                              selectedKeys.has(row.keyName)
                                ? 'bg-teal-700/[0.04] dark:bg-teal-400/[0.06]'
                                : 'hover:bg-slate-50/70 dark:hover:bg-slate-800/30'
                            }`}
                          >
                            {promotableVisibleKeys.length > 0 && (
                              <td className="py-2.5 pl-4 pr-2 align-top">
                                {isSelectable ? (
                                  <input
                                    type="checkbox"
                                    checked={selectedKeys.has(row.keyName)}
                                    onChange={() => toggleRowSelection(row.keyName)}
                                    aria-label={`Select ${row.keyName} for sync`}
                                    className="mt-0.5 rounded border-slate-300 dark:border-slate-600 text-teal-700 focus:ring-teal-700/30"
                                  />
                                ) : null}
                              </td>
                            )}

                            <td
                              className={`py-2.5 ${
                                promotableVisibleKeys.length > 0 ? 'px-3' : 'pl-4 pr-3'
                              } align-top font-mono text-[13px] font-medium text-slate-900 dark:text-slate-100 whitespace-nowrap`}
                            >
                              {row.keyName}
                            </td>

                            <td className="py-2.5 px-3 align-top whitespace-nowrap">
                              {renderStatusLabel(row.status)}
                            </td>

                            <td className="py-2.5 px-3 align-top max-w-[240px]">
                              {row.source ? (
                                <code
                                  className={`font-mono text-xs break-all ${
                                    revealValues
                                      ? 'text-slate-800 dark:text-slate-200'
                                      : 'text-slate-400 dark:text-slate-500'
                                  }`}
                                >
                                  {revealValues
                                    ? row.source.value
                                    : maskSecretValue(row.source.value)}
                                </code>
                              ) : (
                                <span className="text-xs text-slate-400 dark:text-slate-500 italic">
                                  Not set
                                </span>
                              )}
                            </td>

                            <td className="py-2.5 px-3 align-top max-w-[240px]">
                              {row.target ? (
                                <code
                                  className={`font-mono text-xs break-all ${
                                    revealValues
                                      ? 'text-slate-800 dark:text-slate-200'
                                      : 'text-slate-400 dark:text-slate-500'
                                  }`}
                                >
                                  {revealValues
                                    ? row.target.value
                                    : maskSecretValue(row.target.value)}
                                </code>
                              ) : (
                                <span className="text-xs text-slate-400 dark:text-slate-500 italic">
                                  Not set
                                </span>
                              )}
                            </td>

                            <td className="py-2.5 pl-3 pr-4 align-top text-right whitespace-nowrap">
                              {row.status === 'missing_in_target' && row.source && canWriteTarget ? (
                                <button
                                  type="button"
                                  disabled={syncingKey !== null}
                                  onClick={() => handleSyncSingle(effectiveTarget, row.source!)}
                                  className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md text-xs font-medium text-teal-700 dark:text-teal-400 hover:bg-teal-700/10 transition-colors"
                                >
                                  Sync to {ENVIRONMENT_LABELS[effectiveTarget]}
                                  <ArrowRight className="h-3 w-3" aria-hidden="true" />
                                </button>
                              ) : row.status === 'modified' && row.source && canWriteTarget ? (
                                <button
                                  type="button"
                                  disabled={syncingKey !== null}
                                  onClick={() => handleSyncSingle(effectiveTarget, row.source!)}
                                  className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md text-xs font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
                                >
                                  Promote to {ENVIRONMENT_LABELS[effectiveTarget]}
                                </button>
                              ) : row.status === 'missing_in_source' &&
                                row.target &&
                                canWriteSource ? (
                                <button
                                  type="button"
                                  disabled={syncingKey !== null}
                                  onClick={() => handleSyncSingle(effectiveSource, row.target!)}
                                  className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md text-xs font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
                                >
                                  Backfill to {ENVIRONMENT_LABELS[effectiveSource]}
                                </button>
                              ) : (
                                <span className="text-xs text-slate-400 dark:text-slate-500">—</span>
                              )}
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              </>
            )}
          </div>
        </>
      )}
    </div>
  );
}
