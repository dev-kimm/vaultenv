import { useDeferredValue, useMemo, useState } from 'react';
import { Download, FileJson, Search } from 'lucide-react';
import type { AuditLogEntry, Environment } from '../types/vault';
import { ENVIRONMENT_LABELS, ENVIRONMENTS } from '../lib/rbac';
import { formatExactTimestamp } from '../lib/format';

interface AuditViewProps {
  logs: AuditLogEntry[];
  total: number;
  hasMore: boolean;
  loading: boolean;
  loadingMore: boolean;
  projectSlug?: string;
  onLoadMore: () => void;
}

type CategoryFilter = 'all' | 'secret' | 'cli' | 'member' | 'token';

const ACTION_LABELS: Record<string, string> = {
  'project.created': 'Project created',
  'project.updated': 'Project updated',
  'secret.created': 'Secret created',
  'secret.updated': 'Secret updated',
  'secret.rotated': 'Secret rotated',
  'secret.renamed': 'Secret renamed',
  'secret.deleted': 'Secret deleted',
  'secret.bulk_delete': 'Bulk secret delete',
  'secret.bulk_import': 'Bulk .env import',
  'secret.synced': 'Cross-env sync',
  'member.invited': 'Member invited',
  'member.role_updated': 'Role updated',
  'member.removed': 'Member removed',
  'token.created': 'CLI token issued',
  'token.revoked': 'CLI token revoked',
  'cli.pull': 'CLI sync pull',
  'cli.push': 'CLI sync push',
};

export function AuditView({
  logs,
  total,
  hasMore,
  loading,
  loadingMore,
  projectSlug = 'vaultenv',
  onLoadMore,
}: AuditViewProps) {
  const [query, setQuery] = useState('');
  const deferredQuery = useDeferredValue(query);
  const [category, setCategory] = useState<CategoryFilter>('all');
  const [envFilter, setEnvFilter] = useState<Environment | 'all'>('all');

  const filtered = useMemo(() => {
    const q = deferredQuery.trim().toLowerCase();
    return logs.filter((entry) => {
      if (category !== 'all' && !entry.action.startsWith(`${category}.`)) {
        return false;
      }
      if (envFilter !== 'all' && entry.environment !== envFilter) {
        return false;
      }
      if (!q) return true;
      return (
        entry.actorName.toLowerCase().includes(q) ||
        entry.target.toLowerCase().includes(q) ||
        entry.action.toLowerCase().includes(q) ||
        (entry.metadata ?? '').toLowerCase().includes(q)
      );
    });
  }, [logs, deferredQuery, category, envFilter]);

  function triggerDownload(content: string, mime: string, filename: string) {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    link.click();
    URL.revokeObjectURL(url);
  }

  function handleExportCsv() {
    const escapeCsv = (val: string) => `"${val.replace(/"/g, '""')}"`;
    const header = ['Timestamp', 'Actor', 'Email', 'Action', 'Environment', 'Target', 'Details'];
    const rows = filtered.map((e) =>
      [
        e.createdAt,
        e.actorName,
        e.actorEmail,
        e.action,
        e.environment ?? '',
        e.target,
        e.metadata ?? '',
      ]
        .map(escapeCsv)
        .join(',')
    );
    const csv = [header.join(','), ...rows].join('\n') + '\n';
    triggerDownload(csv, 'text/csv;charset=utf-8', `${projectSlug}-audit-log.csv`);
  }

  function handleExportJson() {
    triggerDownload(
      JSON.stringify(filtered, null, 2) + '\n',
      'application/json;charset=utf-8',
      `${projectSlug}-audit-log.json`
    );
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-col gap-3 xl:flex-row xl:items-center xl:justify-between">
        <div className="flex flex-col sm:flex-row sm:items-center gap-2.5 flex-1">
          <div className="relative flex-1 max-w-md">
            <Search
              className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-slate-400"
              aria-hidden="true"
            />
            <input
              type="search"
              data-global-search="true"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              aria-label="Filter audit events"
              placeholder="Filter by actor, key, or event..."
              className="w-full pl-9 pr-3 py-2 text-sm rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#11161D] text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-teal-700/30"
            />
          </div>

          <select
            aria-label="Filter audit events by environment"
            value={envFilter}
            onChange={(e) => setEnvFilter(e.target.value as Environment | 'all')}
            className="px-3 py-2 rounded-md text-xs font-medium border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#11161D] text-slate-700 dark:text-slate-200"
          >
            <option value="all">All Environments</option>
            {ENVIRONMENTS.map((env) => (
              <option key={env} value={env}>
                {ENVIRONMENT_LABELS[env]}
              </option>
            ))}
          </select>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div
            className="inline-flex items-center p-1 rounded-lg bg-slate-100 dark:bg-slate-800/80 border border-slate-200/80 dark:border-slate-700/80 max-w-full overflow-x-auto"
            role="tablist"
            aria-label="Filter audit category"
          >
            {(
              [
                ['all', 'All'],
                ['secret', 'Secrets'],
                ['cli', 'CLI'],
                ['member', 'Access'],
                ['token', 'Tokens'],
              ] as const
            ).map(([id, label]) => (
              <button
                key={id}
                type="button"
                role="tab"
                aria-selected={category === id}
                onClick={() => setCategory(id)}
                className={`px-2.5 py-1 rounded-md text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                  category === id
                    ? 'bg-white dark:bg-[#11161D] text-slate-900 dark:text-slate-100 shadow-xs'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                {label}
              </button>
            ))}
          </div>

          {filtered.length > 0 && (
            <>
              <button
                type="button"
                onClick={handleExportCsv}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#11161D] text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap"
              >
                <Download className="h-3.5 w-3.5" aria-hidden="true" />
                CSV
              </button>
              <button
                type="button"
                onClick={handleExportJson}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#11161D] text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap"
              >
                <FileJson className="h-3.5 w-3.5" aria-hidden="true" />
                JSON
              </button>
            </>
          )}
        </div>
      </div>

      <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400 tabular-nums">
        <span>
          Showing {filtered.length} of {total || logs.length} recorded events
        </span>
        <span>Immutable server audit trail</span>
      </div>

      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#11161D] overflow-hidden">
        {loading ? (
          <div className="p-6 text-xs text-slate-500">Loading audit records...</div>
        ) : filtered.length === 0 ? (
          <div className="py-12 px-6 text-center text-xs text-slate-500 dark:text-slate-400">
            No audit records match your filter.
          </div>
        ) : (
          <>
            {/* Mobile Audit Timeline Cards */}
            <div className="sm:hidden divide-y divide-slate-100 dark:divide-slate-800/80">
              {filtered.map((entry) => (
                <div key={entry.id} className="p-4 space-y-1.5">
                  <div className="flex items-center justify-between gap-2 text-xs">
                    <span className="font-medium text-slate-900 dark:text-slate-100">
                      {ACTION_LABELS[entry.action] ?? entry.action}
                    </span>
                    <span className="font-mono text-[11px] tabular-nums text-slate-400 dark:text-slate-500 shrink-0">
                      {formatExactTimestamp(entry.createdAt)}
                    </span>
                  </div>
                  <div className="font-mono text-xs text-teal-800 dark:text-teal-300 break-all">
                    {entry.target}
                    {entry.environment && (
                      <span className="text-slate-400 dark:text-slate-500 font-sans">
                        {' '}
                        · {ENVIRONMENT_LABELS[entry.environment]}
                      </span>
                    )}
                  </div>
                  <div className="text-xs text-slate-500 dark:text-slate-400">
                    {entry.actorName}
                    {entry.metadata ? ` · ${entry.metadata}` : ''}
                  </div>
                </div>
              ))}
            </div>

            {/* Desktop Table */}
            <div className="hidden sm:block overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50/80 dark:bg-slate-900/50 text-xs font-medium text-slate-500 dark:text-slate-400">
                    <th className="py-2.5 pl-4 pr-3 font-medium">Timestamp</th>
                    <th className="py-2.5 px-3 font-medium">Actor</th>
                    <th className="py-2.5 px-3 font-medium">Event</th>
                    <th className="py-2.5 px-3 font-medium">Target</th>
                    <th className="py-2.5 pl-3 pr-4 font-medium">Details</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80 text-xs">
                  {filtered.map((entry) => (
                    <tr
                      key={entry.id}
                      className="hover:bg-slate-50/60 dark:hover:bg-slate-800/30 transition-colors"
                    >
                      <td className="py-2.5 pl-4 pr-3 font-mono tabular-nums text-slate-500 dark:text-slate-400 whitespace-nowrap">
                        {formatExactTimestamp(entry.createdAt)}
                      </td>
                      <td className="py-2.5 px-3 text-slate-800 dark:text-slate-200 whitespace-nowrap font-medium">
                        {entry.actorName}
                      </td>
                      <td className="py-2.5 px-3 text-slate-700 dark:text-slate-300 whitespace-nowrap">
                        {ACTION_LABELS[entry.action] ?? entry.action}
                        {entry.environment && (
                          <span className="text-slate-400 dark:text-slate-500">
                            {' '}
                            · {ENVIRONMENT_LABELS[entry.environment]}
                          </span>
                        )}
                      </td>
                      <td className="py-2.5 px-3 font-mono text-slate-900 dark:text-slate-100 whitespace-nowrap">
                        {entry.target}
                      </td>
                      <td className="py-2.5 pl-3 pr-4 text-slate-500 dark:text-slate-400">
                        {entry.metadata ?? '—'}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </>
        )}
      </div>

      {hasMore && (
        <div className="flex justify-center pt-1">
          <button
            type="button"
            disabled={loadingMore}
            onClick={onLoadMore}
            className="px-4 py-2 rounded-md text-xs font-medium border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#11161D] text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 disabled:opacity-50 transition-colors"
          >
            {loadingMore ? 'Loading more events...' : 'Load older audit events'}
          </button>
        </div>
      )}
    </div>
  );
}
