import { useDeferredValue, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  ArrowDownUp,
  ArrowRight,
  Check,
  Code2,
  Copy,
  Download,
  Eye,
  EyeOff,
  FileCode2,
  FileText,
  FileUp,
  History,
  Lock,
  Pencil,
  Plus,
  RotateCcw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Shuffle,
  Table2,
  Trash2,
  Upload,
} from 'lucide-react';
import type {
  DecryptedSecret,
  Environment,
  ProjectSummary,
  SecretHygieneIssue,
  SecretVersionRecord,
} from '../types/vault';
import {
  canReadEnvironment,
  canWriteEnvironment,
  ENVIRONMENT_LABELS,
  ENVIRONMENTS,
  ROLE_LABELS,
} from '../lib/rbac';
import { parseDotEnv, serializeDotEnv, validateEnvKey } from '../lib/envParser';
import {
  estimateEntropyBits,
  generateEnvExample,
  generateSecureSecret,
  getEntropyStrength,
  type SecretGeneratorPreset,
} from '../lib/secretGen';
import { analyzeProjectHygiene, extractKeyGroup } from '../lib/hygiene';
import { decryptText } from '../lib/crypto';
import { formatExactTimestamp, formatRelativeTime, maskSecretValue } from '../lib/format';
import { api } from '../lib/api';
import { Modal } from './Modal';
import { RawEnvEditor } from './RawEnvEditor';

interface SecretsViewProps {
  token: string;
  project: ProjectSummary;
  projectDek: CryptoKey | null;
  environment: Environment;
  secrets: DecryptedSecret[];
  allProjectSecrets: Record<Environment, DecryptedSecret[]>;
  loading: boolean;
  forbiddenError: string | null;
  openAddTrigger: number;
  onChangeEnvironment: (env: Environment) => void;
  onOpenDiff: () => void;
  onSaveSecret: (input: { keyName: string; value: string; note: string }) => Promise<void>;
  onRenameSecret: (secret: DecryptedSecret, newKeyName: string) => Promise<void>;
  onBulkImport: (
    entries: Array<{ key: string; value: string; note: string }>,
    targetEnv?: Environment,
    reason?: string
  ) => Promise<void>;
  onDeleteSecret: (secret: DecryptedSecret) => Promise<void>;
  onBulkDeleteSecrets: (secrets: DecryptedSecret[]) => Promise<void>;
  onCopySecretValue: (keyName: string, value: string) => Promise<void>;
  onConsumeAddTrigger: () => void;
  onNotify: (message: string) => void;
}

type SortKey = 'key' | 'version' | 'updated';
type ViewDisplayMode = 'table' | 'raw';

const ENV_DOT_CLASSES: Record<Environment, string> = {
  development: 'bg-emerald-500',
  staging: 'bg-amber-500',
  production: 'bg-rose-500',
};

export function SecretsView({
  token,
  project,
  projectDek,
  environment,
  secrets,
  allProjectSecrets,
  loading,
  forbiddenError,
  openAddTrigger,
  onChangeEnvironment,
  onOpenDiff,
  onSaveSecret,
  onRenameSecret,
  onBulkImport,
  onDeleteSecret,
  onBulkDeleteSecrets,
  onCopySecretValue,
  onConsumeAddTrigger,
  onNotify,
}: SecretsViewProps) {
  const [search, setSearch] = useState('');
  const deferredSearch = useDeferredValue(search);
  const [selectedGroup, setSelectedGroup] = useState<string>('ALL');
  const [issuesOnly, setIssuesOnly] = useState(false);
  const [sortKey, setSortKey] = useState<SortKey>('key');
  const [sortAsc, setSortAsc] = useState(true);
  const [displayMode, setDisplayMode] = useState<ViewDisplayMode>('table');

  const [revealedIds, setRevealedIds] = useState<Set<string>>(new Set());
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set());
  const [showAllValues, setShowAllValues] = useState(false);
  const [inspectCiphertext, setInspectCiphertext] = useState(false);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [promoteTarget, setPromoteTarget] = useState<Environment>('staging');
  const [bulkBusy, setBulkBusy] = useState(false);
  const revealTimersRef = useRef<Map<string, number>>(new Map());

  // Add / Edit modal state
  const [editorOpen, setEditorOpen] = useState(false);
  const [editingSecret, setEditingSecret] = useState<DecryptedSecret | null>(null);
  const [formKey, setFormKey] = useState('');
  const [formValue, setFormValue] = useState('');
  const [formNote, setFormNote] = useState('');
  const [formError, setFormError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [genBytes, setGenBytes] = useState<number>(32);

  // Bulk .env import modal state
  const [importOpen, setImportOpen] = useState(false);
  const [rawDotEnv, setRawDotEnv] = useState('');
  const [dragActive, setDragActive] = useState(false);
  const [importing, setImporting] = useState(false);
  const [importError, setImportError] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  // Version history / ciphertext modal
  const [historySecret, setHistorySecret] = useState<DecryptedSecret | null>(null);
  const [versions, setVersions] = useState<Array<SecretVersionRecord & { decryptedValue: string }>>(
    []
  );
  const [loadingVersions, setLoadingVersions] = useState(false);

  // Delete confirmation
  const [confirmDelete, setConfirmDelete] = useState<DecryptedSecret | null>(null);
  const [confirmBulkDelete, setConfirmBulkDelete] = useState(false);

  const canWrite = canWriteEnvironment(project.role, project.envScopes, environment);
  const allowedReadEnvs = useMemo(
    () => ENVIRONMENTS.filter((e) => canReadEnvironment(project.role, project.envScopes, e)),
    [project.role, project.envScopes]
  );
  const writableOtherEnvs = useMemo(
    () =>
      ENVIRONMENTS.filter(
        (e) => e !== environment && canWriteEnvironment(project.role, project.envScopes, e)
      ),
    [environment, project.role, project.envScopes]
  );

  useEffect(() => {
    if (writableOtherEnvs.length > 0 && !writableOtherEnvs.includes(promoteTarget)) {
      setPromoteTarget(writableOtherEnvs[0]);
    }
  }, [environment, project.id, project.role, writableOtherEnvs, promoteTarget]);

  useEffect(() => {
    if (openAddTrigger > 0) {
      if (canWrite) {
        openAddModal();
      }
      onConsumeAddTrigger();
    }
  }, [openAddTrigger, canWrite, onConsumeAddTrigger]);

  useEffect(() => {
    setRevealedIds(new Set());
    setSelectedIds(new Set());
    setShowAllValues(false);
    setSelectedGroup('ALL');
    setIssuesOnly(false);
    for (const timer of revealTimersRef.current.values()) {
      window.clearTimeout(timer);
    }
    revealTimersRef.current.clear();
  }, [project.id, environment]);

  useEffect(() => {
    const timers = revealTimersRef.current;
    return () => {
      for (const timer of timers.values()) {
        window.clearTimeout(timer);
      }
      timers.clear();
    };
  }, []);

  const hygiene = useMemo(
    () => analyzeProjectHygiene(allProjectSecrets, allowedReadEnvs),
    [allProjectSecrets, allowedReadEnvs]
  );

  const envIssuesCount = useMemo(
    () => hygiene.issues.filter((i) => i.environment === environment).length,
    [hygiene.issues, environment]
  );

  const groups = useMemo(() => {
    const counts = new Map<string, number>();
    for (const s of secrets) {
      const g = extractKeyGroup(s.keyName);
      counts.set(g, (counts.get(g) ?? 0) + 1);
    }
    return Array.from(counts.entries()).sort((a, b) => a[0].localeCompare(b[0]));
  }, [secrets]);

  const filteredSecrets = useMemo(() => {
    const q = deferredSearch.trim().toLowerCase();
    const list = secrets.filter((s) => {
      if (selectedGroup !== 'ALL' && extractKeyGroup(s.keyName) !== selectedGroup) {
        return false;
      }
      if (issuesOnly && !hygiene.bySecretId.has(s.id)) {
        return false;
      }
      if (!q) return true;
      return (
        s.keyName.toLowerCase().includes(q) ||
        s.note.toLowerCase().includes(q) ||
        s.updatedByName.toLowerCase().includes(q)
      );
    });

    const sorted = [...list].sort((a, b) => {
      let cmp = 0;
      if (sortKey === 'key') cmp = a.keyName.localeCompare(b.keyName);
      else if (sortKey === 'version') cmp = a.version - b.version;
      else cmp = new Date(a.updatedAt).getTime() - new Date(b.updatedAt).getTime();
      return sortAsc ? cmp : -cmp;
    });

    return sorted;
  }, [secrets, deferredSearch, selectedGroup, issuesOnly, hygiene.bySecretId, sortKey, sortAsc]);

  const selectedSecrets = useMemo(
    () => secrets.filter((s) => selectedIds.has(s.id)),
    [secrets, selectedIds]
  );

  const allFilteredSelected =
    filteredSecrets.length > 0 && filteredSecrets.every((s) => selectedIds.has(s.id));

  const parsedPreview = useMemo(() => parseDotEnv(rawDotEnv), [rawDotEnv]);

  const importDiffStats = useMemo(() => {
    const existingMap = new Map(secrets.map((s) => [s.keyName, s.value]));
    let added = 0;
    let updated = 0;
    let unchanged = 0;
    for (const entry of parsedPreview.entries) {
      const current = existingMap.get(entry.key);
      if (current === undefined) added += 1;
      else if (current !== entry.value) updated += 1;
      else unchanged += 1;
    }
    return { added, updated, unchanged };
  }, [parsedPreview.entries, secrets]);

  function openAddModal() {
    setEditingSecret(null);
    setFormKey('');
    setFormValue('');
    setFormNote('');
    setFormError(null);
    setEditorOpen(true);
  }

  function openEditModal(secret: DecryptedSecret) {
    setEditingSecret(secret);
    setFormKey(secret.keyName);
    setFormValue(secret.value);
    setFormNote(secret.note);
    setFormError(null);
    setEditorOpen(true);
  }

  function handleGenerateValue(preset: SecretGeneratorPreset) {
    setFormValue(generateSecureSecret(preset, genBytes));
    setFormError(null);
  }

  async function handleSubmitSecret(e: React.FormEvent) {
    e.preventDefault();
    const trimmedKey = formKey.trim();
    const keyCheck = validateEnvKey(trimmedKey);
    if (!keyCheck.valid) {
      setFormError(keyCheck.error ?? 'Invalid variable key.');
      return;
    }
    if (!formValue.trim()) {
      setFormError('Secret value cannot be empty.');
      return;
    }
    setSaving(true);
    setFormError(null);
    try {
      if (editingSecret && editingSecret.keyName !== trimmedKey) {
        await onRenameSecret(editingSecret, trimmedKey);
        const valueChanged = formValue !== editingSecret.value || formNote.trim() !== editingSecret.note;
        if (valueChanged) {
          await onSaveSecret({
            keyName: trimmedKey,
            value: formValue,
            note: formNote.trim(),
          });
        }
      } else {
        await onSaveSecret({
          keyName: trimmedKey,
          value: formValue,
          note: formNote.trim(),
        });
      }
      setEditorOpen(false);
    } catch (err) {
      setFormError(err instanceof Error ? err.message : 'Failed to save secret.');
    } finally {
      setSaving(false);
    }
  }

  function loadDotEnvFile(file: File | undefined) {
    if (!file) return;
    if (file.size > 512 * 1024) {
      setImportError('File is too large (max 512 KB).');
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      const text = typeof reader.result === 'string' ? reader.result : '';
      setRawDotEnv(text);
      setImportError(null);
    };
    reader.readAsText(file);
  }

  async function handleBulkImportSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (parsedPreview.entries.length === 0) {
      setImportError('Paste or drop at least one valid KEY=VALUE line to import.');
      return;
    }
    setImporting(true);
    setImportError(null);
    try {
      await onBulkImport(parsedPreview.entries, environment);
      setImportOpen(false);
      setRawDotEnv('');
    } catch (err) {
      setImportError(err instanceof Error ? err.message : 'Bulk import failed.');
    } finally {
      setImporting(false);
    }
  }

  async function openHistory(secret: DecryptedSecret) {
    setHistorySecret(secret);
    setLoadingVersions(true);
    setVersions([]);
    try {
      const { versions: rawVersions } = await api.listSecretVersions(token, project.id, secret.id);
      const decrypted = await Promise.all(
        rawVersions.map(async (v) => {
          let plain = '[Locked]';
          if (projectDek) {
            try {
              plain = await decryptText(v.ciphertext, v.iv, projectDek);
            } catch {
              plain = '[Unable to decrypt]';
            }
          }
          return { ...v, decryptedValue: plain };
        })
      );
      setVersions(decrypted);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Could not load version history.');
    } finally {
      setLoadingVersions(false);
    }
  }

  async function handleRestoreVersion(
    secret: DecryptedSecret,
    versionItem: SecretVersionRecord & { decryptedValue: string }
  ) {
    try {
      await onSaveSecret({
        keyName: secret.keyName,
        value: versionItem.decryptedValue,
        note: secret.note,
      });
      setHistorySecret(null);
      onNotify(`Restored ${secret.keyName} from v${versionItem.version}`);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Failed to restore version.');
    }
  }

  async function handleCopyValue(secret: DecryptedSecret) {
    await onCopySecretValue(secret.keyName, secret.value);
    setCopiedId(secret.id);
    window.setTimeout(() => setCopiedId((prev) => (prev === secret.id ? null : prev)), 1800);
  }

  async function handleBulkCopySelected() {
    if (selectedSecrets.length === 0) return;
    const text = serializeDotEnv(selectedSecrets);
    await onCopySecretValue(`${selectedSecrets.length} keys (.env)`, text);
  }

  async function handleBulkPromoteSelected() {
    if (selectedSecrets.length === 0) return;
    setBulkBusy(true);
    try {
      await onBulkImport(
        selectedSecrets.map((s) => ({ key: s.keyName, value: s.value, note: s.note })),
        promoteTarget,
        'env_diff_sync'
      );
      setSelectedIds(new Set());
    } finally {
      setBulkBusy(false);
    }
  }

  function downloadFile(content: string, filename: string) {
    const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    link.click();
    URL.revokeObjectURL(url);
  }

  function handleExportDotEnv() {
    const content = serializeDotEnv(secrets, {
      includeHeader: `VaultEnv export · ${project.slug} · ${environment}`,
      includeNotes: true,
    });
    downloadFile(content, `${project.slug}.${environment}.env`);
    onNotify(`Downloaded ${project.slug}.${environment}.env`);
  }

  function handleExportEnvExample() {
    const content = generateEnvExample(secrets, `${project.slug} · ${environment}`);
    downloadFile(content, '.env.example');
    onNotify('Downloaded sanitized .env.example (values omitted)');
  }

  function toggleReveal(id: string) {
    const existingTimer = revealTimersRef.current.get(id);
    if (existingTimer !== undefined) {
      window.clearTimeout(existingTimer);
      revealTimersRef.current.delete(id);
    }

    setRevealedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) {
        next.delete(id);
      } else {
        next.add(id);
        const timer = window.setTimeout(() => {
          setRevealedIds((curr) => {
            const updated = new Set(curr);
            updated.delete(id);
            return updated;
          });
          revealTimersRef.current.delete(id);
        }, 30_000);
        revealTimersRef.current.set(id, timer);
      }
      return next;
    });
  }

  function toggleSelect(id: string) {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  function toggleSelectAll() {
    if (allFilteredSelected) {
      setSelectedIds(new Set());
    } else {
      setSelectedIds(new Set(filteredSecrets.map((s) => s.id)));
    }
  }

  function handleSort(nextKey: SortKey) {
    if (sortKey === nextKey) setSortAsc((a) => !a);
    else {
      setSortKey(nextKey);
      setSortAsc(nextKey === 'key');
    }
  }

  function renderIssueBadge(issues: SecretHygieneIssue[] | undefined) {
    if (!issues || issues.length === 0) return null;
    const highest = issues.some((i) => i.severity === 'high') ? 'high' : 'medium';
    return (
      <span
        title={issues.map((i) => `${i.title}: ${i.detail}`).join('\n')}
        className={`inline-flex items-center gap-1 px-1.5 py-0.5 rounded text-[10px] font-medium ${
          highest === 'high'
            ? 'bg-red-500/10 text-red-700 dark:text-red-400'
            : 'bg-amber-500/10 text-amber-700 dark:text-amber-400'
        }`}
      >
        <AlertTriangle className="h-2.5 w-2.5 shrink-0" aria-hidden="true" />
        {issues[0].code === 'reused_across_envs'
          ? 'Reused'
          : issues[0].code === 'insecure_url_in_prod'
            ? 'No TLS'
            : issues[0].code === 'placeholder_in_prod'
              ? 'Dev Value'
              : 'Weak'}
      </span>
    );
  }

  const keyValidation = formKey.trim() ? validateEnvKey(formKey) : null;
  const entropyBits = formValue ? estimateEntropyBits(formValue) : 0;
  const entropyStrength = formValue ? getEntropyStrength(entropyBits) : null;

  return (
    <div className="space-y-4">
      {/* Zero-Knowledge Security Posture Strip */}
      {!forbiddenError && (
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-2.5">
          <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#11161D] px-3.5 py-2.5 flex items-center justify-between gap-2">
            <div>
              <div className="text-[11px] text-slate-500 dark:text-slate-400">Hygiene Score</div>
              <div className="text-base font-bold font-display tabular-nums text-slate-900 dark:text-slate-100">
                {hygiene.score}
                <span className="text-xs font-normal text-slate-400">/100</span>
              </div>
            </div>
            <ShieldCheck
              className={`h-4 w-4 shrink-0 ${
                hygiene.score >= 85
                  ? 'text-emerald-600 dark:text-emerald-400'
                  : 'text-amber-600 dark:text-amber-400'
              }`}
              aria-hidden="true"
            />
          </div>

          <button
            type="button"
            onClick={() => setIssuesOnly((v) => !v)}
            className={`rounded-xl border px-3.5 py-2.5 flex items-center justify-between gap-2 text-left transition-colors ${
              issuesOnly
                ? 'border-amber-500/60 bg-amber-500/[0.06]'
                : 'border-slate-200 dark:border-slate-800 bg-white dark:bg-[#11161D] hover:border-slate-300 dark:hover:border-slate-700'
            }`}
          >
            <div>
              <div className="text-[11px] text-slate-500 dark:text-slate-400">
                {ENVIRONMENT_LABELS[environment]} Findings
              </div>
              <div className="text-base font-bold font-display tabular-nums text-slate-900 dark:text-slate-100">
                {envIssuesCount}
                <span className="ml-1.5 text-[11px] font-sans font-normal text-slate-400">
                  {issuesOnly ? 'Filtered' : envIssuesCount > 0 ? 'Click to filter' : 'Clean'}
                </span>
              </div>
            </div>
            <AlertTriangle
              className={`h-4 w-4 shrink-0 ${
                envIssuesCount > 0
                  ? 'text-amber-600 dark:text-amber-400'
                  : 'text-slate-300 dark:text-slate-700'
              }`}
              aria-hidden="true"
            />
          </button>

          <button
            type="button"
            onClick={onOpenDiff}
            className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#11161D] hover:border-slate-300 dark:hover:border-slate-700 px-3.5 py-2.5 flex items-center justify-between gap-2 text-left transition-colors"
          >
            <div>
              <div className="text-[11px] text-slate-500 dark:text-slate-400">Prod Drift</div>
              <div className="text-base font-bold font-display tabular-nums text-slate-900 dark:text-slate-100">
                {hygiene.prodDriftCount}
                <span className="ml-1.5 text-[11px] font-sans font-normal text-slate-400">
                  {hygiene.prodDriftCount === 1 ? 'key missing' : 'keys missing'}
                </span>
              </div>
            </div>
            <ArrowRight className="h-4 w-4 text-slate-400 shrink-0" aria-hidden="true" />
          </button>

          <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#11161D] px-3.5 py-2.5 flex items-center justify-between gap-2">
            <div>
              <div className="text-[11px] text-slate-500 dark:text-slate-400">Client Cipher</div>
              <div className="text-xs font-mono font-semibold text-teal-800 dark:text-teal-300 mt-0.5">
                AES-256-GCM
              </div>
            </div>
            <Lock className="h-4 w-4 text-teal-700 dark:text-teal-400 shrink-0" aria-hidden="true" />
          </div>
        </div>
      )}

      {/* Environment Switcher & Action Bar */}
      <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
        <div
          className="inline-flex items-center p-1 rounded-lg bg-slate-100 dark:bg-slate-800/80 border border-slate-200/80 dark:border-slate-700/80 self-start max-w-full overflow-x-auto"
          role="tablist"
          aria-label="Environment selector"
        >
          {ENVIRONMENTS.map((env) => {
            const active = env === environment;
            const readable = canReadEnvironment(project.role, project.envScopes, env);
            return (
              <button
                key={env}
                type="button"
                role="tab"
                aria-selected={active}
                onClick={() => onChangeEnvironment(env)}
                className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                  active
                    ? 'bg-white dark:bg-[#11161D] text-slate-900 dark:text-slate-100 shadow-xs'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                {readable ? (
                  <span
                    className={`h-1.5 w-1.5 rounded-full ${ENV_DOT_CLASSES[env]}`}
                    aria-hidden="true"
                  />
                ) : (
                  <Lock className="h-3 w-3 text-amber-600 dark:text-amber-400" aria-hidden="true" />
                )}
                <span>{ENVIRONMENT_LABELS[env]}</span>
                <span className="font-mono text-[11px] tabular-nums text-slate-400 dark:text-slate-500">
                  {project.counts[env]}
                </span>
              </button>
            );
          })}
        </div>

        {/* Utility controls */}
        {!forbiddenError && (
          <div className="flex flex-wrap items-center gap-2">
            <div
              className="inline-flex items-center p-0.5 rounded-lg bg-slate-100 dark:bg-slate-800/80 border border-slate-200/80 dark:border-slate-700/80"
              role="tablist"
              aria-label="Secrets display mode"
            >
              <button
                type="button"
                role="tab"
                aria-selected={displayMode === 'table'}
                onClick={() => setDisplayMode('table')}
                className={`inline-flex items-center gap-1 px-2.5 py-1 rounded-md text-xs font-medium transition-colors ${
                  displayMode === 'table'
                    ? 'bg-white dark:bg-[#11161D] text-slate-900 dark:text-slate-100 shadow-xs'
                    : 'text-slate-600 dark:text-slate-400'
                }`}
              >
                <Table2 className="h-3.5 w-3.5" aria-hidden="true" />
                Table
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={displayMode === 'raw'}
                onClick={() => setDisplayMode('raw')}
                className={`inline-flex items-center gap-1 px-2.5 py-1 rounded-md text-xs font-medium transition-colors ${
                  displayMode === 'raw'
                    ? 'bg-white dark:bg-[#11161D] text-slate-900 dark:text-slate-100 shadow-xs'
                    : 'text-slate-600 dark:text-slate-400'
                }`}
              >
                <FileText className="h-3.5 w-3.5" aria-hidden="true" />
                Raw .env
              </button>
            </div>

            {displayMode === 'table' && (
              <button
                type="button"
                onClick={() => setInspectCiphertext((v) => !v)}
                aria-pressed={inspectCiphertext}
                className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium border transition-colors whitespace-nowrap shrink-0 ${
                  inspectCiphertext
                    ? 'border-teal-700/40 bg-teal-700/10 text-teal-800 dark:text-teal-300 dark:border-teal-400/40'
                    : 'border-slate-200 dark:border-slate-800 bg-white dark:bg-[#11161D] text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800/60'
                }`}
              >
                <Code2 className="h-3.5 w-3.5" aria-hidden="true" />
                {inspectCiphertext ? 'Hide Ciphertext' : 'Inspect Ciphertext'}
              </button>
            )}

            {canWrite && (
              <button
                type="button"
                onClick={() => {
                  setImportError(null);
                  setImportOpen(true);
                }}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#11161D] text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800/60 transition-colors whitespace-nowrap shrink-0"
              >
                <Upload className="h-3.5 w-3.5" aria-hidden="true" />
                Import .env
              </button>
            )}

            {secrets.length > 0 && (
              <>
                <button
                  type="button"
                  onClick={handleExportDotEnv}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#11161D] text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800/60 transition-colors whitespace-nowrap shrink-0"
                >
                  <Download className="h-3.5 w-3.5" aria-hidden="true" />
                  Export .env
                </button>
                <button
                  type="button"
                  onClick={handleExportEnvExample}
                  className="hidden sm:inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#11161D] text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800/60 transition-colors whitespace-nowrap shrink-0"
                >
                  <FileCode2 className="h-3.5 w-3.5" aria-hidden="true" />
                  .env.example
                </button>
              </>
            )}
          </div>
        )}
      </div>

      {/* RBAC Forbidden State */}
      {forbiddenError ? (
        <div
          className="rounded-xl border border-amber-200 dark:border-amber-900/60 bg-white dark:bg-[#11161D] p-8 text-center"
          role="alert"
        >
          <div className="mx-auto mb-3 flex h-10 w-10 items-center justify-center rounded-lg bg-amber-50 dark:bg-amber-950/50 text-amber-700 dark:text-amber-400">
            <ShieldAlert className="h-5 w-5" aria-hidden="true" />
          </div>
          <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
            {ENVIRONMENT_LABELS[environment]} access is restricted
          </h2>
          <p className="mt-1.5 text-sm text-slate-600 dark:text-slate-400 max-w-md mx-auto">
            {forbiddenError}
          </p>
          <p className="mt-2 text-xs text-slate-500 dark:text-slate-400">
            Role: {ROLE_LABELS[project.role]} · Permitted environments:{' '}
            {allowedReadEnvs.map((e) => ENVIRONMENT_LABELS[e]).join(', ') || 'None'}
          </p>
          {allowedReadEnvs.length > 0 && (
            <div className="mt-5">
              <button
                type="button"
                onClick={() => onChangeEnvironment(allowedReadEnvs[0])}
                className="inline-flex items-center gap-1.5 px-4 py-2 rounded-md text-xs font-medium bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 hover:bg-slate-800 dark:hover:bg-white transition-colors"
              >
                Open {ENVIRONMENT_LABELS[allowedReadEnvs[0]]}
              </button>
            </div>
          )}
        </div>
      ) : displayMode === 'raw' ? (
        <RawEnvEditor
          key={`${project.id}:${environment}:${secrets.map((s) => `${s.id}:${s.version}`).join(',')}`}
          projectSlug={project.slug}
          environment={environment}
          secrets={secrets}
          canWrite={canWrite}
          onApplyBatch={(entries) => onBulkImport(entries, environment)}
          onSwitchToTable={() => setDisplayMode('table')}
        />
      ) : (
        <>
          {/* Filter + Group Chips + Bulk Actions */}
          {selectedSecrets.length > 0 ? (
            <div
              className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2.5 px-3.5 py-2.5 rounded-xl border border-teal-700/30 dark:border-teal-400/30 bg-teal-700/[0.06] dark:bg-teal-400/[0.08]"
              role="region"
              aria-label="Bulk secret actions"
            >
              <div className="flex items-center gap-3 text-xs">
                <span className="font-semibold text-teal-900 dark:text-teal-200 tabular-nums">
                  {selectedSecrets.length} selected
                </span>
                <button
                  type="button"
                  onClick={() => setSelectedIds(new Set())}
                  className="text-slate-600 dark:text-slate-300 hover:underline"
                >
                  Clear
                </button>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={handleBulkCopySelected}
                  className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md text-xs font-medium bg-white dark:bg-[#11161D] border border-slate-200 dark:border-slate-700 text-slate-800 dark:text-slate-100 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors"
                >
                  <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                  Copy as .env
                </button>

                {writableOtherEnvs.length > 0 && (
                  <div className="inline-flex items-center gap-1.5">
                    <label htmlFor="bulk-promote-target" className="sr-only">
                      Promote destination environment
                    </label>
                    <select
                      id="bulk-promote-target"
                      value={promoteTarget}
                      onChange={(e) => setPromoteTarget(e.target.value as Environment)}
                      className="px-2 py-1.5 rounded-md text-xs border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#11161D] text-slate-800 dark:text-slate-100"
                    >
                      {writableOtherEnvs.map((env) => (
                        <option key={env} value={env}>
                          {ENVIRONMENT_LABELS[env]}
                        </option>
                      ))}
                    </select>
                    <button
                      type="button"
                      disabled={bulkBusy}
                      onClick={handleBulkPromoteSelected}
                      className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-md text-xs font-medium bg-teal-700 text-white hover:bg-teal-800 disabled:opacity-50 transition-colors whitespace-nowrap"
                    >
                      Promote
                      <ArrowRight className="h-3 w-3" aria-hidden="true" />
                    </button>
                  </div>
                )}

                {canWrite && (
                  <button
                    type="button"
                    disabled={bulkBusy}
                    onClick={() => setConfirmBulkDelete(true)}
                    className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-md text-xs font-medium text-red-700 dark:text-red-400 bg-white dark:bg-[#11161D] border border-red-200 dark:border-red-900/60 hover:bg-red-50 dark:hover:bg-red-950/40 transition-colors"
                  >
                    <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                    Delete
                  </button>
                )}
              </div>
            </div>
          ) : (
            <div className="space-y-2.5">
              <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                <div className="relative flex-1 max-w-md">
                  <Search
                    className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-slate-400"
                    aria-hidden="true"
                  />
                  <input
                    type="search"
                    data-global-search="true"
                    value={search}
                    onChange={(e) => setSearch(e.target.value)}
                    aria-label="Filter environment variables"
                    placeholder="Filter by key, note, or author... (Press /)"
                    className="w-full pl-9 pr-3 py-2 text-sm rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#11161D] text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-teal-700/30 focus:border-teal-700 dark:focus:border-teal-400"
                  />
                </div>

                <div className="flex flex-wrap items-center justify-between sm:justify-end gap-x-3 gap-y-1 text-xs text-slate-500 dark:text-slate-400">
                  <span className="tabular-nums whitespace-nowrap">
                    {filteredSecrets.length} of {secrets.length} keys
                  </span>
                  <button
                    type="button"
                    onClick={() => setShowAllValues((v) => !v)}
                    className="inline-flex items-center gap-1 font-medium text-slate-700 dark:text-slate-300 hover:text-teal-700 dark:hover:text-teal-400 transition-colors whitespace-nowrap shrink-0"
                  >
                    {showAllValues ? (
                      <>
                        <EyeOff className="h-3.5 w-3.5" aria-hidden="true" />
                        Mask all
                      </>
                    ) : (
                      <>
                        <Eye className="h-3.5 w-3.5" aria-hidden="true" />
                        Reveal all
                      </>
                    )}
                  </button>
                </div>
              </div>

              {groups.length > 1 && (
                <div className="flex items-center gap-1.5 overflow-x-auto pb-0.5 thin-scrollbar">
                  <button
                    type="button"
                    onClick={() => setSelectedGroup('ALL')}
                    className={`px-2.5 py-1 rounded-full text-[11px] font-medium transition-colors whitespace-nowrap shrink-0 ${
                      selectedGroup === 'ALL'
                        ? 'bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900'
                        : 'bg-slate-100 dark:bg-slate-800/80 text-slate-600 dark:text-slate-300 hover:bg-slate-200/70 dark:hover:bg-slate-700/70'
                    }`}
                  >
                    All ({secrets.length})
                  </button>
                  {groups.map(([grp, count]) => (
                    <button
                      key={grp}
                      type="button"
                      onClick={() => setSelectedGroup(grp)}
                      className={`px-2.5 py-1 rounded-full text-[11px] font-mono transition-colors whitespace-nowrap shrink-0 ${
                        selectedGroup === grp
                          ? 'bg-teal-700 text-white'
                          : 'bg-slate-100 dark:bg-slate-800/80 text-slate-600 dark:text-slate-300 hover:bg-slate-200/70 dark:hover:bg-slate-700/70'
                      }`}
                    >
                      {grp} ({count})
                    </button>
                  ))}
                </div>
              )}
            </div>
          )}

          {/* Secrets Table (Desktop) + Stacked List (Mobile) */}
          <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#11161D] overflow-hidden">
            {loading ? (
              <div className="divide-y divide-slate-100 dark:divide-slate-800/80" aria-busy="true">
                {[0, 1, 2, 3, 4].map((idx) => (
                  <div key={idx} className="flex items-center gap-4 px-4 h-12 animate-pulse">
                    <div className="h-3.5 w-44 rounded bg-slate-200 dark:bg-slate-800" />
                    <div className="h-3.5 flex-1 max-w-sm rounded bg-slate-100 dark:bg-slate-800/60" />
                    <div className="h-3.5 w-20 rounded bg-slate-100 dark:bg-slate-800/60" />
                  </div>
                ))}
              </div>
            ) : filteredSecrets.length === 0 ? (
              <div className="py-12 px-6 text-center">
                <p className="text-sm font-medium text-slate-900 dark:text-slate-100">
                  {secrets.length === 0
                    ? `No secrets stored in ${ENVIRONMENT_LABELS[environment]} yet`
                    : 'No variables match your current filters'}
                </p>
                <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                  {secrets.length === 0
                    ? 'Every value you add is encrypted in your browser with AES-256-GCM before leaving your device.'
                    : 'Try clearing the search query, prefix chip, or findings filter.'}
                </p>
                {secrets.length === 0 && canWrite && (
                  <div className="mt-4 flex flex-wrap items-center justify-center gap-2.5">
                    <button
                      type="button"
                      onClick={openAddModal}
                      className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-md text-xs font-medium bg-teal-700 text-white hover:bg-teal-800 transition-colors"
                    >
                      <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                      Add First Secret
                    </button>
                    <button
                      type="button"
                      onClick={() => setImportOpen(true)}
                      className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-md text-xs font-medium border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors"
                    >
                      <Upload className="h-3.5 w-3.5" aria-hidden="true" />
                      Import .env
                    </button>
                  </div>
                )}
              </div>
            ) : (
              <>
                {/* Mobile Stacked List */}
                <div className="sm:hidden divide-y divide-slate-100 dark:divide-slate-800/80">
                  {filteredSecrets.map((secret) => {
                    const isRevealed = showAllValues || revealedIds.has(secret.id);
                    const isChecked = selectedIds.has(secret.id);
                    const secIssues = hygiene.bySecretId.get(secret.id);
                    return (
                      <div
                        key={secret.id}
                        className={`p-4 space-y-2.5 transition-colors ${
                          isChecked ? 'bg-teal-700/[0.04] dark:bg-teal-400/[0.06]' : ''
                        }`}
                      >
                        <div className="flex items-start justify-between gap-2">
                          <div className="flex items-start gap-2.5 min-w-0">
                            <input
                              type="checkbox"
                              checked={isChecked}
                              onChange={() => toggleSelect(secret.id)}
                              aria-label={`Select ${secret.keyName}`}
                              className="mt-0.5 rounded border-slate-300 dark:border-slate-600 text-teal-700 focus:ring-teal-700/30"
                            />
                            <div className="min-w-0">
                              <div className="flex flex-wrap items-center gap-1.5">
                                <span className="font-mono text-[13px] font-medium text-slate-900 dark:text-slate-100 truncate">
                                  {secret.keyName}
                                </span>
                                {renderIssueBadge(secIssues)}
                              </div>
                              {secret.note && (
                                <div className="mt-0.5 text-xs text-slate-500 dark:text-slate-400 line-clamp-1">
                                  {secret.note}
                                </div>
                              )}
                            </div>
                          </div>
                          <span className="font-mono text-[11px] tabular-nums text-slate-400 dark:text-slate-500 shrink-0">
                            v{secret.version} · {formatRelativeTime(secret.updatedAt)}
                          </span>
                        </div>

                        <div className="rounded bg-slate-50 dark:bg-[#0B0F14] px-2.5 py-1.5">
                          {inspectCiphertext ? (
                            <div className="font-mono text-[11px] text-slate-600 dark:text-slate-300 truncate">
                              ct: {secret.ciphertext}
                            </div>
                          ) : (
                            <code
                              className={`block font-mono text-xs ${
                                isRevealed
                                  ? 'text-slate-800 dark:text-slate-200 break-all'
                                  : 'text-slate-400 dark:text-slate-500 tracking-wider truncate select-none'
                              }`}
                            >
                              {isRevealed ? secret.value : maskSecretValue(secret.value)}
                            </code>
                          )}
                        </div>

                        <div className="flex items-center justify-between pt-0.5">
                          <span className="text-[11px] text-slate-500 dark:text-slate-400">
                            {secret.updatedByName}
                          </span>
                          <div className="flex items-center gap-0.5">
                            {!inspectCiphertext && (
                              <button
                                type="button"
                                onClick={() => toggleReveal(secret.id)}
                                aria-label={`${isRevealed ? 'Mask' : 'Reveal'} ${secret.keyName}`}
                                className="p-2 rounded-md text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800"
                              >
                                {isRevealed ? (
                                  <EyeOff className="h-4 w-4" aria-hidden="true" />
                                ) : (
                                  <Eye className="h-4 w-4" aria-hidden="true" />
                                )}
                              </button>
                            )}
                            <button
                              type="button"
                              onClick={() => handleCopyValue(secret)}
                              aria-label={`Copy ${secret.keyName}`}
                              className="p-2 rounded-md text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800"
                            >
                              {copiedId === secret.id ? (
                                <Check
                                  className="h-4 w-4 text-teal-600 dark:text-teal-400"
                                  aria-hidden="true"
                                />
                              ) : (
                                <Copy className="h-4 w-4" aria-hidden="true" />
                              )}
                            </button>
                            <button
                              type="button"
                              onClick={() => openHistory(secret)}
                              aria-label={`Version history for ${secret.keyName}`}
                              className="p-2 rounded-md text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800"
                            >
                              <History className="h-4 w-4" aria-hidden="true" />
                            </button>
                            {canWrite && (
                              <>
                                <button
                                  type="button"
                                  onClick={() => openEditModal(secret)}
                                  aria-label={`Edit ${secret.keyName}`}
                                  className="p-2 rounded-md text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800"
                                >
                                  <Pencil className="h-4 w-4" aria-hidden="true" />
                                </button>
                                <button
                                  type="button"
                                  onClick={() => setConfirmDelete(secret)}
                                  aria-label={`Delete ${secret.keyName}`}
                                  className="p-2 rounded-md text-slate-500 hover:text-red-600 dark:hover:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/40"
                                >
                                  <Trash2 className="h-4 w-4" aria-hidden="true" />
                                </button>
                              </>
                            )}
                          </div>
                        </div>
                      </div>
                    );
                  })}
                </div>

                {/* Desktop Data Table */}
                <div className="hidden sm:block overflow-x-auto">
                  <table className="w-full text-left border-collapse">
                    <thead>
                      <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50/80 dark:bg-slate-900/50 text-xs font-medium text-slate-500 dark:text-slate-400">
                        <th className="py-2.5 pl-4 pr-2 w-9">
                          <input
                            type="checkbox"
                            checked={allFilteredSelected}
                            onChange={toggleSelectAll}
                            aria-label="Select all visible secrets"
                            className="rounded border-slate-300 dark:border-slate-600 text-teal-700 focus:ring-teal-700/30"
                          />
                        </th>
                        <th className="py-2.5 px-3 font-medium">
                          <button
                            type="button"
                            onClick={() => handleSort('key')}
                            className="inline-flex items-center gap-1 hover:text-slate-900 dark:hover:text-slate-200"
                          >
                            Key
                            <ArrowDownUp className="h-3 w-3 opacity-60" aria-hidden="true" />
                          </button>
                        </th>
                        <th className="py-2.5 px-3 font-medium">
                          {inspectCiphertext ? 'Stored Ciphertext (SQLite)' : 'Decrypted Value'}
                        </th>
                        <th className="py-2.5 px-3 font-medium hidden md:table-cell">
                          <button
                            type="button"
                            onClick={() => handleSort('updated')}
                            className="inline-flex items-center gap-1 hover:text-slate-900 dark:hover:text-slate-200"
                          >
                            Updated
                            <ArrowDownUp className="h-3 w-3 opacity-60" aria-hidden="true" />
                          </button>
                        </th>
                        <th className="py-2.5 pl-3 pr-4 font-medium text-right">Actions</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80 text-sm">
                      {filteredSecrets.map((secret) => {
                        const isRevealed = showAllValues || revealedIds.has(secret.id);
                        const isChecked = selectedIds.has(secret.id);
                        const secIssues = hygiene.bySecretId.get(secret.id);
                        return (
                          <tr
                            key={secret.id}
                            className={`group transition-colors ${
                              isChecked
                                ? 'bg-teal-700/[0.04] dark:bg-teal-400/[0.06]'
                                : 'hover:bg-slate-50/80 dark:hover:bg-slate-800/30'
                            }`}
                          >
                            <td className="py-2.5 pl-4 pr-2 align-top">
                              <input
                                type="checkbox"
                                checked={isChecked}
                                onChange={() => toggleSelect(secret.id)}
                                aria-label={`Select ${secret.keyName}`}
                                className="mt-0.5 rounded border-slate-300 dark:border-slate-600 text-teal-700 focus:ring-teal-700/30"
                              />
                            </td>

                            <td className="py-2.5 px-3 align-top">
                              <div className="flex flex-wrap items-center gap-1.5">
                                <span className="font-mono text-[13px] font-medium text-slate-900 dark:text-slate-100">
                                  {secret.keyName}
                                </span>
                                {renderIssueBadge(secIssues)}
                              </div>
                              {secret.note && (
                                <div className="mt-0.5 text-xs text-slate-500 dark:text-slate-400 line-clamp-1 max-w-xs">
                                  {secret.note}
                                </div>
                              )}
                            </td>

                            <td className="py-2.5 px-3 align-top max-w-md">
                              {inspectCiphertext ? (
                                <div className="font-mono text-[11px] leading-relaxed text-slate-600 dark:text-slate-300 space-y-0.5">
                                  <div className="truncate max-w-md" title={secret.ciphertext}>
                                    <span className="text-slate-400 dark:text-slate-500">ct: </span>
                                    {secret.ciphertext}
                                  </div>
                                  <div className="truncate max-w-md" title={secret.iv}>
                                    <span className="text-slate-400 dark:text-slate-500">iv: </span>
                                    {secret.iv}
                                  </div>
                                </div>
                              ) : (
                                <div className="flex items-center gap-2">
                                  <code
                                    className={`font-mono text-[12.5px] break-all ${
                                      isRevealed
                                        ? 'text-slate-800 dark:text-slate-200'
                                        : 'text-slate-400 dark:text-slate-500 tracking-wider select-none'
                                    }`}
                                  >
                                    {isRevealed ? secret.value : maskSecretValue(secret.value)}
                                  </code>
                                </div>
                              )}
                            </td>

                            <td className="py-2.5 px-3 align-top hidden md:table-cell whitespace-nowrap">
                              <div className="text-xs text-slate-600 dark:text-slate-300">
                                <span className="font-mono tabular-nums text-slate-500 dark:text-slate-400">
                                  v{secret.version}
                                </span>
                                <span
                                  className="mx-1.5 text-slate-300 dark:text-slate-600"
                                  aria-hidden="true"
                                >
                                  ·
                                </span>
                                <span>{secret.updatedByName}</span>
                              </div>
                              <div className="mt-0.5 text-[11px] text-slate-400 dark:text-slate-500 tabular-nums">
                                {formatRelativeTime(secret.updatedAt)}
                              </div>
                            </td>

                            <td className="py-2.5 pl-3 pr-4 align-top text-right whitespace-nowrap">
                              <div className="inline-flex items-center justify-end gap-1">
                                {!inspectCiphertext && (
                                  <button
                                    type="button"
                                    onClick={() => toggleReveal(secret.id)}
                                    aria-label={`${isRevealed ? 'Mask' : 'Reveal'} ${secret.keyName}`}
                                    title={isRevealed ? 'Mask value' : 'Reveal for 30s'}
                                    className="p-1.5 rounded-md text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
                                  >
                                    {isRevealed ? (
                                      <EyeOff className="h-3.5 w-3.5" aria-hidden="true" />
                                    ) : (
                                      <Eye className="h-3.5 w-3.5" aria-hidden="true" />
                                    )}
                                  </button>
                                )}

                                <button
                                  type="button"
                                  onClick={() => handleCopyValue(secret)}
                                  aria-label={`Copy ${secret.keyName}`}
                                  className="p-1.5 rounded-md text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
                                >
                                  {copiedId === secret.id ? (
                                    <Check
                                      className="h-3.5 w-3.5 text-teal-600 dark:text-teal-400"
                                      aria-hidden="true"
                                    />
                                  ) : (
                                    <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                                  )}
                                </button>

                                <button
                                  type="button"
                                  onClick={() => openHistory(secret)}
                                  aria-label={`Version history for ${secret.keyName}`}
                                  className="p-1.5 rounded-md text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
                                >
                                  <History className="h-3.5 w-3.5" aria-hidden="true" />
                                </button>

                                {canWrite && (
                                  <>
                                    <button
                                      type="button"
                                      onClick={() => openEditModal(secret)}
                                      aria-label={`Edit ${secret.keyName}`}
                                      className="p-1.5 rounded-md text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
                                    >
                                      <Pencil className="h-3.5 w-3.5" aria-hidden="true" />
                                    </button>

                                    <button
                                      type="button"
                                      onClick={() => setConfirmDelete(secret)}
                                      aria-label={`Delete ${secret.keyName}`}
                                      className="p-1.5 rounded-md text-slate-500 hover:text-red-600 dark:hover:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/40 transition-colors"
                                    >
                                      <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                                    </button>
                                  </>
                                )}
                              </div>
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

      {/* Add / Edit Secret Modal */}
      <Modal
        open={editorOpen}
        onClose={() => setEditorOpen(false)}
        closeDisabled={saving}
        ariaLabelledBy="secret-editor-title"
        title={editingSecret ? `Edit ${editingSecret.keyName}` : 'Add Encrypted Secret'}
        subtitle={`${project.name} · ${ENVIRONMENT_LABELS[environment]} · Encrypted locally with AES-256-GCM`}
        maxWidthClass="max-w-lg"
      >
        <form onSubmit={handleSubmitSecret} className="p-5 space-y-4">
          <div>
            <label
              htmlFor="secret-key-input"
              className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5"
            >
              Variable Key
            </label>
            <input
              id="secret-key-input"
              type="text"
              autoFocus={!editingSecret}
              value={formKey}
              onChange={(e) => setFormKey(e.target.value)}
              placeholder="DATABASE_URL"
              autoComplete="off"
              className="w-full px-3 py-2 text-sm font-mono rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#0B0F14] text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-teal-700/30 focus:border-teal-700"
            />
            {keyValidation && !keyValidation.valid && (
              <div className="mt-1.5 flex items-center justify-between gap-2 text-xs text-amber-700 dark:text-amber-400">
                <span>{keyValidation.error}</span>
                {keyValidation.suggestion && (
                  <button
                    type="button"
                    onClick={() => setFormKey(keyValidation.suggestion!)}
                    className="font-mono underline hover:text-amber-900 dark:hover:text-amber-200 shrink-0"
                  >
                    Use {keyValidation.suggestion}
                  </button>
                )}
              </div>
            )}
          </div>

          <div>
            <div className="flex items-center justify-between gap-2 mb-1.5">
              <label
                htmlFor="secret-value-input"
                className="block text-xs font-medium text-slate-700 dark:text-slate-300"
              >
                Secret Value
              </label>
              {entropyStrength && (
                <span className={`font-mono text-[11px] tabular-nums font-medium ${entropyStrength.textClass}`}>
                  {entropyStrength.label} · ~{entropyBits} bits
                </span>
              )}
            </div>
            <textarea
              id="secret-value-input"
              rows={3}
              value={formValue}
              onChange={(e) => setFormValue(e.target.value)}
              placeholder="Enter secret value or generate a cryptographic key below..."
              className="w-full px-3 py-2 text-sm font-mono rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#0B0F14] text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-teal-700/30 focus:border-teal-700"
            />
            {entropyStrength && (
              <div className="mt-1.5 h-1 w-full rounded-full bg-slate-100 dark:bg-slate-800 overflow-hidden">
                <div
                  className={`h-full transition-all ${entropyStrength.barClass}`}
                  style={{ width: `${entropyStrength.percent}%` }}
                />
              </div>
            )}
            <div className="mt-2.5 flex flex-wrap items-center gap-1.5">
              <span className="inline-flex items-center gap-1 text-[11px] text-slate-500 dark:text-slate-400 mr-1">
                <Shuffle className="h-3 w-3" aria-hidden="true" />
                Generate:
              </span>
              <select
                aria-label="Generated byte strength"
                value={genBytes}
                onChange={(e) => setGenBytes(Number(e.target.value))}
                className="px-1.5 py-1 rounded text-[11px] border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#0B0F14] text-slate-600 dark:text-slate-300"
              >
                <option value={16}>128-bit</option>
                <option value={32}>256-bit</option>
                <option value={48}>384-bit</option>
              </select>
              {(
                [
                  ['hex32', 'Hex'],
                  ['base64url', 'URL Token'],
                  ['webhook', 'Webhook'],
                  ['api_key', 'API Key'],
                  ['uuid', 'UUID v4'],
                ] as const
              ).map(([preset, label]) => (
                <button
                  key={preset}
                  type="button"
                  onClick={() => handleGenerateValue(preset)}
                  className="px-2 py-1 rounded text-[11px] font-medium border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap"
                >
                  {label}
                </button>
              ))}
            </div>
          </div>

          <div>
            <label
              htmlFor="secret-note-input"
              className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5"
            >
              Encrypted Note (optional)
            </label>
            <input
              id="secret-note-input"
              type="text"
              value={formNote}
              onChange={(e) => setFormNote(e.target.value)}
              placeholder="Where this key is rotated or used..."
              className="w-full px-3 py-2 text-sm rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#0B0F14] text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-teal-700/30 focus:border-teal-700"
            />
          </div>

          {formError && (
            <p className="text-xs text-red-600 dark:text-red-400" role="alert">
              {formError}
            </p>
          )}

          <div className="flex items-center justify-end gap-2 pt-2 border-t border-slate-100 dark:border-slate-800">
            <button
              type="button"
              disabled={saving}
              onClick={() => setEditorOpen(false)}
              className="px-3.5 py-2 rounded-md text-xs font-medium text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={saving}
              className="px-4 py-2 rounded-md text-xs font-medium bg-teal-700 text-white hover:bg-teal-800 disabled:opacity-50 transition-colors"
            >
              {saving ? 'Encrypting & Saving...' : 'Encrypt & Save'}
            </button>
          </div>
        </form>
      </Modal>

      {/* Bulk .env Import Modal */}
      <Modal
        open={importOpen}
        onClose={() => setImportOpen(false)}
        closeDisabled={importing}
        ariaLabelledBy="bulk-import-title"
        title={`Import .env into ${ENVIRONMENT_LABELS[environment]}`}
        subtitle="Drop a local .env file or paste below. Parsed and encrypted strictly in your browser."
        maxWidthClass="max-w-xl"
      >
        <form onSubmit={handleBulkImportSubmit} className="p-5 space-y-4">
          <div
            onDragOver={(e) => {
              e.preventDefault();
              setDragActive(true);
            }}
            onDragLeave={() => setDragActive(false)}
            onDrop={(e) => {
              e.preventDefault();
              setDragActive(false);
              loadDotEnvFile(e.dataTransfer.files?.[0]);
            }}
            className={`flex items-center justify-between gap-3 px-4 py-3 rounded-md border border-dashed transition-colors ${
              dragActive
                ? 'border-teal-700 bg-teal-700/10 dark:border-teal-400 dark:bg-teal-400/10'
                : 'border-slate-300 dark:border-slate-700 bg-slate-50/70 dark:bg-slate-900/40'
            }`}
          >
            <div className="flex items-center gap-2.5 text-xs text-slate-600 dark:text-slate-300">
              <FileUp className="h-4 w-4 text-slate-400 shrink-0" aria-hidden="true" />
              <span>Drop a .env or .env.local file here</span>
            </div>
            <input
              ref={fileInputRef}
              type="file"
              accept=".env,.txt,text/plain"
              className="hidden"
              onChange={(e) => loadDotEnvFile(e.target.files?.[0])}
            />
            <button
              type="button"
              onClick={() => fileInputRef.current?.click()}
              className="px-2.5 py-1 rounded text-xs font-medium border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#11161D] text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap"
            >
              Choose file
            </button>
          </div>

          <div>
            <label
              htmlFor="dotenv-paste-input"
              className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5"
            >
              Or paste .env contents
            </label>
            <textarea
              id="dotenv-paste-input"
              rows={7}
              value={rawDotEnv}
              onChange={(e) => setRawDotEnv(e.target.value)}
              placeholder={
                '# Comments above keys become encrypted notes\nSTRIPE_WEBHOOK_ENDPOINT=https://api.example/hooks\nQUEUE_CONCURRENCY=16'
              }
              className="w-full px-3 py-2 text-xs font-mono leading-relaxed rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#0B0F14] text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-teal-700/30 focus:border-teal-700"
            />
          </div>

          {rawDotEnv.trim() && (
            <div className="text-xs text-slate-600 dark:text-slate-400 space-y-1">
              <div className="flex flex-wrap items-center gap-2 tabular-nums">
                <span className="font-medium text-emerald-700 dark:text-emerald-400">
                  {importDiffStats.added} new
                </span>
                <span aria-hidden="true">·</span>
                <span className="font-medium text-amber-700 dark:text-amber-400">
                  {importDiffStats.updated} updated
                </span>
                <span aria-hidden="true">·</span>
                <span>{importDiffStats.unchanged} unchanged</span>
                {parsedPreview.errors.length > 0 && (
                  <>
                    <span aria-hidden="true">·</span>
                    <span className="text-red-600 dark:text-red-400">
                      {parsedPreview.errors.length} warning
                      {parsedPreview.errors.length === 1 ? '' : 's'}
                    </span>
                  </>
                )}
              </div>
              {parsedPreview.errors.slice(0, 3).map((err) => (
                <div key={err.line} className="text-amber-700 dark:text-amber-400">
                  {err.message}
                </div>
              ))}
            </div>
          )}

          {importError && (
            <p className="text-xs text-red-600 dark:text-red-400" role="alert">
              {importError}
            </p>
          )}

          <div className="flex items-center justify-end gap-2 pt-2 border-t border-slate-100 dark:border-slate-800">
            <button
              type="button"
              disabled={importing}
              onClick={() => setImportOpen(false)}
              className="px-3.5 py-2 rounded-md text-xs font-medium text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={importing || parsedPreview.entries.length === 0}
              className="px-4 py-2 rounded-md text-xs font-medium bg-teal-700 text-white hover:bg-teal-800 disabled:opacity-50 transition-colors"
            >
              {importing
                ? 'Encrypting Batch...'
                : `Encrypt & Import (${parsedPreview.entries.length})`}
            </button>
          </div>
        </form>
      </Modal>

      {/* Version History & Ciphertext Modal */}
      <Modal
        open={Boolean(historySecret)}
        onClose={() => setHistorySecret(null)}
        ariaLabelledBy="history-modal-title"
        title={<span className="font-mono">{historySecret?.keyName}</span>}
        subtitle={`Version history & AES-256-GCM ciphertext audit · ${ENVIRONMENT_LABELS[environment]}`}
        maxWidthClass="max-w-xl"
      >
        <div className="p-5 space-y-4">
          {loadingVersions ? (
            <p className="text-xs text-slate-500">Decrypting version history...</p>
          ) : (
            versions.map((ver, idx) => (
              <div
                key={ver.id}
                className="pb-4 border-b last:border-b-0 border-slate-100 dark:border-slate-800 space-y-2"
              >
                <div className="flex items-center justify-between gap-2">
                  <div className="text-xs text-slate-600 dark:text-slate-300">
                    <span className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                      v{ver.version}
                    </span>
                    {idx === 0 && (
                      <span className="ml-2 text-teal-700 dark:text-teal-400 font-medium">
                        Current
                      </span>
                    )}
                    <span className="mx-1.5 text-slate-300 dark:text-slate-600" aria-hidden="true">
                      ·
                    </span>
                    <span>{ver.updatedByName}</span>
                    <span className="mx-1.5 text-slate-300 dark:text-slate-600" aria-hidden="true">
                      ·
                    </span>
                    <span className="tabular-nums text-slate-500 dark:text-slate-400">
                      {formatExactTimestamp(ver.createdAt)}
                    </span>
                  </div>

                  {idx > 0 && canWrite && historySecret && (
                    <button
                      type="button"
                      onClick={() => handleRestoreVersion(historySecret, ver)}
                      className="inline-flex items-center gap-1 text-xs font-medium text-teal-700 dark:text-teal-400 hover:underline"
                    >
                      <RotateCcw className="h-3 w-3" aria-hidden="true" />
                      Restore
                    </button>
                  )}
                </div>

                <div className="font-mono text-xs bg-slate-50 dark:bg-[#0B0F14] border border-slate-200/80 dark:border-slate-800 rounded-md p-2.5 text-slate-800 dark:text-slate-200 break-all">
                  {ver.decryptedValue}
                </div>
                <div className="font-mono text-[11px] text-slate-400 dark:text-slate-500 truncate">
                  IV: {ver.iv} · Ciphertext: {ver.ciphertext}
                </div>
              </div>
            ))
          )}
        </div>
      </Modal>

      {/* Single Delete Confirmation Modal */}
      <Modal
        open={Boolean(confirmDelete)}
        onClose={() => setConfirmDelete(null)}
        ariaLabelledBy="delete-secret-title"
        title={
          <>
            Delete <span className="font-mono">{confirmDelete?.keyName}</span>?
          </>
        }
        subtitle={`This permanently removes the encrypted record from ${ENVIRONMENT_LABELS[environment]} and cannot be undone.`}
        maxWidthClass="max-w-md"
      >
        <div className="p-5 flex items-center justify-end gap-2">
          <button
            type="button"
            onClick={() => setConfirmDelete(null)}
            className="px-3.5 py-2 rounded-md text-xs font-medium text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
          >
            Cancel
          </button>
          <button
            type="button"
            onClick={async () => {
              if (!confirmDelete) return;
              const target = confirmDelete;
              setConfirmDelete(null);
              await onDeleteSecret(target);
            }}
            className="px-4 py-2 rounded-md text-xs font-medium bg-red-600 text-white hover:bg-red-700 transition-colors"
          >
            Delete Secret
          </button>
        </div>
      </Modal>

      {/* Bulk Delete Confirmation Modal */}
      <Modal
        open={confirmBulkDelete}
        onClose={() => setConfirmBulkDelete(false)}
        ariaLabelledBy="bulk-delete-title"
        title={`Delete ${selectedSecrets.length} selected secrets?`}
        subtitle={`Permanently removes these ${selectedSecrets.length} encrypted records from ${ENVIRONMENT_LABELS[environment]} in one atomic transaction.`}
        maxWidthClass="max-w-md"
      >
        <div className="p-5 flex items-center justify-end gap-2">
          <button
            type="button"
            onClick={() => setConfirmBulkDelete(false)}
            className="px-3.5 py-2 rounded-md text-xs font-medium text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
          >
            Cancel
          </button>
          <button
            type="button"
            onClick={async () => {
              const targets = [...selectedSecrets];
              setConfirmBulkDelete(false);
              setBulkBusy(true);
              try {
                await onBulkDeleteSecrets(targets);
                setSelectedIds(new Set());
              } finally {
                setBulkBusy(false);
              }
            }}
            className="px-4 py-2 rounded-md text-xs font-medium bg-red-600 text-white hover:bg-red-700 transition-colors"
          >
            Delete {selectedSecrets.length} Secrets
          </button>
        </div>
      </Modal>
    </div>
  );
}
