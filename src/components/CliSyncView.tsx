import { useEffect, useMemo, useState } from 'react';
import {
  Check,
  Copy,
  Download,
  KeyRound,
  Play,
  Plus,
  Terminal,
  Trash2,
  UploadCloud,
} from 'lucide-react';
import type {
  CliTokenRecord,
  CliTokenScope,
  Environment,
  ProjectSummary,
} from '../types/vault';
import {
  canManageCliTokens,
  canReadEnvironment,
  ENVIRONMENT_LABELS,
  ENVIRONMENTS,
} from '../lib/rbac';
import {
  computeValueFingerprint,
  decryptText,
  encryptText,
  exportKeyBase64,
} from '../lib/crypto';
import { serializeDotEnv, validateEnvKey } from '../lib/envParser';
import { formatRelativeTime } from '../lib/format';
import { api } from '../lib/api';
import { Modal } from './Modal';

interface CliSyncViewProps {
  project: ProjectSummary;
  projectDek: CryptoKey | null;
  tokens: CliTokenRecord[];
  loading: boolean;
  onCreateToken: (payload: {
    name: string;
    environment: Environment;
    scope: CliTokenScope;
    expiresInDays: number;
  }) => Promise<{ rawToken: string; token: CliTokenRecord }>;
  onRevokeToken: (tokenId: string) => Promise<void>;
  onAfterSync: () => Promise<void>;
  onNotify: (message: string) => void;
}

type SnippetTab = 'run' | 'shell' | 'github' | 'docker' | 'node';
type TokenFilter = 'all' | 'active' | 'revoked';

export function CliSyncView({
  project,
  projectDek,
  tokens,
  loading,
  onCreateToken,
  onRevokeToken,
  onAfterSync,
  onNotify,
}: CliSyncViewProps) {
  const readableEnvs = ENVIRONMENTS.filter((e) =>
    canReadEnvironment(project.role, project.envScopes, e)
  );
  const writableEnvs = ENVIRONMENTS.filter((e) =>
    canManageCliTokens(project.role, project.envScopes, e)
  );

  const [selectedEnv, setSelectedEnv] = useState<Environment>(readableEnvs[0] ?? 'development');
  const [snippetTab, setSnippetTab] = useState<SnippetTab>('run');
  const [tokenFilter, setTokenFilter] = useState<TokenFilter>('all');
  const [exportedDekB64, setExportedDekB64] = useState<string>('');
  const [freshToken, setFreshToken] = useState<{
    rawToken: string;
    environment: Environment;
    name: string;
    scope: CliTokenScope;
  } | null>(null);
  const [copiedCmd, setCopiedCmd] = useState(false);

  // Create Token Modal
  const [modalOpen, setModalOpen] = useState(false);
  const [tokName, setTokName] = useState('');
  const [tokEnv, setTokEnv] = useState<Environment>(writableEnvs[0] ?? 'development');
  const [tokScope, setTokScope] = useState<CliTokenScope>('read');
  const [tokTtl, setTokTtl] = useState(30);
  const [tokError, setTokError] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);

  // Live Pull & Push Output
  const [pullRunning, setPullRunning] = useState(false);
  const [pullError, setPullError] = useState<string | null>(null);
  const [pullResult, setPullResult] = useState<{
    rawJson: string;
    decryptedEnv: string;
    count: number;
    pulledAt: string;
  } | null>(null);

  const [pushKey, setPushKey] = useState('');
  const [pushValue, setPushValue] = useState('');
  const [pushBusy, setPushBusy] = useState(false);

  useEffect(() => {
    let active = true;
    if (projectDek) {
      exportKeyBase64(projectDek)
        .then((b64) => {
          if (active) setExportedDekB64(b64);
        })
        .catch(() => {});
    } else {
      setExportedDekB64('');
    }
    return () => {
      active = false;
    };
  }, [projectDek]);

  useEffect(() => {
    setFreshToken(null);
    setPullResult(null);
    setPullError(null);
  }, [project.id]);

  const effectiveEnv = readableEnvs.includes(selectedEnv)
    ? selectedEnv
    : readableEnvs[0] ?? 'development';

  const filteredTokens = useMemo(() => {
    return tokens.filter((t) => {
      if (tokenFilter === 'active') return !t.revokedAt;
      if (tokenFilter === 'revoked') return Boolean(t.revokedAt);
      return true;
    });
  }, [tokens, tokenFilter]);

  const origin = typeof window !== 'undefined' ? window.location.origin : 'http://localhost:3000';
  const displayToken =
    freshToken && freshToken.environment === effectiveEnv
      ? freshToken.rawToken
      : 'vlt_tok_<create_or_paste_token>';
  const displayDek = exportedDekB64 ? `${exportedDekB64.slice(0, 14)}...` : '<local_project_dek>';

  function buildSnippet(masked: boolean): string {
    const keyVal = masked ? displayDek : exportedDekB64 || '<local_project_dek>';
    if (snippetTab === 'run') {
      return `# Inject decrypted secrets directly in memory (never writes .env to disk)
curl -sSL "${origin}/api/v1/cli/script" -o vaultenv-sync.mjs
VAULTENV_URL="${origin}" \\
VAULTENV_TOKEN="${displayToken}" \\
VAULTENV_KEY="${keyVal}" \\
node vaultenv-sync.mjs --run -- npm start`;
    }
    if (snippetTab === 'github') {
      return `- name: Sync ${ENVIRONMENT_LABELS[effectiveEnv]} secrets from VaultEnv
  env:
    VAULTENV_URL: ${origin}
    VAULTENV_TOKEN: \${{ secrets.VAULTENV_${effectiveEnv.toUpperCase()}_TOKEN }}
    VAULTENV_KEY: \${{ secrets.VAULTENV_PROJECT_KEY }}
  run: curl -sSL "$VAULTENV_URL/api/v1/cli/script" | node - > .env`;
    }
    if (snippetTab === 'docker') {
      return `# Pull and decrypt into ephemeral .env before starting container
curl -sSL "${origin}/api/v1/cli/script" | \\
  VAULTENV_URL="${origin}" \\
  VAULTENV_TOKEN="${displayToken}" \\
  VAULTENV_KEY="${keyVal}" \\
  node - > .env.${effectiveEnv} && \\
docker compose --env-file .env.${effectiveEnv} up -d`;
    }
    if (snippetTab === 'node') {
      return `// Pull encrypted bundle for ${project.slug} (${effectiveEnv})
const res = await fetch("${origin}/api/v1/cli/pull?project=${project.slug}&env=${effectiveEnv}", {
  headers: { Authorization: "Bearer ${displayToken}" }
});
const { secrets } = await res.json(); // AES-256-GCM ciphertext + IV`;
    }
    return `curl -sSL "${origin}/api/v1/cli/script" | VAULTENV_URL="${origin}" VAULTENV_TOKEN="${displayToken}" VAULTENV_KEY="${keyVal}" node - > .env.local`;
  }

  async function handleCopyCommand() {
    try {
      await navigator.clipboard.writeText(buildSnippet(false));
      setCopiedCmd(true);
      onNotify('Copied CLI sync snippet');
      setTimeout(() => setCopiedCmd(false), 1800);
    } catch {
      onNotify('Clipboard unavailable in this context.');
    }
  }

  async function handleCreateTokenSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!tokName.trim()) {
      setTokError('Token name is required.');
      return;
    }
    setCreating(true);
    setTokError(null);
    try {
      const res = await onCreateToken({
        name: tokName.trim(),
        environment: tokEnv,
        scope: tokScope,
        expiresInDays: tokTtl,
      });
      setFreshToken({
        rawToken: res.rawToken,
        environment: tokEnv,
        name: tokName.trim(),
        scope: tokScope,
      });
      setSelectedEnv(tokEnv);
      setModalOpen(false);
      setTokName('');
      onNotify(`Issued CLI token "${res.token.name}"`);
    } catch (err) {
      setTokError(err instanceof Error ? err.message : 'Failed to create CLI token.');
    } finally {
      setCreating(false);
    }
  }

  async function runLivePull(rawCliToken: string, env: Environment) {
    if (!projectDek) {
      setPullError('Unlock your vault to decrypt the pulled payload.');
      return;
    }
    setPullRunning(true);
    setPullError(null);
    try {
      const bundle = await api.cliPull(rawCliToken, project.slug, env);
      const decryptedEntries = await Promise.all(
        bundle.secrets.map(async (item) => ({
          keyName: item.key,
          value: await decryptText(item.ciphertext, item.iv, projectDek),
        }))
      );
      const envText = serializeDotEnv(decryptedEntries, {
        includeHeader: `Synced from VaultEnv (${bundle.project} / ${bundle.environment}) at ${bundle.pulledAt}`,
      });
      setPullResult({
        rawJson: JSON.stringify(bundle, null, 2),
        decryptedEnv: envText,
        count: decryptedEntries.length,
        pulledAt: bundle.pulledAt,
      });
      await onAfterSync();
      onNotify(`Pulled and decrypted ${decryptedEntries.length} keys via /api/v1/cli/pull`);
    } catch (err) {
      setPullError(err instanceof Error ? err.message : 'CLI pull failed.');
    } finally {
      setPullRunning(false);
    }
  }

  async function handleQuickPull() {
    if (freshToken && freshToken.environment === effectiveEnv) {
      await runLivePull(freshToken.rawToken, effectiveEnv);
      return;
    }
    if (!canManageCliTokens(project.role, project.envScopes, effectiveEnv)) {
      setPullError(`Your role (${project.role}) cannot issue CLI tokens for ${effectiveEnv}.`);
      return;
    }
    setPullRunning(true);
    setPullError(null);
    try {
      const res = await onCreateToken({
        name: `local-cli-${effectiveEnv}`,
        environment: effectiveEnv,
        scope: 'read',
        expiresInDays: 7,
      });
      setFreshToken({
        rawToken: res.rawToken,
        environment: effectiveEnv,
        name: res.token.name,
        scope: 'read',
      });
      await runLivePull(res.rawToken, effectiveEnv);
    } catch (err) {
      setPullError(err instanceof Error ? err.message : 'Unable to run live CLI pull.');
      setPullRunning(false);
    }
  }

  async function handleQuickPush(e: React.FormEvent) {
    e.preventDefault();
    if (!projectDek) return;
    const keyCheck = validateEnvKey(pushKey);
    if (!keyCheck.valid) {
      setPullError(keyCheck.error ?? 'Invalid key name.');
      return;
    }
    if (!pushValue) {
      setPullError('Provide a value to encrypt and push.');
      return;
    }
    setPushBusy(true);
    setPullError(null);
    try {
      let tokenToUse = freshToken;
      if (!tokenToUse || tokenToUse.environment !== effectiveEnv || tokenToUse.scope !== 'read_write') {
        const res = await onCreateToken({
          name: `cli-rw-${effectiveEnv}`,
          environment: effectiveEnv,
          scope: 'read_write',
          expiresInDays: 7,
        });
        tokenToUse = {
          rawToken: res.rawToken,
          environment: effectiveEnv,
          name: res.token.name,
          scope: 'read_write',
        };
        setFreshToken(tokenToUse);
      }

      const enc = await encryptText(pushValue, projectDek);
      const fp = await computeValueFingerprint(pushValue, projectDek);
      const result = await api.cliPush(tokenToUse.rawToken, [
        {
          keyName: pushKey.trim(),
          ciphertext: enc.ciphertext,
          iv: enc.iv,
          noteCiphertext: null,
          noteIv: null,
          valueFingerprint: fp,
        },
      ]);
      setPushKey('');
      setPushValue('');
      await onAfterSync();
      onNotify(
        `CLI push (${result.environment}): ${result.created} created, ${result.updated} updated`
      );
    } catch (err) {
      setPullError(err instanceof Error ? err.message : 'CLI push failed.');
    } finally {
      setPushBusy(false);
    }
  }

  function renderTokenStatus(tok: CliTokenRecord) {
    if (tok.revokedAt) {
      return <span className="font-medium text-red-600 dark:text-red-400">Revoked</span>;
    }
    if (tok.expiresAt) {
      const msLeft = new Date(tok.expiresAt).getTime() - Date.now();
      if (msLeft < 0) {
        return <span className="font-medium text-red-600 dark:text-red-400">Expired</span>;
      }
      if (msLeft < 7 * 86_400_000) {
        return (
          <span className="font-medium text-amber-600 dark:text-amber-400">
            Expiring · {formatRelativeTime(tok.expiresAt)}
          </span>
        );
      }
    }
    return (
      <span className="font-medium text-emerald-700 dark:text-emerald-400">
        Active · expires {formatRelativeTime(tok.expiresAt)}
      </span>
    );
  }

  return (
    <div className="space-y-6">
      {/* One-Command Sync Section */}
      <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#11161D] p-4 sm:p-5 space-y-4">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Zero-Knowledge CLI Sync
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Pulls ciphertext via <code className="font-mono">/api/v1/cli/pull</code> or pushes
              encrypted records via <code className="font-mono">/api/v1/cli/push</code>.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <label htmlFor="cli-env-select" className="sr-only">
              Target CLI environment
            </label>
            <select
              id="cli-env-select"
              value={effectiveEnv}
              onChange={(e) => setSelectedEnv(e.target.value as Environment)}
              className="px-3 py-1.5 rounded-md text-xs font-medium border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#0B0F14] text-slate-900 dark:text-slate-100"
            >
              {readableEnvs.map((env) => (
                <option key={env} value={env}>
                  {ENVIRONMENT_LABELS[env]}
                </option>
              ))}
            </select>

            <a
              href="/api/v1/cli/script"
              download="vaultenv-sync.mjs"
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap"
            >
              <Download className="h-3.5 w-3.5" aria-hidden="true" />
              vaultenv-sync.mjs
            </a>
          </div>
        </div>

        {/* Snippet Mode Tabs */}
        <div
          className="inline-flex items-center p-1 rounded-lg bg-slate-100 dark:bg-slate-800/80 border border-slate-200/80 dark:border-slate-700/80 max-w-full overflow-x-auto"
          role="tablist"
          aria-label="CLI integration format"
        >
          {(
            [
              ['run', 'Run in Memory'],
              ['shell', 'One-Line Shell'],
              ['github', 'GitHub Actions'],
              ['docker', 'Docker Compose'],
              ['node', 'Node.js API'],
            ] as const
          ).map(([id, label]) => (
            <button
              key={id}
              type="button"
              role="tab"
              aria-selected={snippetTab === id}
              onClick={() => setSnippetTab(id)}
              className={`px-2.5 py-1 rounded-md text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                snippetTab === id
                  ? 'bg-white dark:bg-[#11161D] text-slate-900 dark:text-slate-100 shadow-xs'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
              }`}
            >
              {label}
            </button>
          ))}
        </div>

        {/* Command Box */}
        <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-950 text-slate-100 p-3.5 font-mono text-xs overflow-x-auto">
          <div className="flex items-start justify-between gap-3">
            <pre className="leading-relaxed whitespace-pre-wrap break-all m-0">
              {buildSnippet(true)}
            </pre>
            <button
              type="button"
              onClick={handleCopyCommand}
              aria-label="Copy CLI sync snippet"
              className="shrink-0 inline-flex items-center gap-1 px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 text-[11px] font-sans font-medium transition-colors"
            >
              {copiedCmd ? (
                <>
                  <Check className="h-3 w-3 text-teal-400" aria-hidden="true" />
                  Copied
                </>
              ) : (
                <>
                  <Copy className="h-3 w-3" aria-hidden="true" />
                  Copy
                </>
              )}
            </button>
          </div>
        </div>

        {freshToken && (
          <div className="rounded-lg bg-teal-700/[0.06] dark:bg-teal-400/[0.08] border border-teal-700/20 dark:border-teal-400/20 p-3.5 space-y-1.5">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-semibold text-teal-900 dark:text-teal-200">
                New CLI Token ({freshToken.name} · {freshToken.scope}) — shown once
              </span>
              <button
                type="button"
                onClick={async () => {
                  try {
                    await navigator.clipboard.writeText(freshToken.rawToken);
                    onNotify('Copied raw CLI Bearer token');
                  } catch {
                    onNotify('Clipboard unavailable');
                  }
                }}
                className="inline-flex items-center gap-1 text-xs font-medium text-teal-800 dark:text-teal-300 hover:underline shrink-0"
              >
                <Copy className="h-3 w-3" aria-hidden="true" />
                Copy Token
              </button>
            </div>
            <div className="font-mono text-xs text-slate-800 dark:text-slate-100 break-all">
              {freshToken.rawToken}
            </div>
          </div>
        )}

        {/* Live Pull & Push Playground */}
        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 pt-1">
          <div className="text-xs text-slate-500 dark:text-slate-400">
            Verify live encrypted pull &amp; client-side AES-256-GCM decryption against the running
            backend.
          </div>
          <button
            type="button"
            disabled={pullRunning}
            onClick={handleQuickPull}
            className="inline-flex items-center justify-center gap-1.5 px-3.5 py-2 rounded-md text-xs font-medium bg-teal-700 text-white hover:bg-teal-800 disabled:opacity-50 transition-colors whitespace-nowrap"
          >
            <Play className="h-3.5 w-3.5" aria-hidden="true" />
            {pullRunning
              ? 'Pulling & Decrypting...'
              : `Run Live Pull (${ENVIRONMENT_LABELS[effectiveEnv]})`}
          </button>
        </div>

        {canManageCliTokens(project.role, project.envScopes, effectiveEnv) && (
          <form
            onSubmit={handleQuickPush}
            className="pt-3 border-t border-slate-100 dark:border-slate-800 flex flex-col sm:flex-row sm:items-center gap-2"
          >
            <span className="text-[11px] font-medium text-slate-500 dark:text-slate-400 whitespace-nowrap">
              Test CLI Push:
            </span>
            <input
              type="text"
              value={pushKey}
              onChange={(e) => setPushKey(e.target.value)}
              placeholder="CLI_TEST_KEY"
              aria-label="CLI push variable key"
              className="flex-1 min-w-0 px-2.5 py-1.5 text-xs font-mono rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#0B0F14] text-slate-900 dark:text-slate-100"
            />
            <input
              type="text"
              value={pushValue}
              onChange={(e) => setPushValue(e.target.value)}
              placeholder="Encrypted in browser before push"
              aria-label="CLI push variable value"
              className="flex-1 min-w-0 px-2.5 py-1.5 text-xs font-mono rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#0B0F14] text-slate-900 dark:text-slate-100"
            />
            <button
              type="submit"
              disabled={pushBusy}
              className="inline-flex items-center justify-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#11161D] text-slate-800 dark:text-slate-100 hover:bg-slate-50 dark:hover:bg-slate-800 disabled:opacity-50 whitespace-nowrap"
            >
              <UploadCloud className="h-3.5 w-3.5" aria-hidden="true" />
              {pushBusy ? 'Pushing...' : 'Push Secret'}
            </button>
          </form>
        )}

        {pullError && (
          <p className="text-xs text-red-600 dark:text-red-400" role="alert">
            {pullError}
          </p>
        )}

        {pullResult && (
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 pt-2 border-t border-slate-100 dark:border-slate-800">
            <div className="space-y-1.5 min-w-0">
              <div className="text-xs font-medium text-slate-700 dark:text-slate-300">
                1. Server Response (<code className="font-mono">GET /api/v1/cli/pull</code> ·
                Ciphertext Only)
              </div>
              <pre className="h-56 overflow-auto thin-scrollbar rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0B0F14] p-3 text-[11px] font-mono text-slate-700 dark:text-slate-300 leading-relaxed">
                {pullResult.rawJson}
              </pre>
            </div>

            <div className="space-y-1.5 min-w-0">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-medium text-slate-700 dark:text-slate-300 truncate">
                  2. Local Client Output (<code className="font-mono">.env.local</code> ·{' '}
                  {pullResult.count} keys)
                </span>
                <button
                  type="button"
                  onClick={async () => {
                    try {
                      await navigator.clipboard.writeText(pullResult.decryptedEnv);
                      onNotify('Copied decrypted .env output');
                    } catch {
                      onNotify('Clipboard unavailable');
                    }
                  }}
                  className="text-xs font-medium text-teal-700 dark:text-teal-400 hover:underline shrink-0"
                >
                  Copy .env
                </button>
              </div>
              <pre className="h-56 overflow-auto thin-scrollbar rounded-md border border-slate-200 dark:border-slate-800 bg-slate-950 p-3 text-[11px] font-mono text-emerald-300 leading-relaxed">
                {pullResult.decryptedEnv}
              </pre>
            </div>
          </div>
        )}
      </section>

      {/* Scoped CLI Tokens Section */}
      <section className="space-y-3">
        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2.5">
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Scoped CLI Tokens
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Stored hashed (SHA-256) on the server and locked to a single project and environment.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div
              className="inline-flex items-center p-0.5 rounded-lg bg-slate-100 dark:bg-slate-800/80 border border-slate-200/80 dark:border-slate-700/80"
              role="tablist"
              aria-label="Filter tokens"
            >
              {(['all', 'active', 'revoked'] as const).map((f) => (
                <button
                  key={f}
                  type="button"
                  role="tab"
                  aria-selected={tokenFilter === f}
                  onClick={() => setTokenFilter(f)}
                  className={`px-2 py-1 rounded-md text-[11px] font-medium capitalize transition-colors ${
                    tokenFilter === f
                      ? 'bg-white dark:bg-[#11161D] text-slate-900 dark:text-slate-100 shadow-xs'
                      : 'text-slate-600 dark:text-slate-400'
                  }`}
                >
                  {f}
                </button>
              ))}
            </div>

            {writableEnvs.length > 0 && (
              <button
                type="button"
                onClick={() => {
                  setTokError(null);
                  setTokEnv(writableEnvs[0]);
                  setModalOpen(true);
                }}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#11161D] text-slate-800 dark:text-slate-100 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap"
              >
                <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                Issue CLI Token
              </button>
            )}
          </div>
        </div>

        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#11161D] overflow-hidden">
          {loading ? (
            <div className="p-6 text-xs text-slate-500">Loading CLI tokens...</div>
          ) : filteredTokens.length === 0 ? (
            <div className="py-10 px-6 text-center">
              <Terminal className="h-5 w-5 mx-auto text-slate-400 mb-2" aria-hidden="true" />
              <p className="text-sm font-medium text-slate-900 dark:text-slate-100">
                No CLI tokens match this filter
              </p>
              <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                Create an environment-scoped token for local sync or CI/CD runners.
              </p>
            </div>
          ) : (
            <>
              <div className="sm:hidden divide-y divide-slate-100 dark:divide-slate-800/80">
                {filteredTokens.map((tok) => {
                  const isRevoked = Boolean(tok.revokedAt);
                  const canRevoke =
                    !isRevoked &&
                    canManageCliTokens(project.role, project.envScopes, tok.environment);
                  return (
                    <div key={tok.id} className="p-4 space-y-2">
                      <div className="flex items-start justify-between gap-2">
                        <div className="min-w-0">
                          <div className="text-[13px] font-medium text-slate-900 dark:text-slate-100 truncate">
                            {tok.name}
                          </div>
                          <div className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                            {tok.tokenPrefix}•••• · {ENVIRONMENT_LABELS[tok.environment]}
                          </div>
                        </div>
                        {canRevoke && (
                          <button
                            type="button"
                            onClick={() => onRevokeToken(tok.id)}
                            aria-label={`Revoke token ${tok.name}`}
                            className="px-2 py-1 rounded text-xs font-medium text-red-600 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/40 shrink-0"
                          >
                            Revoke
                          </button>
                        )}
                      </div>
                      <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-[11px] text-slate-500 dark:text-slate-400">
                        <span>{tok.scope === 'read_write' ? 'Read & write' : 'Read only'}</span>
                        <span aria-hidden="true">·</span>
                        <span>Last used: {formatRelativeTime(tok.lastUsedAt)}</span>
                        <span aria-hidden="true">·</span>
                        {renderTokenStatus(tok)}
                      </div>
                    </div>
                  );
                })}
              </div>

              <div className="hidden sm:block overflow-x-auto">
                <table className="w-full text-left border-collapse">
                  <thead>
                    <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50/80 dark:bg-slate-900/50 text-xs font-medium text-slate-500 dark:text-slate-400">
                      <th className="py-2.5 pl-4 pr-3 font-medium">Token</th>
                      <th className="py-2.5 px-3 font-medium">Environment</th>
                      <th className="py-2.5 px-3 font-medium">Scope</th>
                      <th className="py-2.5 px-3 font-medium">Last Used</th>
                      <th className="py-2.5 px-3 font-medium">Status</th>
                      <th className="py-2.5 pl-3 pr-4 font-medium text-right">Action</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80 text-sm">
                    {filteredTokens.map((tok) => {
                      const isRevoked = Boolean(tok.revokedAt);
                      const canRevoke =
                        !isRevoked &&
                        canManageCliTokens(project.role, project.envScopes, tok.environment);
                      return (
                        <tr
                          key={tok.id}
                          className="hover:bg-slate-50/60 dark:hover:bg-slate-800/30 transition-colors"
                        >
                          <td className="py-2.5 pl-4 pr-3">
                            <div className="flex items-center gap-2">
                              <KeyRound
                                className="h-3.5 w-3.5 text-slate-400 shrink-0"
                                aria-hidden="true"
                              />
                              <div>
                                <div className="text-[13px] font-medium text-slate-900 dark:text-slate-100">
                                  {tok.name}
                                </div>
                                <div className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                                  {tok.tokenPrefix}•••• · by {tok.createdByName}
                                </div>
                              </div>
                            </div>
                          </td>
                          <td className="py-2.5 px-3 text-xs text-slate-700 dark:text-slate-300 whitespace-nowrap">
                            {ENVIRONMENT_LABELS[tok.environment]}
                          </td>
                          <td className="py-2.5 px-3 text-xs text-slate-600 dark:text-slate-400 whitespace-nowrap">
                            {tok.scope === 'read_write' ? 'Read & write' : 'Read only'}
                          </td>
                          <td className="py-2.5 px-3 text-xs text-slate-500 dark:text-slate-400 tabular-nums whitespace-nowrap">
                            {formatRelativeTime(tok.lastUsedAt)}
                          </td>
                          <td className="py-2.5 px-3 text-xs whitespace-nowrap">
                            {renderTokenStatus(tok)}
                          </td>
                          <td className="py-2.5 pl-3 pr-4 text-right whitespace-nowrap">
                            {canRevoke ? (
                              <button
                                type="button"
                                onClick={() => onRevokeToken(tok.id)}
                                aria-label={`Revoke token ${tok.name}`}
                                className="inline-flex items-center gap-1 px-2 py-1 rounded-md text-xs font-medium text-red-600 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/40 transition-colors"
                              >
                                <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                                Revoke
                              </button>
                            ) : (
                              <span className="text-xs text-slate-400">—</span>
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
      </section>

      {/* Issue Token Modal */}
      <Modal
        open={modalOpen}
        onClose={() => setModalOpen(false)}
        closeDisabled={creating}
        ariaLabelledBy="issue-token-title"
        title="Issue Scoped CLI Token"
        maxWidthClass="max-w-md"
      >
        <form onSubmit={handleCreateTokenSubmit} className="p-5 space-y-4">
          <div>
            <label
              htmlFor="cli-token-name"
              className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5"
            >
              Token Label
            </label>
            <input
              id="cli-token-name"
              type="text"
              required
              autoFocus
              value={tokName}
              onChange={(e) => setTokName(e.target.value)}
              placeholder="ci-deploy-runner"
              className="w-full px-3 py-2 text-sm rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#0B0F14] text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-teal-700/30"
            />
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div>
              <label
                htmlFor="cli-token-env"
                className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5"
              >
                Environment
              </label>
              <select
                id="cli-token-env"
                value={tokEnv}
                onChange={(e) => setTokEnv(e.target.value as Environment)}
                className="w-full px-3 py-2 text-sm rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#0B0F14] text-slate-900 dark:text-slate-100"
              >
                {writableEnvs.map((env) => (
                  <option key={env} value={env}>
                    {ENVIRONMENT_LABELS[env]}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label
                htmlFor="cli-token-ttl"
                className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5"
              >
                Expiration
              </label>
              <select
                id="cli-token-ttl"
                value={tokTtl}
                onChange={(e) => setTokTtl(Number(e.target.value))}
                className="w-full px-3 py-2 text-sm rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#0B0F14] text-slate-900 dark:text-slate-100"
              >
                <option value={7}>7 days</option>
                <option value={30}>30 days</option>
                <option value={90}>90 days</option>
                <option value={365}>1 year</option>
              </select>
            </div>
          </div>

          <div>
            <label
              htmlFor="cli-token-scope"
              className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5"
            >
              Permission Scope
            </label>
            <select
              id="cli-token-scope"
              value={tokScope}
              onChange={(e) => setTokScope(e.target.value as CliTokenScope)}
              className="w-full px-3 py-2 text-sm rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#0B0F14] text-slate-900 dark:text-slate-100"
            >
              <option value="read">Read only (recommended for CI &amp; local pull)</option>
              <option value="read_write">Read &amp; write (supports /api/v1/cli/push)</option>
            </select>
          </div>

          {tokError && (
            <p className="text-xs text-red-600 dark:text-red-400" role="alert">
              {tokError}
            </p>
          )}

          <div className="flex items-center justify-end gap-2 pt-2 border-t border-slate-100 dark:border-slate-800">
            <button
              type="button"
              disabled={creating}
              onClick={() => setModalOpen(false)}
              className="px-3.5 py-2 rounded-md text-xs font-medium text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={creating}
              className="px-4 py-2 rounded-md text-xs font-medium bg-teal-700 text-white hover:bg-teal-800 disabled:opacity-50 transition-colors"
            >
              {creating ? 'Generating...' : 'Generate Token'}
            </button>
          </div>
        </form>
      </Modal>
    </div>
  );
}
