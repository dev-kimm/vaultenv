import { lazy, Suspense, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Keyboard, Menu, Moon, Pencil, Plus, Search, Sun, Trash2, X } from 'lucide-react';
import type {
  AuditLogEntry,
  CliTokenRecord,
  CliTokenScope,
  DecryptedSecret,
  DemoPersonaSummary,
  EncryptedSecretRecord,
  Environment,
  NavSection,
  ProjectMember,
  ProjectRole,
  ProjectSummary,
  UserProfile,
} from './types/vault';
import { api, ApiError } from './lib/api';
import {
  computeValueFingerprint,
  createPassphraseVerifier,
  decryptText,
  deriveKekFromPassphrase,
  encryptText,
  generateProjectDek,
  generateSaltBase64,
  unwrapProjectDek,
  verifyPassphrase,
  wrapProjectDek,
} from './lib/crypto';
import { generateSecureSecret } from './lib/secretGen';
import {
  canManageMembers,
  canReadEnvironment,
  canWriteEnvironment,
  ENVIRONMENT_LABELS,
  ENVIRONMENTS,
} from './lib/rbac';
import { Sidebar } from './components/Sidebar';
import { SecretsView } from './components/SecretsView';
import { AuthLockModal } from './components/AuthLockModal';
import { MobileBottomNav } from './components/MobileBottomNav';
import { Modal } from './components/Modal';

const DiffView = lazy(() =>
  import('./components/DiffView').then((m) => ({ default: m.DiffView }))
);
const AccessView = lazy(() =>
  import('./components/AccessView').then((m) => ({ default: m.AccessView }))
);
const CliSyncView = lazy(() =>
  import('./components/CliSyncView').then((m) => ({ default: m.CliSyncView }))
);
const AuditView = lazy(() =>
  import('./components/AuditView').then((m) => ({ default: m.AuditView }))
);
const CommandPalette = lazy(() =>
  import('./components/CommandPalette').then((m) => ({ default: m.CommandPalette }))
);
const NewProjectModal = lazy(() =>
  import('./components/NewProjectModal').then((m) => ({ default: m.NewProjectModal }))
);
const ShortcutsModal = lazy(() =>
  import('./components/ShortcutsModal').then((m) => ({ default: m.ShortcutsModal }))
);

const DEMO_PASSPHRASE = 'vaultenv-demo-workspace';

const SECTION_LABELS: Record<NavSection, string> = {
  secrets: 'Secrets',
  diff: 'Environment Diff',
  access: 'Access & Roles',
  cli: 'CLI Sync',
  audit: 'Audit Log',
};

const EMPTY_ENV_SECRETS: Record<Environment, DecryptedSecret[]> = {
  development: [],
  staging: [],
  production: [],
};

async function decryptRecordList(
  records: EncryptedSecretRecord[],
  dek: CryptoKey
): Promise<DecryptedSecret[]> {
  return Promise.all(
    records.map(async (rec) => {
      try {
        const value = await decryptText(rec.ciphertext, rec.iv, dek);
        const note =
          rec.noteCiphertext && rec.noteIv
            ? await decryptText(rec.noteCiphertext, rec.noteIv, dek)
            : '';
        return {
          id: rec.id,
          projectId: rec.projectId,
          environment: rec.environment,
          keyName: rec.keyName,
          value,
          note,
          ciphertext: rec.ciphertext,
          iv: rec.iv,
          valueFingerprint: rec.valueFingerprint,
          version: rec.version,
          updatedByName: rec.updatedByName,
          updatedAt: rec.updatedAt,
        };
      } catch {
        return {
          id: rec.id,
          projectId: rec.projectId,
          environment: rec.environment,
          keyName: rec.keyName,
          value: '[Decryption error]',
          note: '',
          ciphertext: rec.ciphertext,
          iv: rec.iv,
          valueFingerprint: rec.valueFingerprint,
          version: rec.version,
          updatedByName: rec.updatedByName,
          updatedAt: rec.updatedAt,
          decryptionError: true,
        };
      }
    })
  );
}

function readStoredTheme(): boolean {
  try {
    const saved = localStorage.getItem('vaultenv_theme');
    if (saved === 'dark') return true;
    if (saved === 'light') return false;
    return window.matchMedia?.('(prefers-color-scheme: dark)').matches ?? false;
  } catch {
    return false;
  }
}

function readStoredNumber(key: string, fallback: number): number {
  try {
    const raw = localStorage.getItem(key);
    if (raw === null) return fallback;
    const parsed = Number(raw);
    return Number.isFinite(parsed) && parsed >= 0 ? parsed : fallback;
  } catch {
    return fallback;
  }
}

function readStoredBool(key: string, fallback: boolean): boolean {
  try {
    const raw = localStorage.getItem(key);
    if (raw === 'true') return true;
    if (raw === 'false') return false;
    return fallback;
  } catch {
    return fallback;
  }
}

function SectionFallback({ label }: { label: string }) {
  return (
    <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#11161D] p-8 text-xs text-slate-500 dark:text-slate-400">
      Loading {label}...
    </div>
  );
}

export default function App() {
  // Security-first in-memory session and cryptographic keys (never persisted to localStorage)
  const [sessionToken, setSessionToken] = useState<string | null>(null);
  const [user, setUser] = useState<UserProfile | null>(null);
  const [demoPersonas, setDemoPersonas] = useState<DemoPersonaSummary[]>([]);
  const [kek, setKek] = useState<CryptoKey | null>(null);
  const [vaultLocked, setVaultLocked] = useState(false);
  const [booting, setBooting] = useState(true);
  const [bootError, setBootError] = useState<string | null>(null);

  // Workspace state + high-speed in-memory caches
  const [projects, setProjects] = useState<ProjectSummary[]>([]);
  const [projectDeks, setProjectDeks] = useState<Record<string, CryptoKey>>({});
  const [activeProjectId, setActiveProjectId] = useState<string | null>(null);
  const [activeSection, setActiveSection] = useState<NavSection>('secrets');
  const [activeEnv, setActiveEnv] = useState<Environment>('production');

  const [secretsCache, setSecretsCache] = useState<
    Record<string, Record<Environment, DecryptedSecret[]>>
  >({});
  const [secretsLoading, setSecretsLoading] = useState(false);

  const [membersCache, setMembersCache] = useState<Record<string, ProjectMember[]>>({});
  const [membersLoading, setMembersLoading] = useState(false);

  const [cliTokensCache, setCliTokensCache] = useState<Record<string, CliTokenRecord[]>>({});
  const [cliLoading, setCliLoading] = useState(false);

  const [auditCache, setAuditCache] = useState<
    Record<string, { logs: AuditLogEntry[]; total: number; hasMore: boolean }>
  >({});
  const [auditLoading, setAuditLoading] = useState(false);
  const [auditLoadingMore, setAuditLoadingMore] = useState(false);

  // UI chrome & preferences
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [sidebarCollapsed, setSidebarCollapsed] = useState(() =>
    readStoredBool('vaultenv_sidebar_collapsed', false)
  );
  const [newProjectOpen, setNewProjectOpen] = useState(false);
  const [commandPaletteOpen, setCommandPaletteOpen] = useState(false);
  const [shortcutsOpen, setShortcutsOpen] = useState(false);
  const [editProjectOpen, setEditProjectOpen] = useState(false);
  const [editProjectName, setEditProjectName] = useState('');
  const [editProjectDesc, setEditProjectDesc] = useState('');
  const [editProjectSaving, setEditProjectSaving] = useState(false);
  const [editProjectError, setEditProjectError] = useState<string | null>(null);
  const [deleteConfirmSlug, setDeleteConfirmSlug] = useState('');
  const [deletingProject, setDeletingProject] = useState(false);
  const [openAddTrigger, setOpenAddTrigger] = useState(0);
  const [darkMode, setDarkMode] = useState(readStoredTheme);

  const [autoLockMinutes, setAutoLockMinutes] = useState(() =>
    readStoredNumber('vaultenv_autolock_min', 15)
  );
  const [idleSecondsLeft, setIdleSecondsLeft] = useState<number | null>(null);
  const lastActivityRef = useRef<number>(Date.now());

  const [toast, setToast] = useState<{
    message: string;
    hasClipboardAction?: boolean;
  } | null>(null);
  const toastTimerRef = useRef<number | null>(null);
  const clipboardTimerRef = useRef<number | null>(null);

  const notify = useCallback((message: string, hasClipboardAction = false) => {
    setToast({ message, hasClipboardAction });
    if (toastTimerRef.current !== null) {
      window.clearTimeout(toastTimerRef.current);
    }
    toastTimerRef.current = window.setTimeout(() => {
      setToast(null);
    }, 3600);
  }, []);

  const clearClipboardNow = useCallback(async () => {
    if (clipboardTimerRef.current !== null) {
      window.clearTimeout(clipboardTimerRef.current);
      clipboardTimerRef.current = null;
    }
    try {
      await navigator.clipboard.writeText('');
      notify('Clipboard cleared');
    } catch {
      notify('Clipboard unavailable');
    }
  }, [notify]);

  const copySecretWithAutoClear = useCallback(
    async (label: string, value: string) => {
      try {
        await navigator.clipboard.writeText(value);
        if (clipboardTimerRef.current !== null) {
          window.clearTimeout(clipboardTimerRef.current);
        }
        clipboardTimerRef.current = window.setTimeout(() => {
          navigator.clipboard.writeText('').catch(() => {});
          clipboardTimerRef.current = null;
        }, 30_000);
        notify(`Copied ${label} (auto-clears in 30s)`, true);
      } catch {
        notify('Clipboard access blocked in this browser context.');
      }
    },
    [notify]
  );

  useEffect(() => {
    document.documentElement.classList.toggle('dark', darkMode);
    try {
      localStorage.setItem('vaultenv_theme', darkMode ? 'dark' : 'light');
    } catch {
      // Ignore storage failures
    }
  }, [darkMode]);

  useEffect(() => {
    try {
      localStorage.setItem('vaultenv_sidebar_collapsed', String(sidebarCollapsed));
    } catch {
      // Ignore
    }
  }, [sidebarCollapsed]);

  useEffect(() => {
    try {
      localStorage.setItem('vaultenv_autolock_min', String(autoLockMinutes));
    } catch {
      // Ignore
    }
  }, [autoLockMinutes]);

  const activeProject = useMemo(
    () => projects.find((p) => p.id === activeProjectId) ?? projects[0] ?? null,
    [projects, activeProjectId]
  );

  const activeProjectDek = activeProject ? projectDeks[activeProject.id] ?? null : null;

  const activeAllSecrets = useMemo(
    () => (activeProject ? secretsCache[activeProject.id] ?? EMPTY_ENV_SECRETS : EMPTY_ENV_SECRETS),
    [activeProject, secretsCache]
  );

  const activeEnvSecrets = activeAllSecrets[activeEnv] ?? [];

  const forbiddenEnvError = useMemo(() => {
    if (!activeProject) return null;
    if (canReadEnvironment(activeProject.role, activeProject.envScopes, activeEnv)) return null;
    return `Your role (${activeProject.role}) does not include ${activeEnv} environment access.`;
  }, [activeProject, activeEnv]);

  const handleLockVault = useCallback(() => {
    // Wipe cryptographic keys and decrypted plaintext caches from memory
    setKek(null);
    setProjectDeks({});
    setSecretsCache({});
    setMembersCache({});
    setCliTokensCache({});
    setAuditCache({});
    setVaultLocked(true);
  }, []);

  // Idle auto-lock tracker
  useEffect(() => {
    if (vaultLocked || !sessionToken || autoLockMinutes <= 0) {
      setIdleSecondsLeft(null);
      return;
    }

    lastActivityRef.current = Date.now();
    const markActive = () => {
      lastActivityRef.current = Date.now();
    };

    const events = ['mousemove', 'keydown', 'pointerdown', 'scroll'] as const;
    events.forEach((evt) => window.addEventListener(evt, markActive, { passive: true }));

    const interval = window.setInterval(() => {
      const elapsedSec = Math.floor((Date.now() - lastActivityRef.current) / 1000);
      const remaining = Math.max(0, autoLockMinutes * 60 - elapsedSec);
      setIdleSecondsLeft(remaining);
      if (remaining === 0) {
        handleLockVault();
      }
    }, 1000);

    return () => {
      events.forEach((evt) => window.removeEventListener(evt, markActive));
      window.clearInterval(interval);
    };
  }, [vaultLocked, sessionToken, autoLockMinutes, handleLockVault]);

  // Preload lazy secondary views on idle for instant tab switching
  useEffect(() => {
    if (booting || vaultLocked) return;
    const timer = window.setTimeout(() => {
      void import('./components/DiffView');
      void import('./components/AccessView');
      void import('./components/CliSyncView');
      void import('./components/AuditView');
      void import('./components/CommandPalette');
    }, 450);
    return () => window.clearTimeout(timer);
  }, [booting, vaultLocked]);

  const hydrateWorkspace = useCallback(
    async (token: string, derivedKek: CryptoKey, preferredProjectId?: string) => {
      const { projects: list } = await api.listProjects(token);
      const unwrappedEntries = await Promise.all(
        list.map(async (proj) => {
          try {
            const dek = await unwrapProjectDek(proj.wrappedDek, proj.wrapIv, derivedKek);
            return [proj.id, dek] as const;
          } catch {
            return null;
          }
        })
      );
      const unwrapped: Record<string, CryptoKey> = {};
      for (const entry of unwrappedEntries) {
        if (entry) unwrapped[entry[0]] = entry[1];
      }

      setProjects(list);
      setProjectDeks(unwrapped);

      const nextProj = list.find((p) => p.id === preferredProjectId) ?? list[0] ?? null;
      setActiveProjectId(nextProj?.id ?? null);

      if (nextProj) {
        setActiveEnv((prev) =>
          nextProj.envScopes.includes(prev)
            ? prev
            : nextProj.envScopes.includes('production')
              ? 'production'
              : nextProj.envScopes[0] ?? 'development'
        );
      }
    },
    []
  );

  // Initial boot: authenticate into the seeded demo workspace
  useEffect(() => {
    let cancelled = false;
    async function boot() {
      try {
        const auth = await api.startDemoSession('maya@vaultenv.dev');
        if (cancelled) return;
        const derived = await deriveKekFromPassphrase(DEMO_PASSPHRASE, auth.user.vaultSalt);
        if (cancelled) return;
        setSessionToken(auth.token);
        setUser(auth.user);
        setDemoPersonas(auth.demoPersonas);
        setKek(derived);
        setVaultLocked(false);
        await hydrateWorkspace(auth.token, derived);
      } catch (err) {
        if (!cancelled) {
          if (err instanceof ApiError && err.status === 403 && err.code === 'DEMO_DISABLED') {
            setVaultLocked(true);
          } else {
            setBootError(err instanceof Error ? err.message : 'Unable to connect to VaultEnv server.');
          }
        }
      } finally {
        if (!cancelled) setBooting(false);
      }
    }
    boot();
    return () => {
      cancelled = true;
    };
  }, [hydrateWorkspace]);

  const loadProjectSecrets = useCallback(
    async (projId = activeProject?.id, force = false) => {
      if (!sessionToken || !projId || vaultLocked) return;
      const dek = projectDeks[projId];
      if (!dek) return;
      if (!force && secretsCache[projId]) return;

      setSecretsLoading(true);
      try {
        const { byEnv } = await api.listAllSecrets(sessionToken, projId);
        const [dev, stg, prod] = await Promise.all([
          decryptRecordList(byEnv.development ?? [], dek),
          decryptRecordList(byEnv.staging ?? [], dek),
          decryptRecordList(byEnv.production ?? [], dek),
        ]);
        setSecretsCache((prev) => ({
          ...prev,
          [projId]: { development: dev, staging: stg, production: prod },
        }));
      } catch (err) {
        if (!(err instanceof ApiError && err.status === 403)) {
          notify(err instanceof Error ? err.message : 'Failed to load secrets.');
        }
      } finally {
        setSecretsLoading(false);
      }
    },
    [sessionToken, activeProject?.id, vaultLocked, projectDeks, secretsCache, notify]
  );

  const loadMembers = useCallback(
    async (force = false) => {
      if (!sessionToken || !activeProject || vaultLocked) return;
      if (!force && membersCache[activeProject.id]) return;
      setMembersLoading(true);
      try {
        const { members: list } = await api.listMembers(sessionToken, activeProject.id);
        setMembersCache((prev) => ({ ...prev, [activeProject.id]: list }));
      } catch (err) {
        notify(err instanceof Error ? err.message : 'Failed to load team members.');
      } finally {
        setMembersLoading(false);
      }
    },
    [sessionToken, activeProject, vaultLocked, membersCache, notify]
  );

  const loadCliTokens = useCallback(
    async (force = false) => {
      if (!sessionToken || !activeProject || vaultLocked) return;
      if (!force && cliTokensCache[activeProject.id]) return;
      setCliLoading(true);
      try {
        const { tokens } = await api.listCliTokens(sessionToken, activeProject.id);
        setCliTokensCache((prev) => ({ ...prev, [activeProject.id]: tokens }));
      } catch (err) {
        notify(err instanceof Error ? err.message : 'Failed to load CLI tokens.');
      } finally {
        setCliLoading(false);
      }
    },
    [sessionToken, activeProject, vaultLocked, cliTokensCache, notify]
  );

  const loadAuditLogs = useCallback(
    async (force = false) => {
      if (!sessionToken || !activeProject || vaultLocked) return;
      if (!force && auditCache[activeProject.id]) return;
      setAuditLoading(true);
      try {
        const res = await api.listAuditLogs(sessionToken, activeProject.id, { limit: 50, offset: 0 });
        setAuditCache((prev) => ({ ...prev, [activeProject.id]: res }));
      } catch (err) {
        notify(err instanceof Error ? err.message : 'Failed to load audit log.');
      } finally {
        setAuditLoading(false);
      }
    },
    [sessionToken, activeProject, vaultLocked, auditCache, notify]
  );

  const handleLoadMoreAudit = useCallback(async () => {
    if (!sessionToken || !activeProject || vaultLocked) return;
    const current = auditCache[activeProject.id];
    if (!current || !current.hasMore) return;
    setAuditLoadingMore(true);
    try {
      const res = await api.listAuditLogs(sessionToken, activeProject.id, {
        limit: 50,
        offset: current.logs.length,
      });
      setAuditCache((prev) => ({
        ...prev,
        [activeProject.id]: {
          logs: [...current.logs, ...res.logs],
          total: res.total,
          hasMore: res.hasMore,
        },
      }));
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Failed to load more audit logs.');
    } finally {
      setAuditLoadingMore(false);
    }
  }, [sessionToken, activeProject, vaultLocked, auditCache, notify]);

  const refreshProjectsMetadata = useCallback(async () => {
    if (!sessionToken || !kek) return;
    const { projects: list } = await api.listProjects(sessionToken);
    setProjects(list);
  }, [sessionToken, kek]);

  useEffect(() => {
    if (!activeProject || vaultLocked) return;
    if (activeSection === 'secrets' || activeSection === 'diff') {
      void loadProjectSecrets(activeProject.id, false);
    } else if (activeSection === 'access') {
      void loadMembers(false);
    } else if (activeSection === 'cli') {
      void loadCliTokens(false);
    } else if (activeSection === 'audit') {
      void loadAuditLogs(false);
    }
  }, [
    activeProject?.id,
    activeSection,
    vaultLocked,
    loadProjectSecrets,
    loadMembers,
    loadCliTokens,
    loadAuditLogs,
  ]);

  // Global Keyboard Shortcuts
  useEffect(() => {
    function onKeyDown(e: KeyboardEvent) {
      if (vaultLocked || !sessionToken) return;

      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setCommandPaletteOpen((open) => !open);
        return;
      }

      const target = e.target as HTMLElement | null;
      const isInput =
        target &&
        (target.tagName === 'INPUT' ||
          target.tagName === 'TEXTAREA' ||
          target.tagName === 'SELECT' ||
          target.isContentEditable);

      if (isInput || commandPaletteOpen || shortcutsOpen) return;

      if (e.key === '?' && !e.ctrlKey && !e.metaKey) {
        e.preventDefault();
        setShortcutsOpen(true);
      } else if (e.key === '/' && !e.ctrlKey && !e.metaKey) {
        const searchEl = document.querySelector<HTMLInputElement>('input[data-global-search="true"]');
        if (searchEl) {
          e.preventDefault();
          searchEl.focus();
        }
      } else if (e.key.toLowerCase() === 'n' && !e.ctrlKey && !e.metaKey) {
        if (
          activeProject &&
          activeSection === 'secrets' &&
          !forbiddenEnvError &&
          canWriteEnvironment(activeProject.role, activeProject.envScopes, activeEnv)
        ) {
          e.preventDefault();
          setOpenAddTrigger((n) => n + 1);
        }
      } else if (e.key >= '1' && e.key <= '5' && !e.ctrlKey && !e.metaKey && !e.altKey) {
        const sections: NavSection[] = ['secrets', 'diff', 'access', 'cli', 'audit'];
        const chosen = sections[Number(e.key) - 1];
        if (chosen) {
          e.preventDefault();
          setActiveSection(chosen);
        }
      }
    }
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [
    vaultLocked,
    sessionToken,
    commandPaletteOpen,
    shortcutsOpen,
    activeProject,
    activeSection,
    activeEnv,
    forbiddenEnvError,
  ]);

  // --- Secret Mutations ---

  async function handleSaveSecret(input: { keyName: string; value: string; note: string }) {
    if (!sessionToken || !activeProject || !activeProjectDek) return;
    const encVal = await encryptText(input.value, activeProjectDek);
    const encNote = input.note ? await encryptText(input.note, activeProjectDek) : null;
    const fingerprint = await computeValueFingerprint(input.value, activeProjectDek);

    await api.upsertSecret(sessionToken, activeProject.id, {
      environment: activeEnv,
      keyName: input.keyName,
      ciphertext: encVal.ciphertext,
      iv: encVal.iv,
      noteCiphertext: encNote?.ciphertext ?? null,
      noteIv: encNote?.iv ?? null,
      valueFingerprint: fingerprint,
    });

    await Promise.all([
      loadProjectSecrets(activeProject.id, true),
      refreshProjectsMetadata(),
    ]);
    setAuditCache((prev) => {
      const next = { ...prev };
      delete next[activeProject.id];
      return next;
    });
    notify(`Encrypted & saved ${input.keyName} in ${ENVIRONMENT_LABELS[activeEnv]}`);
  }

  async function handleRenameSecret(secret: DecryptedSecret, newKeyName: string) {
    if (!sessionToken || !activeProject) return;
    await api.renameSecret(sessionToken, activeProject.id, secret.id, newKeyName);
    await loadProjectSecrets(activeProject.id, true);
    setAuditCache((prev) => {
      const next = { ...prev };
      delete next[activeProject.id];
      return next;
    });
    notify(`Renamed ${secret.keyName} to ${newKeyName}`);
  }

  async function handleBulkImport(
    entries: Array<{ key: string; value: string; note: string }>,
    targetEnv: Environment = activeEnv,
    reason?: string
  ) {
    if (!sessionToken || !activeProject || !activeProjectDek) return;
    const items = await Promise.all(
      entries.map(async (entry) => {
        const encVal = await encryptText(entry.value, activeProjectDek);
        const encNote = entry.note ? await encryptText(entry.note, activeProjectDek) : null;
        const fp = await computeValueFingerprint(entry.value, activeProjectDek);
        return {
          keyName: entry.key,
          ciphertext: encVal.ciphertext,
          iv: encVal.iv,
          noteCiphertext: encNote?.ciphertext ?? null,
          noteIv: encNote?.iv ?? null,
          valueFingerprint: fp,
        };
      })
    );

    const res = await api.bulkUpsertSecrets(sessionToken, activeProject.id, {
      environment: targetEnv,
      reason,
      items,
    });

    await Promise.all([
      loadProjectSecrets(activeProject.id, true),
      refreshProjectsMetadata(),
    ]);
    setAuditCache((prev) => {
      const next = { ...prev };
      delete next[activeProject.id];
      return next;
    });
    notify(
      `Encrypted ${res.created + res.updated} secret${res.created + res.updated === 1 ? '' : 's'} into ${ENVIRONMENT_LABELS[targetEnv]}`
    );
  }

  async function handleDeleteSecret(secret: DecryptedSecret) {
    if (!sessionToken || !activeProject) return;
    await api.deleteSecret(sessionToken, activeProject.id, secret.id);
    await Promise.all([
      loadProjectSecrets(activeProject.id, true),
      refreshProjectsMetadata(),
    ]);
    setAuditCache((prev) => {
      const next = { ...prev };
      delete next[activeProject.id];
      return next;
    });
    notify(`Deleted ${secret.keyName} from ${ENVIRONMENT_LABELS[activeEnv]}`);
  }

  async function handleBulkDeleteSecrets(targets: DecryptedSecret[]) {
    if (!sessionToken || !activeProject || targets.length === 0) return;
    const { deleted } = await api.bulkDeleteSecrets(sessionToken, activeProject.id, {
      environment: activeEnv,
      secretIds: targets.map((t) => t.id),
    });
    await Promise.all([
      loadProjectSecrets(activeProject.id, true),
      refreshProjectsMetadata(),
    ]);
    setAuditCache((prev) => {
      const next = { ...prev };
      delete next[activeProject.id];
      return next;
    });
    notify(`Deleted ${deleted} secret${deleted === 1 ? '' : 's'} from ${ENVIRONMENT_LABELS[activeEnv]}`);
  }

  // --- Project, Member, CLI & Auth Mutations ---

  async function handleCreateProject(input: {
    name: string;
    description: string;
    starterTemplate: 'empty' | 'api_starter';
  }) {
    if (!sessionToken || !kek) return;
    const dek = await generateProjectDek();
    const { wrappedDek, wrapIv } = await wrapProjectDek(dek, kek);
    const { project } = await api.createProject(sessionToken, {
      name: input.name,
      description: input.description,
      wrappedDek,
      wrapIv,
    });

    if (input.starterTemplate === 'api_starter') {
      const starterEntries = [
        {
          key: 'JWT_SIGNING_SECRET',
          value: generateSecureSecret('base64url', 32),
          note: 'HS256 token signing secret',
        },
        {
          key: 'WEBHOOK_SIGNING_SECRET',
          value: generateSecureSecret('webhook', 24),
          note: 'Outbound webhook HMAC verification secret',
        },
        {
          key: 'SERVICE_API_KEY',
          value: generateSecureSecret('api_key', 24),
          note: 'Internal service-to-service API credential',
        },
      ];
      const items = await Promise.all(
        starterEntries.map(async (entry) => {
          const encVal = await encryptText(entry.value, dek);
          const encNote = await encryptText(entry.note, dek);
          const fp = await computeValueFingerprint(entry.value, dek);
          return {
            keyName: entry.key,
            ciphertext: encVal.ciphertext,
            iv: encVal.iv,
            noteCiphertext: encNote.ciphertext,
            noteIv: encNote.iv,
            valueFingerprint: fp,
          };
        })
      );
      await api.bulkUpsertSecrets(sessionToken, project.id, {
        environment: 'development',
        items,
      });
      project.counts.development = items.length;
    }

    setProjects((prev) => [...prev, project]);
    setProjectDeks((prev) => ({ ...prev, [project.id]: dek }));
    setActiveProjectId(project.id);
    setActiveSection('secrets');
    setActiveEnv('development');
    notify(`Created encrypted project "${project.name}"`);
  }

  function openEditProjectModal() {
    if (!activeProject) return;
    setEditProjectName(activeProject.name);
    setEditProjectDesc(activeProject.description ?? '');
    setEditProjectError(null);
    setDeleteConfirmSlug('');
    setEditProjectOpen(true);
  }

  async function handleUpdateProject(e: React.FormEvent) {
    e.preventDefault();
    if (!sessionToken || !activeProject) return;
    const trimmedName = editProjectName.trim();
    if (!trimmedName) {
      setEditProjectError('Project name is required.');
      return;
    }
    setEditProjectSaving(true);
    setEditProjectError(null);
    try {
      const updated = await api.updateProject(sessionToken, activeProject.id, {
        name: trimmedName,
        description: editProjectDesc.trim(),
      });
      setProjects((prev) =>
        prev.map((p) =>
          p.id === activeProject.id
            ? { ...p, name: updated.name, description: updated.description }
            : p
        )
      );
      setEditProjectOpen(false);
      notify(`Updated project "${updated.name}"`);
    } catch (err) {
      setEditProjectError(err instanceof Error ? err.message : 'Unable to update project.');
    } finally {
      setEditProjectSaving(false);
    }
  }

  async function handleDeleteActiveProject() {
    if (!sessionToken || !activeProject) return;
    if (deleteConfirmSlug.trim() !== activeProject.slug) return;
    setDeletingProject(true);
    setEditProjectError(null);
    try {
      const deletedId = activeProject.id;
      const deletedName = activeProject.name;
      await api.deleteProject(sessionToken, deletedId);
      const remaining = projects.filter((p) => p.id !== deletedId);
      setProjects(remaining);
      setActiveProjectId(remaining[0]?.id ?? null);
      setEditProjectOpen(false);
      notify(`Deleted project "${deletedName}"`);
    } catch (err) {
      setEditProjectError(err instanceof Error ? err.message : 'Failed to delete project.');
    } finally {
      setDeletingProject(false);
    }
  }

  async function handleInviteMember(payload: {
    email: string;
    name: string;
    role: ProjectRole;
    envScopes: Environment[];
  }) {
    if (!sessionToken || !activeProject) return;
    await api.inviteMember(sessionToken, activeProject.id, payload);
    await Promise.all([loadMembers(true), refreshProjectsMetadata()]);
    notify(`Invited ${payload.email} as ${payload.role}`);
  }

  async function handleUpdateMember(
    userId: string,
    payload: { role: ProjectRole; envScopes: Environment[] }
  ) {
    if (!sessionToken || !activeProject) return;
    try {
      await api.updateMember(sessionToken, activeProject.id, userId, payload);
      await loadMembers(true);
      notify('Updated member access policy');
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Unable to update member.');
    }
  }

  async function handleRemoveMember(userId: string) {
    if (!sessionToken || !activeProject) return;
    try {
      await api.removeMember(sessionToken, activeProject.id, userId);
      await Promise.all([loadMembers(true), refreshProjectsMetadata()]);
      notify('Removed member from project');
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Unable to remove member.');
    }
  }

  async function handleCreateCliToken(payload: {
    name: string;
    environment: Environment;
    scope: CliTokenScope;
    expiresInDays: number;
  }) {
    if (!sessionToken || !activeProject) {
      throw new Error('No active project selected.');
    }
    const res = await api.createCliToken(sessionToken, activeProject.id, payload);
    await loadCliTokens(true);
    return res;
  }

  async function handleRevokeCliToken(tokenId: string) {
    if (!sessionToken || !activeProject) return;
    await api.revokeCliToken(sessionToken, activeProject.id, tokenId);
    await loadCliTokens(true);
    notify('Revoked CLI token');
  }

  async function handleSwitchDemoPersona(personaEmail: string) {
    const auth = await api.startDemoSession(personaEmail);
    const derived = await deriveKekFromPassphrase(DEMO_PASSPHRASE, auth.user.vaultSalt);
    setSessionToken(auth.token);
    setUser(auth.user);
    setDemoPersonas(auth.demoPersonas);
    setKek(derived);
    setSecretsCache({});
    setMembersCache({});
    setCliTokensCache({});
    setAuditCache({});
    setVaultLocked(false);
    await hydrateWorkspace(auth.token, derived, activeProject?.id);
    notify(`Switched active session to ${auth.user.name}`);
  }

  async function handleUnlockWithPassphrase(passphrase: string) {
    if (!user || !sessionToken) throw new Error('No active account to unlock.');
    const derived = await deriveKekFromPassphrase(passphrase, user.vaultSalt);
    const valid = await verifyPassphrase(derived, user.masterVerifier);
    if (!valid) {
      throw new Error('Master passphrase verification failed. Please check and try again.');
    }
    setKek(derived);
    setVaultLocked(false);
    await hydrateWorkspace(sessionToken, derived, activeProject?.id);
    notify('Vault unlocked locally');
  }

  async function handleSignIn(email: string, password: string, passphrase: string) {
    const auth = await api.login(email, password);
    const derived = await deriveKekFromPassphrase(passphrase, auth.user.vaultSalt);
    const valid = await verifyPassphrase(derived, auth.user.masterVerifier);
    if (!valid) {
      throw new Error('Account password matched, but the Master Vault Passphrase is incorrect.');
    }
    setSessionToken(auth.token);
    setUser(auth.user);
    setDemoPersonas(auth.demoPersonas);
    setKek(derived);
    setSecretsCache({});
    setMembersCache({});
    setCliTokensCache({});
    setAuditCache({});
    setVaultLocked(false);
    await hydrateWorkspace(auth.token, derived);
    notify(`Signed in as ${auth.user.name}`);
  }

  async function handleRegister(input: {
    name: string;
    email: string;
    password: string;
    passphrase: string;
  }) {
    const vaultSalt = generateSaltBase64();
    const derivedKek = await deriveKekFromPassphrase(input.passphrase, vaultSalt);
    const masterVerifier = await createPassphraseVerifier(derivedKek);
    const initialDek = await generateProjectDek();
    const { wrappedDek, wrapIv } = await wrapProjectDek(initialDek, derivedKek);

    const auth = await api.register({
      name: input.name,
      email: input.email,
      password: input.password,
      vaultSalt,
      masterVerifier,
      initialProjectWrappedDek: wrappedDek,
      initialProjectWrapIv: wrapIv,
    });

    setSessionToken(auth.token);
    setUser(auth.user);
    setDemoPersonas([]);
    setKek(derivedKek);
    setSecretsCache({});
    setMembersCache({});
    setCliTokensCache({});
    setAuditCache({});
    setVaultLocked(false);
    await hydrateWorkspace(auth.token, derivedKek);
    notify(`Created encrypted workspace for ${auth.user.name}`);
  }

  if (booting) {
    return (
      <div className="min-h-screen flex flex-col items-center justify-center gap-2 bg-[#F8F9FA] dark:bg-[#090D12] text-sm text-slate-500 dark:text-slate-400">
        <div className="h-5 w-5 rounded-full border-2 border-teal-700 border-t-transparent animate-spin" />
        <span>Initializing zero-knowledge vault...</span>
      </div>
    );
  }

  if (bootError) {
    return (
      <div className="min-h-screen flex items-center justify-center p-6 bg-[#F8F9FA] dark:bg-[#090D12]">
        <div className="max-w-md rounded-xl border border-red-200 dark:border-red-900 bg-white dark:bg-[#11161D] p-6 space-y-2">
          <h1 className="text-base font-semibold text-slate-900 dark:text-slate-100">
            Unable to reach VaultEnv API
          </h1>
          <p className="text-xs text-slate-600 dark:text-slate-400">{bootError}</p>
        </div>
      </div>
    );
  }

  if (vaultLocked || !user || !sessionToken) {
    return (
      <AuthLockModal
        lockedUser={user}
        demoPersonas={demoPersonas}
        onUnlockWithPassphrase={handleUnlockWithPassphrase}
        onSignIn={handleSignIn}
        onRegister={handleRegister}
        onSelectDemoPersona={handleSwitchDemoPersona}
      />
    );
  }

  const canAddSecret =
    activeProject !== null &&
    activeSection === 'secrets' &&
    !forbiddenEnvError &&
    canWriteEnvironment(activeProject.role, activeProject.envScopes, activeEnv);

  const activeAuditData = activeProject
    ? auditCache[activeProject.id] ?? { logs: [], total: 0, hasMore: false }
    : { logs: [], total: 0, hasMore: false };

  return (
    <div className="min-h-screen flex bg-[#F8F9FA] dark:bg-[#090D12] text-slate-900 dark:text-slate-100">
      <Sidebar
        projects={projects}
        activeProjectId={activeProject?.id ?? null}
        activeSection={activeSection}
        user={user}
        mobileOpen={mobileNavOpen}
        collapsed={sidebarCollapsed}
        autoLockMinutes={autoLockMinutes}
        idleSecondsLeft={idleSecondsLeft}
        onToggleCollapsed={() => setSidebarCollapsed((c) => !c)}
        onChangeAutoLock={setAutoLockMinutes}
        onCloseMobile={() => setMobileNavOpen(false)}
        onSelectProject={(id) => {
          setActiveProjectId(id);
        }}
        onSelectSection={setActiveSection}
        onOpenNewProject={() => setNewProjectOpen(true)}
        onLockVault={handleLockVault}
      />

      <div className="flex-1 min-w-0 flex flex-col">
        {/* Top Bar */}
        <header className="sticky top-0 z-30 h-14 px-3 sm:px-6 flex items-center justify-between gap-2 sm:gap-4 border-b border-slate-200 dark:border-slate-800/90 bg-white/95 dark:bg-[#0F141B]/95 backdrop-blur-md">
          <div className="flex items-center gap-2 sm:gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileNavOpen(true)}
              aria-label="Open navigation menu"
              className="lg:hidden p-1.5 -ml-1 rounded-md text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 shrink-0"
            >
              <Menu className="h-5 w-5" aria-hidden="true" />
            </button>

            {/* Quick Mobile Project Switcher */}
            {projects.length > 0 && (
              <select
                aria-label="Switch active project"
                value={activeProject?.id ?? ''}
                onChange={(e) => setActiveProjectId(e.target.value)}
                className="lg:hidden max-w-[140px] sm:max-w-[200px] truncate px-2 py-1 rounded-md text-xs font-semibold border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#11161D] text-slate-900 dark:text-slate-100"
              >
                {projects.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name}
                  </option>
                ))}
              </select>
            )}

            <nav
              aria-label="Breadcrumb"
              className="hidden lg:flex items-center gap-2 text-sm min-w-0 truncate"
            >
              <span className="font-semibold text-slate-900 dark:text-slate-100 truncate">
                {activeProject?.name ?? 'Workspace'}
              </span>
              <span className="text-slate-300 dark:text-slate-600" aria-hidden="true">
                /
              </span>
              <span className="text-slate-600 dark:text-slate-400 whitespace-nowrap">
                {SECTION_LABELS[activeSection]}
              </span>
              {activeSection === 'secrets' && (
                <>
                  <span className="text-slate-300 dark:text-slate-600" aria-hidden="true">
                    /
                  </span>
                  <span className="text-slate-500 dark:text-slate-400 whitespace-nowrap">
                    {ENVIRONMENT_LABELS[activeEnv]}
                  </span>
                </>
              )}
            </nav>
          </div>

          <div className="flex items-center gap-1.5 sm:gap-2 shrink-0">
            <button
              type="button"
              onClick={() => setCommandPaletteOpen(true)}
              aria-label="Open command palette"
              title="Command palette (⌘K / Ctrl+K)"
              className="inline-flex items-center gap-2 px-2.5 py-1.5 rounded-md border border-slate-200 dark:border-slate-800 text-xs text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0"
            >
              <Search className="h-3.5 w-3.5" aria-hidden="true" />
              <span className="hidden md:inline">Quick jump</span>
              <kbd className="hidden sm:inline font-mono text-[10px] text-slate-400 dark:text-slate-500">
                ⌘K
              </kbd>
            </button>

            <button
              type="button"
              onClick={() => setShortcutsOpen(true)}
              aria-label="Keyboard shortcuts"
              title="Keyboard shortcuts (?)"
              className="hidden sm:inline-flex p-2 rounded-md border border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
            >
              <Keyboard className="h-4 w-4" aria-hidden="true" />
            </button>

            <button
              type="button"
              onClick={() => setDarkMode((d) => !d)}
              aria-label={darkMode ? 'Switch to light theme' : 'Switch to dark theme'}
              className="p-2 rounded-md border border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
            >
              {darkMode ? (
                <Sun className="h-4 w-4" aria-hidden="true" />
              ) : (
                <Moon className="h-4 w-4" aria-hidden="true" />
              )}
            </button>

            {canAddSecret && (
              <button
                type="button"
                onClick={() => setOpenAddTrigger((n) => n + 1)}
                className="inline-flex items-center gap-1.5 px-3 py-2 rounded-md text-xs font-medium bg-teal-700 text-white hover:bg-teal-800 transition-colors whitespace-nowrap shrink-0 shadow-xs"
              >
                <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                <span className="hidden sm:inline">Add Secret</span>
                <span className="sm:hidden">Add</span>
              </button>
            )}
          </div>
        </header>

        {/* Main Workspace Viewport */}
        <main className="flex-1 w-full max-w-[1260px] mx-auto px-3 sm:px-6 pt-5 pb-24 lg:pb-20 space-y-5">
          {activeProject ? (
            <>
              <div className="flex flex-col gap-1 sm:flex-row sm:items-baseline sm:justify-between pb-3 border-b border-slate-200/80 dark:border-slate-800/80">
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <h1 className="text-xl font-bold tracking-tight text-slate-900 dark:text-slate-100 truncate">
                      {activeSection === 'secrets'
                        ? `${activeProject.name} Secrets`
                        : `${activeProject.name} · ${SECTION_LABELS[activeSection]}`}
                    </h1>
                    {canManageMembers(activeProject.role) && (
                      <button
                        type="button"
                        onClick={openEditProjectModal}
                        aria-label="Edit project settings"
                        title="Edit project name, description, or delete"
                        className="p-1 rounded text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors shrink-0"
                      >
                        <Pencil className="h-3.5 w-3.5" aria-hidden="true" />
                      </button>
                    )}
                  </div>
                  {activeProject.description && (
                    <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                      {activeProject.description}
                    </p>
                  )}
                </div>

                <div className="text-xs text-slate-500 dark:text-slate-400 font-mono whitespace-nowrap">
                  {activeProject.slug} · {activeProject.memberCount} member
                  {activeProject.memberCount === 1 ? '' : 's'}
                </div>
              </div>

              {activeSection === 'secrets' && (
                <SecretsView
                  token={sessionToken}
                  project={activeProject}
                  projectDek={activeProjectDek}
                  environment={activeEnv}
                  secrets={activeEnvSecrets}
                  allProjectSecrets={activeAllSecrets}
                  loading={secretsLoading && !secretsCache[activeProject.id]}
                  forbiddenError={forbiddenEnvError}
                  openAddTrigger={openAddTrigger}
                  onChangeEnvironment={setActiveEnv}
                  onOpenDiff={() => setActiveSection('diff')}
                  onSaveSecret={handleSaveSecret}
                  onRenameSecret={handleRenameSecret}
                  onBulkImport={handleBulkImport}
                  onDeleteSecret={handleDeleteSecret}
                  onBulkDeleteSecrets={handleBulkDeleteSecrets}
                  onCopySecretValue={copySecretWithAutoClear}
                  onConsumeAddTrigger={() => setOpenAddTrigger(0)}
                  onNotify={notify}
                />
              )}

              {activeSection === 'diff' && (
                <Suspense fallback={<SectionFallback label="environment diff" />}>
                  <DiffView
                    project={activeProject}
                    allSecrets={activeAllSecrets}
                    loading={secretsLoading && !secretsCache[activeProject.id]}
                    onSyncSecrets={(targetEnv, entries) =>
                      handleBulkImport(entries, targetEnv, 'env_diff_sync')
                    }
                    onNotify={notify}
                  />
                </Suspense>
              )}

              {activeSection === 'access' && (
                <Suspense fallback={<SectionFallback label="team access" />}>
                  <AccessView
                    project={activeProject}
                    user={user}
                    members={membersCache[activeProject.id] ?? []}
                    demoPersonas={demoPersonas}
                    loading={membersLoading && !membersCache[activeProject.id]}
                    onInviteMember={handleInviteMember}
                    onUpdateMember={handleUpdateMember}
                    onRemoveMember={handleRemoveMember}
                    onSwitchDemoPersona={handleSwitchDemoPersona}
                  />
                </Suspense>
              )}

              {activeSection === 'cli' && (
                <Suspense fallback={<SectionFallback label="CLI sync" />}>
                  <CliSyncView
                    project={activeProject}
                    projectDek={activeProjectDek}
                    tokens={cliTokensCache[activeProject.id] ?? []}
                    loading={cliLoading && !cliTokensCache[activeProject.id]}
                    onCreateToken={handleCreateCliToken}
                    onRevokeToken={handleRevokeCliToken}
                    onAfterSync={async () => {
                      await Promise.all([
                        loadCliTokens(true),
                        loadProjectSecrets(activeProject.id, true),
                        refreshProjectsMetadata(),
                      ]);
                    }}
                    onNotify={notify}
                  />
                </Suspense>
              )}

              {activeSection === 'audit' && (
                <Suspense fallback={<SectionFallback label="audit log" />}>
                  <AuditView
                    logs={activeAuditData.logs}
                    total={activeAuditData.total}
                    hasMore={activeAuditData.hasMore}
                    loading={auditLoading && !auditCache[activeProject.id]}
                    loadingMore={auditLoadingMore}
                    projectSlug={activeProject.slug}
                    onLoadMore={handleLoadMoreAudit}
                  />
                </Suspense>
              )}
            </>
          ) : (
            <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#11161D] p-10 text-center space-y-3">
              <h1 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                No encrypted projects in this workspace yet
              </h1>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Create a new project vault to generate a fresh 256-bit AES-GCM encryption key.
              </p>
              <button
                type="button"
                onClick={() => setNewProjectOpen(true)}
                className="inline-flex items-center gap-1.5 px-4 py-2 rounded-md text-xs font-medium bg-teal-700 text-white hover:bg-teal-800"
              >
                <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                Create Project
              </button>
            </div>
          )}
        </main>
      </div>

      <MobileBottomNav activeSection={activeSection} onSelectSection={setActiveSection} />

      <Suspense fallback={null}>
        <CommandPalette
          open={commandPaletteOpen}
          onClose={() => setCommandPaletteOpen(false)}
          projects={projects}
          activeProjectId={activeProject?.id ?? null}
          secrets={activeEnvSecrets}
          allProjectSecrets={activeAllSecrets}
          darkMode={darkMode}
          canAddSecret={canAddSecret}
          onSelectProject={(id) => setActiveProjectId(id)}
          onSelectSection={setActiveSection}
          onSelectEnvironment={setActiveEnv}
          onAddSecret={() => setOpenAddTrigger((n) => n + 1)}
          onNewProject={() => setNewProjectOpen(true)}
          onToggleTheme={() => setDarkMode((d) => !d)}
          onOpenShortcuts={() => setShortcutsOpen(true)}
          onLockVault={handleLockVault}
          onCopySecret={(secret) => void copySecretWithAutoClear(secret.keyName, secret.value)}
        />
      </Suspense>

      {newProjectOpen && (
        <Suspense fallback={null}>
          <NewProjectModal
            open={newProjectOpen}
            onClose={() => setNewProjectOpen(false)}
            onCreate={handleCreateProject}
          />
        </Suspense>
      )}

      {shortcutsOpen && (
        <Suspense fallback={null}>
          <ShortcutsModal open={shortcutsOpen} onClose={() => setShortcutsOpen(false)} />
        </Suspense>
      )}

      {/* Edit / Delete Project Modal */}
      <Modal
        open={editProjectOpen && Boolean(activeProject)}
        onClose={() => setEditProjectOpen(false)}
        closeDisabled={editProjectSaving || deletingProject}
        ariaLabelledBy="edit-project-title"
        title="Project Settings"
        maxWidthClass="max-w-md"
      >
        {activeProject && (
          <div className="p-5 space-y-5">
            <form onSubmit={handleUpdateProject} className="space-y-4">
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                  Project Name
                </label>
                <input
                  type="text"
                  value={editProjectName}
                  onChange={(e) => setEditProjectName(e.target.value)}
                  maxLength={80}
                  required
                  className="w-full px-3 py-2 text-sm rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#0B0F14] text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-teal-700/30 focus:border-teal-700"
                />
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                  Description
                </label>
                <textarea
                  rows={3}
                  value={editProjectDesc}
                  onChange={(e) => setEditProjectDesc(e.target.value)}
                  maxLength={240}
                  placeholder="Short service summary..."
                  className="w-full px-3 py-2 text-sm rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#0B0F14] text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-teal-700/30 focus:border-teal-700 resize-none"
                />
              </div>

              {editProjectError && (
                <p className="text-xs text-red-600 dark:text-red-400">{editProjectError}</p>
              )}

              <div className="flex items-center justify-end gap-2">
                <button
                  type="button"
                  onClick={() => setEditProjectOpen(false)}
                  className="px-3 py-1.5 rounded-md text-xs font-medium text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={editProjectSaving}
                  className="px-4 py-1.5 rounded-md text-xs font-medium bg-teal-700 text-white hover:bg-teal-800 disabled:opacity-60 transition-colors"
                >
                  {editProjectSaving ? 'Saving...' : 'Save Changes'}
                </button>
              </div>
            </form>

            {activeProject.role === 'owner' && (
              <div className="pt-4 border-t border-red-200/80 dark:border-red-900/50 space-y-2.5">
                <div className="text-xs font-semibold text-red-700 dark:text-red-400">
                  Danger Zone
                </div>
                <p className="text-[11px] text-slate-500 dark:text-slate-400">
                  Type <code className="font-mono text-slate-800 dark:text-slate-200">{activeProject.slug}</code>{' '}
                  to permanently delete this project, all encrypted secrets, tokens, and audit logs.
                </p>
                <div className="flex items-center gap-2">
                  <input
                    type="text"
                    value={deleteConfirmSlug}
                    onChange={(e) => setDeleteConfirmSlug(e.target.value)}
                    placeholder={activeProject.slug}
                    aria-label="Confirm project slug to delete"
                    className="flex-1 min-w-0 px-2.5 py-1.5 text-xs font-mono rounded-md border border-red-200 dark:border-red-900/60 bg-white dark:bg-[#0B0F14] text-slate-900 dark:text-slate-100"
                  />
                  <button
                    type="button"
                    disabled={deletingProject || deleteConfirmSlug.trim() !== activeProject.slug}
                    onClick={handleDeleteActiveProject}
                    className="inline-flex items-center gap-1 px-3 py-1.5 rounded-md text-xs font-medium bg-red-600 text-white hover:bg-red-700 disabled:opacity-40 transition-colors whitespace-nowrap"
                  >
                    <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                    {deletingProject ? 'Deleting...' : 'Delete Project'}
                  </button>
                </div>
              </div>
            )}
          </div>
        )}
      </Modal>

      {/* Accessible Live Feedback Toast */}
      {toast && (
        <div
          role="status"
          aria-live="polite"
          className="fixed bottom-16 lg:bottom-5 left-1/2 -translate-x-1/2 z-50 max-w-[calc(100vw-2rem)] flex items-center gap-2.5 rounded-lg border border-slate-700/40 dark:border-slate-300/30 bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 pl-3.5 pr-2 py-2 text-xs font-medium shadow-xl animate-toast-in"
        >
          <span className="truncate">{toast.message}</span>
          {toast.hasClipboardAction && (
            <button
              type="button"
              onClick={clearClipboardNow}
              className="px-2 py-0.5 rounded bg-white/15 dark:bg-slate-900/15 hover:bg-white/25 dark:hover:bg-slate-900/25 text-[11px] font-medium shrink-0"
            >
              Clear now
            </button>
          )}
          <button
            type="button"
            onClick={() => setToast(null)}
            aria-label="Dismiss notification"
            className="p-0.5 rounded hover:bg-white/15 dark:hover:bg-slate-900/15 shrink-0"
          >
            <X className="h-3.5 w-3.5" aria-hidden="true" />
          </button>
        </div>
      )}
    </div>
  );
}
