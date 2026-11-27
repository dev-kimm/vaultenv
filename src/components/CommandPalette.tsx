import { useEffect, useMemo, useRef, useState } from 'react';
import {
  Copy,
  FileDiff,
  FolderLock,
  History,
  Keyboard,
  KeyRound,
  Lock,
  Moon,
  Plus,
  Search,
  Sun,
  Terminal,
  Users,
} from 'lucide-react';
import type { DecryptedSecret, Environment, NavSection, ProjectSummary } from '../types/vault';
import { ENVIRONMENT_LABELS, ENVIRONMENTS } from '../lib/rbac';

interface CommandItem {
  id: string;
  group: 'Actions' | 'Navigation' | 'Projects' | 'Environments' | 'Secrets';
  label: string;
  hint?: string;
  icon: typeof Search;
  run: () => void;
}

interface CommandPaletteProps {
  open: boolean;
  onClose: () => void;
  projects: ProjectSummary[];
  activeProjectId: string | null;
  secrets: DecryptedSecret[];
  allProjectSecrets: Record<Environment, DecryptedSecret[]>;
  darkMode: boolean;
  canAddSecret: boolean;
  onSelectProject: (id: string) => void;
  onSelectSection: (section: NavSection) => void;
  onSelectEnvironment: (env: Environment) => void;
  onAddSecret: () => void;
  onNewProject: () => void;
  onToggleTheme: () => void;
  onOpenShortcuts: () => void;
  onLockVault: () => void;
  onCopySecret: (secret: DecryptedSecret) => void;
}

export function CommandPalette({
  open,
  onClose,
  projects,
  activeProjectId,
  secrets,
  allProjectSecrets,
  darkMode,
  canAddSecret,
  onSelectProject,
  onSelectSection,
  onSelectEnvironment,
  onAddSecret,
  onNewProject,
  onToggleTheme,
  onOpenShortcuts,
  onLockVault,
  onCopySecret,
}: CommandPaletteProps) {
  const [query, setQuery] = useState('');
  const [selectedIndex, setSelectedIndex] = useState(0);
  const inputRef = useRef<HTMLInputElement | null>(null);
  const listRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (open) {
      setQuery('');
      setSelectedIndex(0);
      window.setTimeout(() => inputRef.current?.focus(), 10);
    }
  }, [open]);

  const items = useMemo<CommandItem[]>(() => {
    const list: CommandItem[] = [];

    if (canAddSecret) {
      list.push({
        id: 'act-add-secret',
        group: 'Actions',
        label: 'Add Encrypted Secret',
        hint: 'Shortcut: N',
        icon: Plus,
        run: () => {
          onSelectSection('secrets');
          onAddSecret();
        },
      });
    }

    list.push(
      {
        id: 'act-new-project',
        group: 'Actions',
        label: 'Create New Encrypted Project',
        hint: 'Generates fresh AES-256 DEK',
        icon: FolderLock,
        run: onNewProject,
      },
      {
        id: 'act-toggle-theme',
        group: 'Actions',
        label: darkMode ? 'Switch to Light Theme' : 'Switch to Dark Theme',
        hint: 'Appearance',
        icon: darkMode ? Sun : Moon,
        run: onToggleTheme,
      },
      {
        id: 'act-shortcuts',
        group: 'Actions',
        label: 'View Keyboard Shortcuts',
        hint: 'Shortcut: ?',
        icon: Keyboard,
        run: onOpenShortcuts,
      },
      {
        id: 'act-lock-vault',
        group: 'Actions',
        label: 'Lock Vault & Clear Keys',
        hint: 'Security',
        icon: Lock,
        run: onLockVault,
      }
    );

    const navDefs: Array<[NavSection, string, string, typeof KeyRound]> = [
      ['secrets', 'Go to Secrets', '1', KeyRound],
      ['diff', 'Go to Environment Diff & Matrix', '2', FileDiff],
      ['access', 'Go to Access & Roles', '3', Users],
      ['cli', 'Go to CLI Sync & Tokens', '4', Terminal],
      ['audit', 'Go to Audit Log', '5', History],
    ];
    for (const [sec, label, keyHint, icon] of navDefs) {
      list.push({
        id: `nav-${sec}`,
        group: 'Navigation',
        label,
        hint: `Shortcut: ${keyHint}`,
        icon,
        run: () => onSelectSection(sec),
      });
    }

    for (const env of ENVIRONMENTS) {
      list.push({
        id: `env-${env}`,
        group: 'Environments',
        label: `Switch Environment: ${ENVIRONMENT_LABELS[env]}`,
        icon: KeyRound,
        run: () => {
          onSelectSection('secrets');
          onSelectEnvironment(env);
        },
      });
    }

    for (const proj of projects) {
      list.push({
        id: `proj-${proj.id}`,
        group: 'Projects',
        label: proj.name,
        hint: proj.id === activeProjectId ? 'Current project' : proj.slug,
        icon: FolderLock,
        run: () => onSelectProject(proj.id),
      });
    }

    const seenSecretIds = new Set<string>();
    const combinedSecrets = [
      ...secrets,
      ...ENVIRONMENTS.flatMap((env) => allProjectSecrets[env] ?? []),
    ];
    for (const secret of combinedSecrets) {
      if (seenSecretIds.has(secret.id)) continue;
      seenSecretIds.add(secret.id);
      list.push({
        id: `sec-${secret.id}`,
        group: 'Secrets',
        label: `Copy ${secret.keyName}`,
        hint: `${ENVIRONMENT_LABELS[secret.environment]} · v${secret.version}`,
        icon: Copy,
        run: () => onCopySecret(secret),
      });
    }

    return list;
  }, [
    canAddSecret,
    darkMode,
    projects,
    activeProjectId,
    secrets,
    allProjectSecrets,
    onAddSecret,
    onNewProject,
    onToggleTheme,
    onOpenShortcuts,
    onLockVault,
    onSelectSection,
    onSelectEnvironment,
    onSelectProject,
    onCopySecret,
  ]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return items.slice(0, 14);
    return items
      .filter(
        (item) =>
          item.label.toLowerCase().includes(q) ||
          item.group.toLowerCase().includes(q) ||
          (item.hint ?? '').toLowerCase().includes(q)
      )
      .slice(0, 18);
  }, [items, query]);

  useEffect(() => {
    setSelectedIndex(0);
  }, [query]);

  useEffect(() => {
    if (!open || !listRef.current) return;
    const activeEl = listRef.current.children[selectedIndex] as HTMLElement | undefined;
    activeEl?.scrollIntoView({ block: 'nearest' });
  }, [open, selectedIndex]);

  if (!open) return null;

  function execute(item: CommandItem | undefined) {
    if (!item) return;
    onClose();
    item.run();
  }

  function handleKeyDown(e: React.KeyboardEvent) {
    if (e.key === 'Escape') {
      e.preventDefault();
      onClose();
    } else if (e.key === 'ArrowDown') {
      e.preventDefault();
      setSelectedIndex((i) => (filtered.length ? (i + 1) % filtered.length : 0));
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      setSelectedIndex((i) =>
        filtered.length ? (i - 1 + filtered.length) % filtered.length : 0
      );
    } else if (e.key === 'Enter') {
      e.preventDefault();
      execute(filtered[selectedIndex]);
    }
  }

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center pt-[10vh] sm:pt-[12vh] px-3 sm:px-4 bg-slate-950/60 backdrop-blur-[2px]"
      role="dialog"
      aria-modal="true"
      aria-label="Command palette"
      onClick={onClose}
    >
      <div
        className="w-full max-w-xl rounded-xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#11161D] shadow-2xl overflow-hidden animate-modal-in"
        onClick={(e) => e.stopPropagation()}
        onKeyDown={handleKeyDown}
      >
        <div className="flex items-center gap-2.5 px-4 py-3 border-b border-slate-200 dark:border-slate-800">
          <Search className="h-4 w-4 text-slate-400 shrink-0" aria-hidden="true" />
          <input
            ref={inputRef}
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            aria-label="Search commands, projects, or secrets"
            placeholder="Jump to project, view, action, or copy a secret across envs..."
            className="flex-1 bg-transparent text-sm text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none"
          />
          <kbd className="hidden sm:inline-block px-1.5 py-0.5 text-[10px] font-mono text-slate-400 border border-slate-200 dark:border-slate-700 rounded">
            ESC
          </kbd>
        </div>

        <div
          ref={listRef}
          className="max-h-80 overflow-y-auto thin-scrollbar py-1.5"
          role="listbox"
          aria-label="Command results"
        >
          {filtered.length === 0 ? (
            <div className="py-8 px-4 text-center text-xs text-slate-500 dark:text-slate-400">
              No matching commands or keys for &ldquo;{query}&rdquo;
            </div>
          ) : (
            filtered.map((item, idx) => {
              const Icon = item.icon;
              const isActive = idx === selectedIndex;
              return (
                <button
                  key={item.id}
                  type="button"
                  role="option"
                  aria-selected={isActive}
                  onMouseEnter={() => setSelectedIndex(idx)}
                  onClick={() => execute(item)}
                  className={`w-full flex items-center justify-between gap-3 px-4 py-2.5 text-left transition-colors ${
                    isActive
                      ? 'bg-teal-700/10 dark:bg-teal-400/15 text-teal-900 dark:text-teal-200'
                      : 'text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800/50'
                  }`}
                >
                  <span className="flex items-center gap-2.5 min-w-0">
                    <Icon
                      className={`h-4 w-4 shrink-0 ${
                        isActive ? 'text-teal-700 dark:text-teal-400' : 'text-slate-400'
                      }`}
                      aria-hidden="true"
                    />
                    <span
                      className={`text-[13px] truncate ${
                        item.group === 'Secrets' ? 'font-mono' : 'font-medium'
                      }`}
                    >
                      {item.label}
                    </span>
                  </span>
                  <span className="text-[11px] text-slate-400 dark:text-slate-500 whitespace-nowrap shrink-0">
                    {item.hint ?? item.group}
                  </span>
                </button>
              );
            })
          )}
        </div>

        <div className="flex items-center justify-between px-4 py-2 border-t border-slate-100 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-900/40 text-[11px] text-slate-400 dark:text-slate-500">
          <span>↑ ↓ to navigate · Enter to run</span>
          <span className="font-mono">⌘K / Ctrl+K</span>
        </div>
      </div>
    </div>
  );
}
