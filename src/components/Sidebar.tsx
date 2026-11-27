import { useState } from 'react';
import {
  ChevronLeft,
  ChevronRight,
  Clock,
  FileDiff,
  FolderLock,
  History,
  KeyRound,
  Lock,
  Plus,
  Search,
  ShieldCheck,
  Terminal,
  Users,
  X,
} from 'lucide-react';
import type { NavSection, ProjectSummary, UserProfile } from '../types/vault';
import { ROLE_LABELS } from '../lib/rbac';
import { Avatar } from './Avatar';

interface SidebarProps {
  projects: ProjectSummary[];
  activeProjectId: string | null;
  activeSection: NavSection;
  user: UserProfile;
  mobileOpen: boolean;
  collapsed: boolean;
  autoLockMinutes: number;
  idleSecondsLeft: number | null;
  onToggleCollapsed: () => void;
  onChangeAutoLock: (minutes: number) => void;
  onCloseMobile: () => void;
  onSelectProject: (projectId: string) => void;
  onSelectSection: (section: NavSection) => void;
  onOpenNewProject: () => void;
  onLockVault: () => void;
}

const NAV_ITEMS: Array<{ id: NavSection; label: string; shortcut: string; icon: typeof KeyRound }> = [
  { id: 'secrets', label: 'Secrets', shortcut: '1', icon: KeyRound },
  { id: 'diff', label: 'Environment Diff', shortcut: '2', icon: FileDiff },
  { id: 'access', label: 'Access & Roles', shortcut: '3', icon: Users },
  { id: 'cli', label: 'CLI Sync', shortcut: '4', icon: Terminal },
  { id: 'audit', label: 'Audit Log', shortcut: '5', icon: History },
];

export function Sidebar({
  projects,
  activeProjectId,
  activeSection,
  user,
  mobileOpen,
  collapsed,
  autoLockMinutes,
  idleSecondsLeft,
  onToggleCollapsed,
  onChangeAutoLock,
  onCloseMobile,
  onSelectProject,
  onSelectSection,
  onOpenNewProject,
  onLockVault,
}: SidebarProps) {
  const [projectSearch, setProjectSearch] = useState('');
  const activeProject = projects.find((p) => p.id === activeProjectId) ?? projects[0] ?? null;

  const filteredProjects = projectSearch.trim()
    ? projects.filter(
        (p) =>
          p.name.toLowerCase().includes(projectSearch.trim().toLowerCase()) ||
          p.slug.toLowerCase().includes(projectSearch.trim().toLowerCase())
      )
    : projects;

  const formatCountdown = (secs: number | null) => {
    if (secs === null) return '';
    const m = Math.floor(secs / 60);
    const s = secs % 60;
    return `${m}:${String(s).padStart(2, '0')}`;
  };

  const renderContent = (isCollapsed: boolean) => (
    <div className="flex h-full flex-col bg-white dark:bg-[#0F141B] border-r border-slate-200 dark:border-slate-800/90 select-none">
      {/* Brand header */}
      <div
        className={`flex h-14 items-center border-b border-slate-200 dark:border-slate-800/90 ${
          isCollapsed ? 'justify-center px-2' : 'justify-between px-4'
        }`}
      >
        <div className="flex items-center gap-2.5 min-w-0">
          <div className="flex h-7 w-7 shrink-0 items-center justify-center rounded-md bg-teal-700 text-white shadow-xs">
            <ShieldCheck className="h-4 w-4" aria-hidden="true" />
          </div>
          {!isCollapsed && (
            <span className="font-display text-[15px] font-bold tracking-tight text-slate-900 dark:text-slate-100 whitespace-nowrap">
              VaultEnv
            </span>
          )}
        </div>

        <button
          type="button"
          onClick={onCloseMobile}
          aria-label="Close navigation menu"
          className="lg:hidden p-1.5 rounded-md text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
        >
          <X className="h-4 w-4" />
        </button>

        {!isCollapsed && (
          <button
            type="button"
            onClick={onToggleCollapsed}
            aria-label="Collapse sidebar"
            title="Collapse sidebar"
            className="hidden lg:inline-flex p-1.5 rounded-md text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
          >
            <ChevronLeft className="h-4 w-4" aria-hidden="true" />
          </button>
        )}
      </div>

      {isCollapsed && (
        <div className="hidden lg:flex justify-center pt-2.5">
          <button
            type="button"
            onClick={onToggleCollapsed}
            aria-label="Expand sidebar"
            title="Expand sidebar"
            className="p-1.5 rounded-md text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
          >
            <ChevronRight className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>
      )}

      {/* Projects list */}
      <div
        className={`pt-3.5 pb-3 border-b border-slate-200/80 dark:border-slate-800/80 ${
          isCollapsed ? 'px-2' : 'px-3'
        }`}
      >
        {!isCollapsed ? (
          <>
            <div className="flex items-center justify-between px-2 mb-2">
              <span className="text-[11px] font-semibold uppercase tracking-wider text-slate-400 dark:text-slate-500">
                Projects ({projects.length})
              </span>
              <button
                type="button"
                onClick={() => {
                  onOpenNewProject();
                  onCloseMobile();
                }}
                aria-label="Create new project"
                className="inline-flex items-center gap-1 text-xs font-medium text-teal-700 dark:text-teal-400 hover:text-teal-800 dark:hover:text-teal-300 transition-colors whitespace-nowrap"
              >
                <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                New
              </button>
            </div>

            {projects.length > 3 && (
              <div className="relative mb-2 px-0.5">
                <Search
                  className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 h-3.5 w-3.5 text-slate-400"
                  aria-hidden="true"
                />
                <input
                  type="search"
                  value={projectSearch}
                  onChange={(e) => setProjectSearch(e.target.value)}
                  aria-label="Filter projects"
                  placeholder="Filter projects..."
                  className="w-full pl-7 pr-2.5 py-1 text-xs rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50/80 dark:bg-[#0B0F14] text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-1 focus:ring-teal-700/40"
                />
              </div>
            )}
          </>
        ) : (
          <div className="flex justify-center mb-1.5">
            <button
              type="button"
              onClick={onOpenNewProject}
              title="New encrypted project"
              aria-label="Create new project"
              className="p-2 rounded-md text-teal-700 dark:text-teal-400 hover:bg-teal-700/10 transition-colors"
            >
              <Plus className="h-4 w-4" aria-hidden="true" />
            </button>
          </div>
        )}

        <div className="space-y-0.5 max-h-48 overflow-y-auto thin-scrollbar" role="list" aria-label="Projects">
          {filteredProjects.map((proj) => {
            const isSelected = proj.id === activeProject?.id;
            const totalCount =
              proj.counts.development + proj.counts.staging + proj.counts.production;
            return (
              <button
                key={proj.id}
                type="button"
                title={isCollapsed ? `${proj.name} (${totalCount})` : undefined}
                onClick={() => {
                  onSelectProject(proj.id);
                  onCloseMobile();
                }}
                aria-current={isSelected ? 'page' : undefined}
                className={`w-full flex items-center ${
                  isCollapsed ? 'justify-center px-2 py-2' : 'justify-between gap-2 px-2.5 py-2'
                } rounded-md text-left text-[13px] transition-colors ${
                  isSelected
                    ? 'bg-slate-100 dark:bg-slate-800/90 text-slate-900 dark:text-slate-100 font-semibold'
                    : 'text-slate-600 dark:text-slate-400 hover:bg-slate-50 dark:hover:bg-slate-800/50 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                <span className="flex items-center gap-2 min-w-0">
                  <FolderLock
                    className={`h-3.5 w-3.5 shrink-0 ${
                      isSelected ? 'text-teal-700 dark:text-teal-400' : 'text-slate-400 dark:text-slate-500'
                    }`}
                    aria-hidden="true"
                  />
                  {!isCollapsed && <span className="truncate">{proj.name}</span>}
                </span>
                {!isCollapsed && (
                  <span className="font-mono text-[11px] tabular-nums text-slate-400 dark:text-slate-500 shrink-0">
                    {totalCount}
                  </span>
                )}
              </button>
            );
          })}
        </div>
      </div>

      {/* Workspace Navigation */}
      <nav
        className={`flex-1 py-4 space-y-0.5 overflow-y-auto thin-scrollbar ${
          isCollapsed ? 'px-2' : 'px-3'
        }`}
        aria-label="Workspace sections"
      >
        {!isCollapsed && (
          <div className="px-2 mb-2 text-[11px] font-semibold uppercase tracking-wider text-slate-400 dark:text-slate-500">
            Workspace
          </div>
        )}
        {NAV_ITEMS.map((item) => {
          const Icon = item.icon;
          const active = activeSection === item.id;
          return (
            <button
              key={item.id}
              type="button"
              title={isCollapsed ? `${item.label} (${item.shortcut})` : undefined}
              onClick={() => {
                onSelectSection(item.id);
                onCloseMobile();
              }}
              aria-current={active ? 'page' : undefined}
              className={`w-full flex items-center ${
                isCollapsed ? 'justify-center px-2 py-2.5' : 'justify-between gap-2 px-2.5 py-2'
              } rounded-md text-[13px] font-medium transition-colors whitespace-nowrap ${
                active
                  ? 'bg-teal-700/10 dark:bg-teal-400/12 text-teal-800 dark:text-teal-300'
                  : 'text-slate-600 dark:text-slate-400 hover:bg-slate-50 dark:hover:bg-slate-800/50 hover:text-slate-900 dark:hover:text-slate-200'
              }`}
            >
              <span className="flex items-center gap-2.5 min-w-0">
                <Icon
                  className={`h-4 w-4 shrink-0 ${
                    active ? 'text-teal-700 dark:text-teal-400' : 'text-slate-400 dark:text-slate-500'
                  }`}
                  aria-hidden="true"
                />
                {!isCollapsed && <span>{item.label}</span>}
              </span>
              {!isCollapsed && (
                <kbd className="hidden xl:inline-block font-mono text-[10px] text-slate-400 dark:text-slate-600">
                  {item.shortcut}
                </kbd>
              )}
            </button>
          );
        })}
      </nav>

      {/* Security & Account Footer */}
      <div className={`p-3 border-t border-slate-200 dark:border-slate-800/90 space-y-2.5`}>
        {!isCollapsed && (
          <div className="flex items-center justify-between gap-2 px-1 py-1 rounded-md bg-slate-50 dark:bg-[#0B0F14] border border-slate-200/70 dark:border-slate-800/80 text-[11px]">
            <span className="inline-flex items-center gap-1.5 text-slate-600 dark:text-slate-300">
              <Clock className="h-3 w-3 text-teal-700 dark:text-teal-400" aria-hidden="true" />
              <span>Auto-lock</span>
            </span>
            <div className="flex items-center gap-1.5">
              {autoLockMinutes > 0 && idleSecondsLeft !== null && (
                <span className="font-mono tabular-nums text-[10px] text-slate-400 dark:text-slate-500">
                  {formatCountdown(idleSecondsLeft)}
                </span>
              )}
              <select
                aria-label="Auto-lock idle timeout"
                value={autoLockMinutes}
                onChange={(e) => onChangeAutoLock(Number(e.target.value))}
                className="bg-transparent font-medium text-slate-700 dark:text-slate-200 focus:outline-none cursor-pointer"
              >
                <option value={5} className="bg-white dark:bg-[#11161D]">
                  5m
                </option>
                <option value={15} className="bg-white dark:bg-[#11161D]">
                  15m
                </option>
                <option value={30} className="bg-white dark:bg-[#11161D]">
                  30m
                </option>
                <option value={0} className="bg-white dark:bg-[#11161D]">
                  Off
                </option>
              </select>
            </div>
          </div>
        )}

        <div className={`flex items-center ${isCollapsed ? 'justify-center' : 'gap-2.5 px-1'}`}>
          <Avatar name={user.name} avatarKey={user.avatarKey} size="md" />
          {!isCollapsed && (
            <div className="min-w-0 flex-1">
              <div className="text-[13px] font-medium text-slate-900 dark:text-slate-100 truncate">
                {user.name}
              </div>
              <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                {activeProject ? ROLE_LABELS[activeProject.role] : 'Member'} · {user.email}
              </div>
            </div>
          )}
        </div>

        <button
          type="button"
          title={isCollapsed ? 'Lock Vault & Accounts' : undefined}
          onClick={() => {
            onLockVault();
            onCloseMobile();
          }}
          className={`w-full inline-flex items-center justify-center gap-2 ${
            isCollapsed ? 'p-2' : 'px-3 py-1.5'
          } rounded-md text-xs font-medium text-slate-700 dark:text-slate-300 bg-slate-100 dark:bg-slate-800/80 hover:bg-slate-200/80 dark:hover:bg-slate-700/80 transition-colors whitespace-nowrap`}
        >
          <Lock className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          {!isCollapsed && <span>Lock Vault &amp; Accounts</span>}
        </button>
      </div>
    </div>
  );

  return (
    <>
      {/* Desktop sidebar */}
      <aside
        className={`hidden lg:block shrink-0 h-screen sticky top-0 transition-[width] duration-150 ${
          collapsed ? 'w-[68px]' : 'w-64'
        }`}
      >
        {renderContent(collapsed)}
      </aside>

      {/* Mobile slide-over */}
      {mobileOpen && (
        <div className="lg:hidden fixed inset-0 z-50 flex">
          <div
            className="fixed inset-0 bg-slate-950/55 backdrop-blur-[2px]"
            onClick={onCloseMobile}
            aria-hidden="true"
          />
          <aside className="relative z-10 w-72 max-w-[85vw] h-full">{renderContent(false)}</aside>
        </div>
      )}
    </>
  );
}
