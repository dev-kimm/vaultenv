import { useDeferredValue, useMemo, useState } from 'react';
import {
  Check,
  ChevronDown,
  ChevronUp,
  Search,
  Shield,
  Trash2,
  UserCheck,
  UserPlus,
} from 'lucide-react';
import type {
  DemoPersonaSummary,
  Environment,
  ProjectMember,
  ProjectRole,
  ProjectSummary,
  UserProfile,
} from '../types/vault';
import {
  canManageMembers,
  defaultEnvScopesForRole,
  ENVIRONMENT_LABELS,
  ENVIRONMENTS,
  ROLE_DESCRIPTIONS,
  ROLE_LABELS,
} from '../lib/rbac';
import { formatRelativeTime } from '../lib/format';
import { Avatar } from './Avatar';
import { Modal } from './Modal';

interface AccessViewProps {
  project: ProjectSummary;
  user: UserProfile;
  members: ProjectMember[];
  demoPersonas: DemoPersonaSummary[];
  loading: boolean;
  onInviteMember: (payload: {
    email: string;
    name: string;
    role: ProjectRole;
    envScopes: Environment[];
  }) => Promise<void>;
  onUpdateMember: (
    userId: string,
    payload: { role: ProjectRole; envScopes: Environment[] }
  ) => Promise<void>;
  onRemoveMember: (userId: string) => Promise<void>;
  onSwitchDemoPersona: (email: string) => Promise<void>;
}

const ROLES: ProjectRole[] = ['owner', 'admin', 'developer', 'viewer'];

const SHORT_ENV_LABELS: Record<Environment, string> = {
  development: 'Dev',
  staging: 'Staging',
  production: 'Prod',
};

const CAPABILITY_ROWS: Array<{
  label: string;
  owner: boolean;
  admin: boolean;
  developer: boolean;
  viewer: boolean;
}> = [
  { label: 'Read decrypted secrets in scoped envs', owner: true, admin: true, developer: true, viewer: true },
  { label: 'Add, edit, promote & delete secrets', owner: true, admin: true, developer: true, viewer: false },
  { label: 'Issue & revoke scoped CLI tokens', owner: true, admin: true, developer: true, viewer: false },
  { label: 'Invite members & adjust env scopes', owner: true, admin: true, developer: false, viewer: false },
  { label: 'Promote Owners & delete project', owner: true, admin: false, developer: false, viewer: false },
];

export function AccessView({
  project,
  user,
  members,
  demoPersonas,
  loading,
  onInviteMember,
  onUpdateMember,
  onRemoveMember,
  onSwitchDemoPersona,
}: AccessViewProps) {
  const canManage = canManageMembers(project.role);

  const [search, setSearch] = useState('');
  const deferredSearch = useDeferredValue(search);
  const [roleFilter, setRoleFilter] = useState<ProjectRole | 'all'>('all');
  const [showMatrix, setShowMatrix] = useState(false);

  const [inviteOpen, setInviteOpen] = useState(false);
  const [inviteEmail, setInviteEmail] = useState('');
  const [inviteName, setInviteName] = useState('');
  const [inviteRole, setInviteRole] = useState<ProjectRole>('developer');
  const [inviteScopes, setInviteScopes] = useState<Environment[]>(['development', 'staging']);
  const [inviteError, setInviteError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [switchingEmail, setSwitchingEmail] = useState<string | null>(null);
  const [confirmRemove, setConfirmRemove] = useState<ProjectMember | null>(null);
  const [removing, setRemoving] = useState(false);

  const filteredMembers = useMemo(() => {
    const q = deferredSearch.trim().toLowerCase();
    return members.filter((m) => {
      if (roleFilter !== 'all' && m.role !== roleFilter) return false;
      if (!q) return true;
      return (
        m.name.toLowerCase().includes(q) ||
        m.email.toLowerCase().includes(q) ||
        m.title.toLowerCase().includes(q)
      );
    });
  }, [members, deferredSearch, roleFilter]);

  function toggleInviteScope(env: Environment) {
    setInviteScopes((prev) =>
      prev.includes(env) ? prev.filter((e) => e !== env) : [...prev, env]
    );
  }

  async function handleInviteSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!inviteEmail.trim()) {
      setInviteError('Email address is required.');
      return;
    }
    const scopes = inviteRole === 'owner' ? [...ENVIRONMENTS] : inviteScopes;
    if (scopes.length === 0) {
      setInviteError('Select at least one environment scope.');
      return;
    }
    setSubmitting(true);
    setInviteError(null);
    try {
      await onInviteMember({
        email: inviteEmail.trim(),
        name: inviteName.trim(),
        role: inviteRole,
        envScopes: scopes,
      });
      setInviteOpen(false);
      setInviteEmail('');
      setInviteName('');
      setInviteRole('developer');
      setInviteScopes(['development', 'staging']);
    } catch (err) {
      setInviteError(err instanceof Error ? err.message : 'Failed to invite member.');
    } finally {
      setSubmitting(false);
    }
  }

  async function handleToggleMemberScope(member: ProjectMember, env: Environment) {
    if (!canManage || member.role === 'owner') return;
    const nextScopes = member.envScopes.includes(env)
      ? member.envScopes.filter((e) => e !== env)
      : [...member.envScopes, env];
    if (nextScopes.length === 0) return;
    await onUpdateMember(member.userId, { role: member.role, envScopes: nextScopes });
  }

  async function handleRoleChange(member: ProjectMember, nextRole: ProjectRole) {
    if (!canManage) return;
    const nextScopes =
      nextRole === 'owner'
        ? [...ENVIRONMENTS]
        : member.envScopes.length > 0
          ? member.envScopes
          : defaultEnvScopesForRole(nextRole);
    await onUpdateMember(member.userId, { role: nextRole, envScopes: nextScopes });
  }

  return (
    <div className="space-y-5">
      {/* Header row */}
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
            Role-Based Access Control
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            {members.length} team member{members.length === 1 ? '' : 's'} · Enforced server-side on
            every secret read, write, and CLI token request.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => setShowMatrix((v) => !v)}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#11161D] text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap"
          >
            <Shield className="h-3.5 w-3.5 text-teal-700 dark:text-teal-400" aria-hidden="true" />
            Permission Matrix
            {showMatrix ? (
              <ChevronUp className="h-3.5 w-3.5" aria-hidden="true" />
            ) : (
              <ChevronDown className="h-3.5 w-3.5" aria-hidden="true" />
            )}
          </button>

          {canManage && (
            <button
              type="button"
              onClick={() => {
                setInviteError(null);
                setInviteOpen(true);
              }}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-md text-xs font-medium bg-teal-700 text-white hover:bg-teal-800 transition-colors whitespace-nowrap"
            >
              <UserPlus className="h-3.5 w-3.5" aria-hidden="true" />
              Invite Member
            </button>
          )}
        </div>
      </div>

      {/* Collapsible Role Capability Matrix */}
      {showMatrix && (
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#11161D] overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50/80 dark:bg-slate-900/50 text-slate-500 dark:text-slate-400">
                  <th className="py-2.5 pl-4 pr-3 font-medium">Capability</th>
                  {ROLES.map((r) => (
                    <th key={r} className="py-2.5 px-3 text-center font-medium">
                      {ROLE_LABELS[r]}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                {CAPABILITY_ROWS.map((row) => (
                  <tr key={row.label}>
                    <td className="py-2.5 pl-4 pr-3 text-slate-700 dark:text-slate-300">
                      {row.label}
                    </td>
                    {ROLES.map((r) => (
                      <td key={r} className="py-2.5 px-3 text-center">
                        {row[r] ? (
                          <Check
                            className="h-3.5 w-3.5 mx-auto text-emerald-600 dark:text-emerald-400"
                            aria-label="Allowed"
                          />
                        ) : (
                          <span className="text-slate-300 dark:text-slate-600">—</span>
                        )}
                      </td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Search & Role Filter */}
      <div className="flex flex-col gap-2.5 sm:flex-row sm:items-center sm:justify-between">
        <div className="relative flex-1 max-w-sm">
          <Search
            className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 h-3.5 w-3.5 text-slate-400"
            aria-hidden="true"
          />
          <input
            type="search"
            data-global-search="true"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            aria-label="Filter team members"
            placeholder="Filter by name, email, or title..."
            className="w-full pl-8 pr-3 py-1.5 text-xs rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#11161D] text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-teal-700/30"
          />
        </div>

        <div
          className="inline-flex items-center p-1 rounded-lg bg-slate-100 dark:bg-slate-800/80 border border-slate-200/80 dark:border-slate-700/80 max-w-full overflow-x-auto self-start sm:self-auto"
          role="tablist"
          aria-label="Filter members by role"
        >
          {(['all', ...ROLES] as const).map((r) => (
            <button
              key={r}
              type="button"
              role="tab"
              aria-selected={roleFilter === r}
              onClick={() => setRoleFilter(r)}
              className={`px-2.5 py-1 rounded-md text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                roleFilter === r
                  ? 'bg-white dark:bg-[#11161D] text-slate-900 dark:text-slate-100 shadow-xs'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
              }`}
            >
              {r === 'all' ? 'All' : ROLE_LABELS[r]}
            </button>
          ))}
        </div>
      </div>

      {/* Members Directory */}
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#11161D] overflow-hidden">
        {loading ? (
          <div className="p-6 text-xs text-slate-500">Loading project members...</div>
        ) : filteredMembers.length === 0 ? (
          <div className="py-10 px-6 text-center text-xs text-slate-500 dark:text-slate-400">
            No members match your filter.
          </div>
        ) : (
          <>
            {/* Mobile Member Cards */}
            <div className="sm:hidden divide-y divide-slate-100 dark:divide-slate-800/80">
              {filteredMembers.map((member) => {
                const isSelf = member.userId === user.id;
                return (
                  <div key={member.userId} className="p-4 space-y-3">
                    <div className="flex items-start justify-between gap-2">
                      <div className="flex items-center gap-2.5 min-w-0">
                        <Avatar name={member.name} avatarKey={member.avatarKey} size="md" />
                        <div className="min-w-0">
                          <div className="text-[13px] font-medium text-slate-900 dark:text-slate-100 truncate">
                            {member.name}
                            {isSelf && (
                              <span className="ml-1.5 text-xs font-normal text-teal-700 dark:text-teal-400">
                                (You)
                              </span>
                            )}
                          </div>
                          <div className="text-xs text-slate-500 dark:text-slate-400 truncate">
                            {member.email}
                          </div>
                        </div>
                      </div>

                      {canManage && !isSelf && member.role !== 'owner' && (
                        <button
                          type="button"
                          onClick={() => setConfirmRemove(member)}
                          aria-label={`Remove ${member.name}`}
                          className="p-1.5 rounded-md text-slate-400 hover:text-red-600 dark:hover:text-red-400"
                        >
                          <Trash2 className="h-4 w-4" aria-hidden="true" />
                        </button>
                      )}
                    </div>

                    <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                      {canManage && !(isSelf && member.role === 'owner') ? (
                        <select
                          aria-label={`Role for ${member.name}`}
                          value={member.role}
                          onChange={(e) =>
                            handleRoleChange(member, e.target.value as ProjectRole)
                          }
                          className="px-2.5 py-1 rounded-md text-xs font-medium border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#0B0F14] text-slate-900 dark:text-slate-100"
                        >
                          {ROLES.filter((r) => r !== 'owner' || project.role === 'owner').map(
                            (r) => (
                              <option key={r} value={r}>
                                {ROLE_LABELS[r]}
                              </option>
                            )
                          )}
                        </select>
                      ) : (
                        <span className="text-xs font-medium text-slate-800 dark:text-slate-200">
                          {ROLE_LABELS[member.role]}
                        </span>
                      )}

                      <div className="flex items-center gap-3">
                        {ENVIRONMENTS.map((env) => {
                          const checked =
                            member.role === 'owner' || member.envScopes.includes(env);
                          const disabled = !canManage || member.role === 'owner';
                          return (
                            <label
                              key={env}
                              className={`inline-flex items-center gap-1.5 text-xs ${
                                disabled
                                  ? 'text-slate-500 dark:text-slate-400'
                                  : 'text-slate-700 dark:text-slate-300'
                              }`}
                            >
                              <input
                                type="checkbox"
                                checked={checked}
                                disabled={disabled}
                                onChange={() => handleToggleMemberScope(member, env)}
                                aria-label={`${member.name} ${ENVIRONMENT_LABELS[env]} access`}
                                className="rounded border-slate-300 dark:border-slate-600 text-teal-700"
                              />
                              <span>{SHORT_ENV_LABELS[env]}</span>
                            </label>
                          );
                        })}
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>

            {/* Desktop Table */}
            <div className="hidden sm:block overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50/80 dark:bg-slate-900/50 text-xs font-medium text-slate-500 dark:text-slate-400">
                    <th className="py-2.5 pl-4 pr-3 font-medium">Member</th>
                    <th className="py-2.5 px-3 font-medium">Role</th>
                    <th className="py-2.5 px-3 font-medium">Environment Scopes</th>
                    <th className="py-2.5 px-3 font-medium hidden md:table-cell">Joined</th>
                    {canManage && (
                      <th className="py-2.5 pl-3 pr-4 font-medium text-right">Action</th>
                    )}
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80 text-sm">
                  {filteredMembers.map((member) => {
                    const isSelf = member.userId === user.id;
                    return (
                      <tr
                        key={member.userId}
                        className="hover:bg-slate-50/60 dark:hover:bg-slate-800/30 transition-colors"
                      >
                        <td className="py-3 pl-4 pr-3">
                          <div className="flex items-center gap-2.5">
                            <Avatar name={member.name} avatarKey={member.avatarKey} size="md" />
                            <div className="min-w-0">
                              <div className="text-[13px] font-medium text-slate-900 dark:text-slate-100 truncate">
                                {member.name}
                                {isSelf && (
                                  <span className="ml-1.5 text-xs font-normal text-teal-700 dark:text-teal-400">
                                    (You)
                                  </span>
                                )}
                              </div>
                              <div className="text-xs text-slate-500 dark:text-slate-400 truncate">
                                {member.email} · {member.title}
                              </div>
                            </div>
                          </div>
                        </td>

                        <td className="py-3 px-3 whitespace-nowrap">
                          {canManage && !(isSelf && member.role === 'owner') ? (
                            <select
                              aria-label={`Role for ${member.name}`}
                              value={member.role}
                              onChange={(e) =>
                                handleRoleChange(member, e.target.value as ProjectRole)
                              }
                              className="px-2.5 py-1 rounded-md text-xs font-medium border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#0B0F14] text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-teal-700/30"
                            >
                              {ROLES.filter(
                                (r) => r !== 'owner' || project.role === 'owner'
                              ).map((r) => (
                                <option key={r} value={r}>
                                  {ROLE_LABELS[r]}
                                </option>
                              ))}
                            </select>
                          ) : (
                            <span className="text-xs font-medium text-slate-800 dark:text-slate-200">
                              {ROLE_LABELS[member.role]}
                            </span>
                          )}
                        </td>

                        <td className="py-3 px-3 whitespace-nowrap">
                          <div className="flex items-center gap-3.5">
                            {ENVIRONMENTS.map((env) => {
                              const checked =
                                member.role === 'owner' || member.envScopes.includes(env);
                              const disabled = !canManage || member.role === 'owner';
                              return (
                                <label
                                  key={env}
                                  className={`inline-flex items-center gap-1.5 text-xs ${
                                    disabled
                                      ? 'text-slate-500 dark:text-slate-400'
                                      : 'text-slate-700 dark:text-slate-300 cursor-pointer'
                                  }`}
                                >
                                  <input
                                    type="checkbox"
                                    checked={checked}
                                    disabled={disabled}
                                    onChange={() => handleToggleMemberScope(member, env)}
                                    aria-label={`${member.name} ${ENVIRONMENT_LABELS[env]} access`}
                                    className="rounded border-slate-300 dark:border-slate-600 text-teal-700 focus:ring-teal-700/30"
                                  />
                                  <span>{SHORT_ENV_LABELS[env]}</span>
                                </label>
                              );
                            })}
                          </div>
                        </td>

                        <td className="py-3 px-3 hidden md:table-cell text-xs text-slate-500 dark:text-slate-400 tabular-nums whitespace-nowrap">
                          {formatRelativeTime(member.joinedAt)}
                        </td>

                        {canManage && (
                          <td className="py-3 pl-3 pr-4 text-right whitespace-nowrap">
                            {!isSelf && member.role !== 'owner' ? (
                              <button
                                type="button"
                                onClick={() => setConfirmRemove(member)}
                                aria-label={`Remove ${member.name}`}
                                className="p-1.5 rounded-md text-slate-400 hover:text-red-600 dark:hover:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/40 transition-colors"
                              >
                                <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                              </button>
                            ) : (
                              <span className="text-xs text-slate-400">—</span>
                            )}
                          </td>
                        )}
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </>
        )}
      </div>

      {/* Live RBAC Session Switcher */}
      {demoPersonas.length > 0 && (
        <section className="pt-2 space-y-3" aria-labelledby="rbac-session-tester-heading">
          <div>
            <h3
              id="rbac-session-tester-heading"
              className="text-sm font-semibold text-slate-900 dark:text-slate-100"
            >
              Test Server-Enforced RBAC Sessions
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Switch your active authenticated session to verify real API access boundaries across
              environments and write permissions.
            </p>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
            {demoPersonas.map((persona) => {
              const active = persona.email === user.email;
              const isSwitching = switchingEmail === persona.email;
              return (
                <button
                  key={persona.id}
                  type="button"
                  disabled={active || switchingEmail !== null}
                  onClick={async () => {
                    setSwitchingEmail(persona.email);
                    try {
                      await onSwitchDemoPersona(persona.email);
                    } finally {
                      setSwitchingEmail(null);
                    }
                  }}
                  className={`flex items-start gap-3 p-3.5 rounded-xl border text-left transition-colors ${
                    active
                      ? 'border-teal-700/50 dark:border-teal-400/50 bg-teal-700/[0.04] dark:bg-teal-400/[0.06]'
                      : 'border-slate-200 dark:border-slate-800 bg-white dark:bg-[#11161D] hover:border-slate-300 dark:hover:border-slate-700'
                  }`}
                >
                  <Avatar name={persona.name} avatarKey={persona.avatarKey} size="md" />
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center justify-between gap-1">
                      <span className="text-[13px] font-semibold text-slate-900 dark:text-slate-100 truncate">
                        {persona.name}
                      </span>
                      {active && (
                        <UserCheck
                          className="h-3.5 w-3.5 shrink-0 text-teal-700 dark:text-teal-400"
                          aria-hidden="true"
                        />
                      )}
                    </div>
                    <div className="text-xs text-slate-600 dark:text-slate-400 mt-0.5">
                      {isSwitching ? 'Switching session...' : persona.roleSummary}
                    </div>
                  </div>
                </button>
              );
            })}
          </div>
        </section>
      )}

      {/* Invite Member Modal */}
      <Modal
        open={inviteOpen}
        onClose={() => setInviteOpen(false)}
        closeDisabled={submitting}
        ariaLabelledBy="invite-member-title"
        title={`Invite Member to ${project.name}`}
        maxWidthClass="max-w-md"
      >
        <form onSubmit={handleInviteSubmit} className="p-5 space-y-4">
          <div>
            <label
              htmlFor="invite-email"
              className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5"
            >
              Email Address
            </label>
            <input
              id="invite-email"
              type="email"
              required
              autoFocus
              value={inviteEmail}
              onChange={(e) => setInviteEmail(e.target.value)}
              placeholder="elena@vaultenv.dev"
              className="w-full px-3 py-2 text-sm rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#0B0F14] text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-teal-700/30"
            />
          </div>

          <div>
            <label
              htmlFor="invite-name"
              className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5"
            >
              Display Name (optional)
            </label>
            <input
              id="invite-name"
              type="text"
              value={inviteName}
              onChange={(e) => setInviteName(e.target.value)}
              placeholder="Elena Rostova"
              className="w-full px-3 py-2 text-sm rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#0B0F14] text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-teal-700/30"
            />
          </div>

          <div>
            <label
              htmlFor="invite-role"
              className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5"
            >
              Role
            </label>
            <select
              id="invite-role"
              value={inviteRole}
              onChange={(e) => {
                const next = e.target.value as ProjectRole;
                setInviteRole(next);
                setInviteScopes(defaultEnvScopesForRole(next));
              }}
              className="w-full px-3 py-2 text-sm rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#0B0F14] text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-teal-700/30"
            >
              {ROLES.filter((r) => r !== 'owner' || project.role === 'owner').map((r) => (
                <option key={r} value={r}>
                  {ROLE_LABELS[r]}
                </option>
              ))}
            </select>
            <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
              {ROLE_DESCRIPTIONS[inviteRole]}
            </p>
          </div>

          <div>
            <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-2">
              Permitted Environments
            </span>
            <div className="flex items-center gap-4">
              {ENVIRONMENTS.map((env) => (
                <label
                  key={env}
                  className="inline-flex items-center gap-1.5 text-xs text-slate-700 dark:text-slate-300 cursor-pointer"
                >
                  <input
                    type="checkbox"
                    checked={inviteRole === 'owner' || inviteScopes.includes(env)}
                    disabled={inviteRole === 'owner'}
                    onChange={() => toggleInviteScope(env)}
                    className="rounded border-slate-300 dark:border-slate-600 text-teal-700 focus:ring-teal-700/30"
                  />
                  <span>{ENVIRONMENT_LABELS[env]}</span>
                </label>
              ))}
            </div>
          </div>

          {inviteError && (
            <p className="text-xs text-red-600 dark:text-red-400" role="alert">
              {inviteError}
            </p>
          )}

          <div className="flex items-center justify-end gap-2 pt-2 border-t border-slate-100 dark:border-slate-800">
            <button
              type="button"
              disabled={submitting}
              onClick={() => setInviteOpen(false)}
              className="px-3.5 py-2 rounded-md text-xs font-medium text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={submitting}
              className="px-4 py-2 rounded-md text-xs font-medium bg-teal-700 text-white hover:bg-teal-800 disabled:opacity-50 transition-colors"
            >
              {submitting ? 'Inviting...' : 'Grant Access'}
            </button>
          </div>
        </form>
      </Modal>

      {/* Confirm Remove Member Modal */}
      <Modal
        open={Boolean(confirmRemove)}
        onClose={() => setConfirmRemove(null)}
        closeDisabled={removing}
        ariaLabelledBy="remove-member-title"
        title={`Remove ${confirmRemove?.name ?? 'member'}?`}
        subtitle="They will immediately lose access to decrypt or view secrets in this project."
        maxWidthClass="max-w-md"
      >
        <div className="p-5 flex items-center justify-end gap-2">
          <button
            type="button"
            disabled={removing}
            onClick={() => setConfirmRemove(null)}
            className="px-3.5 py-2 rounded-md text-xs font-medium text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
          >
            Cancel
          </button>
          <button
            type="button"
            disabled={removing}
            onClick={async () => {
              if (!confirmRemove) return;
              setRemoving(true);
              try {
                await onRemoveMember(confirmRemove.userId);
                setConfirmRemove(null);
              } finally {
                setRemoving(false);
              }
            }}
            className="px-4 py-2 rounded-md text-xs font-medium bg-red-600 text-white hover:bg-red-700 disabled:opacity-50"
          >
            {removing ? 'Removing...' : 'Remove Access'}
          </button>
        </div>
      </Modal>
    </div>
  );
}
