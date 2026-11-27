import type { Environment, ProjectRole } from '../types/vault';

export const ENVIRONMENTS: Environment[] = ['development', 'staging', 'production'];

export const ENVIRONMENT_LABELS: Record<Environment, string> = {
  development: 'Development',
  staging: 'Staging',
  production: 'Production',
};

export const ROLE_LABELS: Record<ProjectRole, string> = {
  owner: 'Owner',
  admin: 'Admin',
  developer: 'Developer',
  viewer: 'Viewer',
};

export const ROLE_DESCRIPTIONS: Record<ProjectRole, string> = {
  owner: 'Full control over all environments, team roles, CLI tokens, and audit records.',
  admin: 'Read and write secrets across scoped environments, manage members and CLI tokens.',
  developer: 'Read and write secrets in assigned environments and generate scoped CLI pull tokens.',
  viewer: 'Read-only access to decrypted secrets in assigned environments.',
};

export function defaultEnvScopesForRole(role: ProjectRole): Environment[] {
  if (role === 'owner' || role === 'admin') {
    return ['development', 'staging', 'production'];
  }
  return ['development', 'staging'];
}

export function canReadEnvironment(
  role: ProjectRole,
  envScopes: Environment[],
  env: Environment
): boolean {
  if (role === 'owner') return true;
  return envScopes.includes(env);
}

export function canWriteEnvironment(
  role: ProjectRole,
  envScopes: Environment[],
  env: Environment
): boolean {
  if (role === 'viewer') return false;
  if (role === 'owner') return true;
  return envScopes.includes(env);
}

export function canManageMembers(role: ProjectRole): boolean {
  return role === 'owner' || role === 'admin';
}

export function canManageCliTokens(
  role: ProjectRole,
  envScopes: Environment[],
  env: Environment
): boolean {
  if (role === 'viewer') return false;
  if (role === 'owner') return true;
  return envScopes.includes(env);
}

export function canViewAuditLogs(role: ProjectRole): boolean {
  return role === 'owner' || role === 'admin' || role === 'developer' || role === 'viewer';
}
