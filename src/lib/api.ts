import type {
  AuditListResponse,
  CliTokenRecord,
  CliTokenScope,
  DemoPersonaSummary,
  EncryptedSecretRecord,
  Environment,
  ProjectMember,
  ProjectRole,
  ProjectSummary,
  SecretVersionRecord,
  UserProfile,
} from '../types/vault';

export class ApiError extends Error {
  status: number;
  code?: string;

  constructor(status: number, message: string, code?: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

async function request<T>(
  path: string,
  options: {
    method?: string;
    token?: string | null;
    body?: unknown;
  } = {}
): Promise<T> {
  const headers: Record<string, string> = {};
  if (options.token) {
    headers.Authorization = `Bearer ${options.token}`;
  }
  if (options.body !== undefined) {
    headers['Content-Type'] = 'application/json';
  }

  const res = await fetch(path, {
    method: options.method ?? 'GET',
    headers,
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
  });

  const text = await res.text();
  let data: Record<string, unknown> = {};
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = { error: text };
    }
  }

  if (!res.ok) {
    throw new ApiError(
      res.status,
      typeof data.error === 'string' ? data.error : `Request failed (${res.status})`,
      typeof data.code === 'string' ? data.code : undefined
    );
  }

  return data as T;
}

export interface AuthResponse {
  token: string;
  user: UserProfile;
  demoPersonas: DemoPersonaSummary[];
}

export const api = {
  startDemoSession(email?: string): Promise<AuthResponse> {
    return request<AuthResponse>('/api/auth/demo-session', {
      method: 'POST',
      body: email ? { email } : {},
    });
  },

  login(email: string, password: string): Promise<AuthResponse> {
    return request<AuthResponse>('/api/auth/login', {
      method: 'POST',
      body: { email, password },
    });
  },

  register(payload: {
    name: string;
    email: string;
    password: string;
    vaultSalt: string;
    masterVerifier: string;
    initialProjectWrappedDek: string;
    initialProjectWrapIv: string;
  }): Promise<AuthResponse> {
    return request<AuthResponse>('/api/auth/register', {
      method: 'POST',
      body: payload,
    });
  },

  logout(token: string): Promise<{ ok: boolean }> {
    return request('/api/auth/logout', { method: 'POST', token });
  },

  listProjects(token: string): Promise<{ projects: ProjectSummary[] }> {
    return request('/api/projects', { token });
  },

  createProject(
    token: string,
    payload: { name: string; description: string; wrappedDek: string; wrapIv: string }
  ): Promise<{ project: ProjectSummary }> {
    return request('/api/projects', { method: 'POST', token, body: payload });
  },

  updateProject(
    token: string,
    projectId: string,
    payload: { name: string; description: string }
  ): Promise<{ ok: boolean; name: string; description: string }> {
    return request(`/api/projects/${encodeURIComponent(projectId)}`, {
      method: 'PATCH',
      token,
      body: payload,
    });
  },

  deleteProject(token: string, projectId: string): Promise<{ ok: boolean }> {
    return request(`/api/projects/${encodeURIComponent(projectId)}`, {
      method: 'DELETE',
      token,
    });
  },

  listSecrets(
    token: string,
    projectId: string,
    env: Environment
  ): Promise<{ secrets: EncryptedSecretRecord[] }> {
    return request(`/api/projects/${encodeURIComponent(projectId)}/secrets?env=${env}`, {
      token,
    });
  },

  listAllSecrets(
    token: string,
    projectId: string
  ): Promise<{ allowedEnvs: Environment[]; byEnv: Record<Environment, EncryptedSecretRecord[]> }> {
    return request(`/api/projects/${encodeURIComponent(projectId)}/secrets/all`, { token });
  },

  upsertSecret(
    token: string,
    projectId: string,
    payload: {
      environment: Environment;
      keyName: string;
      ciphertext: string;
      iv: string;
      noteCiphertext: string | null;
      noteIv: string | null;
      valueFingerprint: string;
    }
  ): Promise<{ secret: EncryptedSecretRecord }> {
    return request(`/api/projects/${encodeURIComponent(projectId)}/secrets`, {
      method: 'POST',
      token,
      body: payload,
    });
  },

  bulkUpsertSecrets(
    token: string,
    projectId: string,
    payload: {
      environment: Environment;
      reason?: string;
      items: Array<{
        keyName: string;
        ciphertext: string;
        iv: string;
        noteCiphertext: string | null;
        noteIv: string | null;
        valueFingerprint: string;
      }>;
    }
  ): Promise<{ created: number; updated: number }> {
    return request(`/api/projects/${encodeURIComponent(projectId)}/secrets/bulk`, {
      method: 'POST',
      token,
      body: payload,
    });
  },

  deleteSecret(token: string, projectId: string, secretId: string): Promise<{ ok: boolean }> {
    return request(
      `/api/projects/${encodeURIComponent(projectId)}/secrets/${encodeURIComponent(secretId)}`,
      { method: 'DELETE', token }
    );
  },

  bulkDeleteSecrets(
    token: string,
    projectId: string,
    payload: { environment: Environment; secretIds: string[] }
  ): Promise<{ deleted: number }> {
    return request(`/api/projects/${encodeURIComponent(projectId)}/secrets/bulk-delete`, {
      method: 'POST',
      token,
      body: payload,
    });
  },

  renameSecret(
    token: string,
    projectId: string,
    secretId: string,
    newKeyName: string
  ): Promise<{ ok: boolean; keyName: string }> {
    return request(
      `/api/projects/${encodeURIComponent(projectId)}/secrets/${encodeURIComponent(secretId)}/rename`,
      { method: 'POST', token, body: { newKeyName } }
    );
  },

  listSecretVersions(
    token: string,
    projectId: string,
    secretId: string
  ): Promise<{ versions: SecretVersionRecord[] }> {
    return request(
      `/api/projects/${encodeURIComponent(projectId)}/secrets/${encodeURIComponent(secretId)}/versions`,
      { token }
    );
  },

  listMembers(token: string, projectId: string): Promise<{ members: ProjectMember[] }> {
    return request(`/api/projects/${encodeURIComponent(projectId)}/members`, { token });
  },

  inviteMember(
    token: string,
    projectId: string,
    payload: { email: string; name?: string; role: ProjectRole; envScopes: Environment[] }
  ): Promise<{ member: ProjectMember }> {
    return request(`/api/projects/${encodeURIComponent(projectId)}/members`, {
      method: 'POST',
      token,
      body: payload,
    });
  },

  updateMember(
    token: string,
    projectId: string,
    userId: string,
    payload: { role: ProjectRole; envScopes: Environment[] }
  ): Promise<{ ok: boolean }> {
    return request(
      `/api/projects/${encodeURIComponent(projectId)}/members/${encodeURIComponent(userId)}`,
      { method: 'PATCH', token, body: payload }
    );
  },

  removeMember(token: string, projectId: string, userId: string): Promise<{ ok: boolean }> {
    return request(
      `/api/projects/${encodeURIComponent(projectId)}/members/${encodeURIComponent(userId)}`,
      { method: 'DELETE', token }
    );
  },

  listCliTokens(token: string, projectId: string): Promise<{ tokens: CliTokenRecord[] }> {
    return request(`/api/projects/${encodeURIComponent(projectId)}/cli-tokens`, { token });
  },

  createCliToken(
    token: string,
    projectId: string,
    payload: { name: string; environment: Environment; scope: CliTokenScope; expiresInDays: number }
  ): Promise<{ rawToken: string; token: CliTokenRecord }> {
    return request(`/api/projects/${encodeURIComponent(projectId)}/cli-tokens`, {
      method: 'POST',
      token,
      body: payload,
    });
  },

  revokeCliToken(token: string, projectId: string, tokenId: string): Promise<{ ok: boolean }> {
    return request(
      `/api/projects/${encodeURIComponent(projectId)}/cli-tokens/${encodeURIComponent(tokenId)}`,
      { method: 'DELETE', token }
    );
  },

  listAuditLogs(
    token: string,
    projectId: string,
    params: {
      env?: Environment | 'all';
      category?: string;
      q?: string;
      limit?: number;
      offset?: number;
    } = {}
  ): Promise<AuditListResponse> {
    const qs = new URLSearchParams();
    if (params.env && params.env !== 'all') qs.set('env', params.env);
    if (params.category && params.category !== 'all') qs.set('category', params.category);
    if (params.q && params.q.trim()) qs.set('q', params.q.trim());
    if (params.limit !== undefined) qs.set('limit', String(params.limit));
    if (params.offset !== undefined) qs.set('offset', String(params.offset));
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return request(`/api/projects/${encodeURIComponent(projectId)}/audit${suffix}`, { token });
  },

  cliPull(
    rawCliToken: string,
    projectSlug: string,
    env: Environment
  ): Promise<{
    protocol: string;
    cipher: string;
    project: string;
    projectName: string;
    environment: Environment;
    pulledAt: string;
    secrets: Array<{ key: string; ciphertext: string; iv: string; version: number; updatedAt: string }>;
  }> {
    return request(
      `/api/v1/cli/pull?project=${encodeURIComponent(projectSlug)}&env=${encodeURIComponent(env)}`,
      { token: rawCliToken }
    );
  },

  cliPush(
    rawCliToken: string,
    items: Array<{
      keyName: string;
      ciphertext: string;
      iv: string;
      noteCiphertext: string | null;
      noteIv: string | null;
      valueFingerprint: string;
    }>
  ): Promise<{ created: number; updated: number; project: string; environment: Environment }> {
    return request('/api/v1/cli/push', {
      method: 'POST',
      token: rawCliToken,
      body: { items },
    });
  },
};
