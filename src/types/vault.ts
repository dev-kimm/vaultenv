export type Environment = 'development' | 'staging' | 'production';

export type ProjectRole = 'owner' | 'admin' | 'developer' | 'viewer';

export type CliTokenScope = 'read' | 'read_write';

export type NavSection = 'secrets' | 'diff' | 'access' | 'cli' | 'audit';

export interface UserProfile {
  id: string;
  email: string;
  name: string;
  title: string;
  avatarKey: string | null;
  vaultSalt: string;
  masterVerifier: string;
  isDemo: boolean;
}

export interface DemoPersonaSummary {
  id: string;
  email: string;
  name: string;
  title: string;
  avatarKey: string | null;
  roleSummary: string;
}

export interface ProjectSummary {
  id: string;
  slug: string;
  name: string;
  description: string;
  role: ProjectRole;
  envScopes: Environment[];
  wrappedDek: string;
  wrapIv: string;
  memberCount: number;
  counts: Record<Environment, number>;
  createdAt: string;
}

export interface EncryptedSecretRecord {
  id: string;
  projectId: string;
  environment: Environment;
  keyName: string;
  ciphertext: string;
  iv: string;
  noteCiphertext: string | null;
  noteIv: string | null;
  valueFingerprint: string;
  version: number;
  updatedByName: string;
  updatedAt: string;
}

export interface DecryptedSecret {
  id: string;
  projectId: string;
  environment: Environment;
  keyName: string;
  value: string;
  note: string;
  ciphertext: string;
  iv: string;
  valueFingerprint: string;
  version: number;
  updatedByName: string;
  updatedAt: string;
  decryptionError?: boolean;
}

export interface SecretVersionRecord {
  id: string;
  secretId: string;
  version: number;
  ciphertext: string;
  iv: string;
  updatedByName: string;
  createdAt: string;
}

export interface ProjectMember {
  userId: string;
  email: string;
  name: string;
  title: string;
  avatarKey: string | null;
  role: ProjectRole;
  envScopes: Environment[];
  joinedAt: string;
}

export interface CliTokenRecord {
  id: string;
  projectId: string;
  environment: Environment;
  name: string;
  tokenPrefix: string;
  scope: CliTokenScope;
  createdByName: string;
  lastUsedAt: string | null;
  expiresAt: string | null;
  revokedAt: string | null;
  createdAt: string;
}

export interface AuditLogEntry {
  id: string;
  projectId: string;
  actorName: string;
  actorEmail: string;
  action: string;
  target: string;
  environment: Environment | null;
  metadata: string | null;
  createdAt: string;
}

export type DiffStatus = 'identical' | 'modified' | 'missing_in_target' | 'missing_in_source';

export interface DiffRow {
  keyName: string;
  status: DiffStatus;
  source?: DecryptedSecret;
  target?: DecryptedSecret;
}

export type HygieneSeverity = 'high' | 'medium' | 'info';

export type HygieneCode =
  | 'low_entropy'
  | 'placeholder_in_prod'
  | 'insecure_url_in_prod'
  | 'reused_across_envs';

export interface SecretHygieneIssue {
  id: string;
  secretId: string;
  keyName: string;
  environment: Environment;
  severity: HygieneSeverity;
  code: HygieneCode;
  title: string;
  detail: string;
}

export interface AuditListResponse {
  logs: AuditLogEntry[];
  total: number;
  hasMore: boolean;
}
