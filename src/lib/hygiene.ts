import type { DecryptedSecret, Environment, SecretHygieneIssue } from '../types/vault';
import { estimateEntropyBits } from './secretGen';

const SECRET_KEY_RE =
  /(SECRET|PASSWORD|PASSWD|TOKEN|API_KEY|PRIVATE_KEY|SIGNING|WEBHOOK|AUTH_KEY|CLIENT_SECRET|MASTER_KEY|ENCRYPTION_KEY)/i;
const URL_KEY_RE = /(URL|URI|ORIGIN|ENDPOINT|DSN|HOST)$/i;
const PLACEHOLDER_VALUE_RE =
  /(localhost|127\.0\.0\.1|0\.0\.0\.0|changeme|replace_me|dev_only|_sandbox_|test_secret|dummy)/i;

export function extractKeyGroup(keyName: string): string {
  const parts = keyName.split('_').filter(Boolean);
  if (parts.length <= 1) return 'GENERAL';
  return parts[0].toUpperCase();
}

export function analyzeProjectHygiene(
  allSecrets: Record<Environment, DecryptedSecret[]>,
  readableEnvs: Environment[]
): {
  issues: SecretHygieneIssue[];
  bySecretId: Map<string, SecretHygieneIssue[]>;
  score: number;
  prodDriftCount: number;
} {
  const issues: SecretHygieneIssue[] = [];
  const bySecretId = new Map<string, SecretHygieneIssue[]>();

  const pushIssue = (issue: SecretHygieneIssue) => {
    issues.push(issue);
    const list = bySecretId.get(issue.secretId) ?? [];
    list.push(issue);
    bySecretId.set(issue.secretId, list);
  };

  for (const env of readableEnvs) {
    for (const sec of allSecrets[env] ?? []) {
      if (sec.decryptionError) continue;
      const val = sec.value.trim();

      if (env === 'production') {
        if (PLACEHOLDER_VALUE_RE.test(val)) {
          pushIssue({
            id: `placeholder:${sec.id}`,
            secretId: sec.id,
            keyName: sec.keyName,
            environment: env,
            severity: 'high',
            code: 'placeholder_in_prod',
            title: 'Development or placeholder value in production',
            detail: 'Contains local host or sandbox pattern in the production environment.',
          });
        }
        if (URL_KEY_RE.test(sec.keyName) && /^http:\/\//i.test(val)) {
          pushIssue({
            id: `tls:${sec.id}`,
            secretId: sec.id,
            keyName: sec.keyName,
            environment: env,
            severity: 'high',
            code: 'insecure_url_in_prod',
            title: 'Unencrypted HTTP endpoint in production',
            detail: 'Use HTTPS or TLS-enabled connection strings for production services.',
          });
        }
      }

      if (SECRET_KEY_RE.test(sec.keyName) && !URL_KEY_RE.test(sec.keyName)) {
        const bits = estimateEntropyBits(val);
        if (bits > 0 && bits < 64) {
          pushIssue({
            id: `entropy:${sec.id}`,
            secretId: sec.id,
            keyName: sec.keyName,
            environment: env,
            severity: env === 'production' ? 'high' : 'medium',
            code: 'low_entropy',
            title: `Low secret entropy (~${bits} bits)`,
            detail: 'Consider rotating to a >=128-bit cryptographically generated value.',
          });
        }
      }
    }
  }

  // Detect credential or URL reuse between production and non-production environments
  if (readableEnvs.includes('production')) {
    const nonProdByKey = new Map<string, Array<{ env: Environment; fp: string }>>();
    for (const env of readableEnvs) {
      if (env === 'production') continue;
      for (const sec of allSecrets[env] ?? []) {
        const list = nonProdByKey.get(sec.keyName) ?? [];
        list.push({ env, fp: sec.valueFingerprint });
        nonProdByKey.set(sec.keyName, list);
      }
    }

    for (const prodSec of allSecrets.production ?? []) {
      const sensitive = SECRET_KEY_RE.test(prodSec.keyName) || URL_KEY_RE.test(prodSec.keyName);
      if (!sensitive) continue;
      const matches = (nonProdByKey.get(prodSec.keyName) ?? []).filter(
        (m) => m.fp === prodSec.valueFingerprint
      );
      if (matches.length > 0) {
        const envsLabel = matches.map((m) => m.env).join(', ');
        pushIssue({
          id: `reuse:${prodSec.id}`,
          secretId: prodSec.id,
          keyName: prodSec.keyName,
          environment: 'production',
          severity: 'medium',
          code: 'reused_across_envs',
          title: `Shared production value with ${envsLabel}`,
          detail: 'Production credentials should be isolated from non-production environments.',
        });
      }
    }
  }

  // Production drift count (keys present in staging/dev but absent from production)
  let prodDriftCount = 0;
  if (readableEnvs.includes('production')) {
    const prodKeys = new Set((allSecrets.production ?? []).map((s) => s.keyName));
    const nonProdKeys = new Set<string>();
    for (const env of readableEnvs) {
      if (env === 'production') continue;
      for (const s of allSecrets[env] ?? []) {
        nonProdKeys.add(s.keyName);
      }
    }
    for (const k of nonProdKeys) {
      if (!prodKeys.has(k)) prodDriftCount += 1;
    }
  }

  const highCount = issues.filter((i) => i.severity === 'high').length;
  const medCount = issues.filter((i) => i.severity === 'medium').length;
  const score = Math.max(0, Math.min(100, 100 - highCount * 15 - medCount * 7 - prodDriftCount * 2));

  return { issues, bySecretId, score, prodDriftCount };
}
