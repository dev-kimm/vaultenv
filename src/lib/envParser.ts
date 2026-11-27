import type { DecryptedSecret, DiffRow } from '../types/vault';

export interface ParsedEnvEntry {
  key: string;
  value: string;
  note: string;
}

export interface EnvParseError {
  line: number;
  message: string;
}

export interface EnvParseResult {
  entries: ParsedEnvEntry[];
  errors: EnvParseError[];
}

export interface EnvDiffSummary {
  total: number;
  identical: number;
  modified: number;
  missingInTarget: number;
  missingInSource: number;
}

const ENV_KEY_PATTERN = /^[A-Z_][A-Z0-9_]*$/;

export function validateEnvKey(key: string): { valid: boolean; suggestion?: string; error?: string } {
  const trimmed = key.trim();
  if (!trimmed) {
    return { valid: false, error: 'Variable name is required.' };
  }
  if (ENV_KEY_PATTERN.test(trimmed)) {
    return { valid: true };
  }
  const normalized = trimmed
    .toUpperCase()
    .replace(/[^A-Z0-9_]+/g, '_')
    .replace(/^([0-9])/, '_$1')
    .replace(/_+/g, '_')
    .replace(/^_|_$/g, '');
  return {
    valid: false,
    error: 'Use uppercase letters, digits, and underscores (starting with a letter or underscore).',
    suggestion: normalized && ENV_KEY_PATTERN.test(normalized) ? normalized : undefined,
  };
}

export function parseDotEnv(raw: string): EnvParseResult {
  const lines = raw.replace(/\r\n/g, '\n').split('\n');
  const entriesMap = new Map<string, ParsedEnvEntry>();
  const errors: EnvParseError[] = [];
  let pendingComment = '';

  for (let i = 0; i < lines.length; i += 1) {
    const lineNum = i + 1;
    const rawLine = lines[i];
    const trimmed = rawLine.trim();

    if (!trimmed) {
      pendingComment = '';
      continue;
    }

    if (trimmed.startsWith('#')) {
      const commentText = trimmed.replace(/^#+\s*/, '').trim();
      pendingComment = pendingComment ? `${pendingComment} ${commentText}` : commentText;
      continue;
    }

    const withoutExport = trimmed.startsWith('export ')
      ? trimmed.slice('export '.length).trim()
      : trimmed;

    const eqIndex = withoutExport.indexOf('=');
    if (eqIndex === -1) {
      errors.push({ line: lineNum, message: `Missing "=" assignment on line ${lineNum}.` });
      pendingComment = '';
      continue;
    }

    const key = withoutExport.slice(0, eqIndex).trim();
    const keyCheck = validateEnvKey(key);
    if (!keyCheck.valid) {
      errors.push({ line: lineNum, message: `Invalid key "${key}" on line ${lineNum}.` });
      pendingComment = '';
      continue;
    }

    let rawValue = withoutExport.slice(eqIndex + 1).trim();
    let value = '';

    if (rawValue.startsWith('"')) {
      // Double-quoted value (supports escaped chars and multiline)
      let buffer = rawValue.slice(1);
      let closed = false;
      let parsed = '';

      while (true) {
        let escaped = false;
        for (let c = 0; c < buffer.length; c += 1) {
          const ch = buffer[c];
          if (escaped) {
            if (ch === 'n') parsed += '\n';
            else if (ch === 'r') parsed += '\r';
            else if (ch === 't') parsed += '\t';
            else parsed += ch;
            escaped = false;
          } else if (ch === '\\') {
            escaped = true;
          } else if (ch === '"') {
            closed = true;
            break;
          } else {
            parsed += ch;
          }
        }
        if (closed) break;
        if (i + 1 >= lines.length) {
          errors.push({ line: lineNum, message: `Unterminated double quote for "${key}".` });
          break;
        }
        parsed += '\n';
        i += 1;
        buffer = lines[i];
      }
      value = parsed;
    } else if (rawValue.startsWith("'")) {
      // Single-quoted literal value
      let buffer = rawValue.slice(1);
      let closed = false;
      let parsed = '';
      while (true) {
        const endIdx = buffer.indexOf("'");
        if (endIdx !== -1) {
          parsed += buffer.slice(0, endIdx);
          closed = true;
          break;
        }
        if (i + 1 >= lines.length) {
          errors.push({ line: lineNum, message: `Unterminated single quote for "${key}".` });
          break;
        }
        parsed += buffer + '\n';
        i += 1;
        buffer = lines[i];
      }
      value = parsed;
    } else {
      // Unquoted value: strip trailing inline comment prefixed with space + #
      const inlineCommentIdx = rawValue.search(/\s+#/);
      if (inlineCommentIdx !== -1) {
        rawValue = rawValue.slice(0, inlineCommentIdx).trim();
      }
      value = rawValue;
    }

    entriesMap.set(key, { key, value, note: pendingComment });
    pendingComment = '';
  }

  return {
    entries: Array.from(entriesMap.values()),
    errors,
  };
}

export function serializeDotEnv(
  entries: Array<{ keyName: string; value: string; note?: string }>,
  options: { includeHeader?: string; includeNotes?: boolean } = {}
): string {
  const lines: string[] = [];
  if (options.includeHeader) {
    lines.push(`# ${options.includeHeader}`);
    lines.push('');
  }

  const sorted = [...entries].sort((a, b) => a.keyName.localeCompare(b.keyName));
  for (const item of sorted) {
    if (options.includeNotes && item.note && item.note.trim()) {
      lines.push(`# ${item.note.trim()}`);
    }
    const needsQuotes =
      item.value === '' ||
      /[\s#"'`\\$]/.test(item.value) ||
      item.value.includes('\n');

    if (needsQuotes) {
      const escaped = item.value
        .replace(/\\/g, '\\\\')
        .replace(/"/g, '\\"')
        .replace(/\n/g, '\\n')
        .replace(/\r/g, '\\r');
      lines.push(`${item.keyName}="${escaped}"`);
    } else {
      lines.push(`${item.keyName}=${item.value}`);
    }
  }

  return lines.join('\n') + (lines.length ? '\n' : '');
}

export function computeEnvDiff(
  sourceSecrets: DecryptedSecret[],
  targetSecrets: DecryptedSecret[]
): { rows: DiffRow[]; summary: EnvDiffSummary } {
  const sourceMap = new Map<string, DecryptedSecret>();
  const targetMap = new Map<string, DecryptedSecret>();
  const allKeys = new Set<string>();

  for (const s of sourceSecrets) {
    sourceMap.set(s.keyName, s);
    allKeys.add(s.keyName);
  }
  for (const t of targetSecrets) {
    targetMap.set(t.keyName, t);
    allKeys.add(t.keyName);
  }

  const rows: DiffRow[] = [];
  const summary: EnvDiffSummary = {
    total: allKeys.size,
    identical: 0,
    modified: 0,
    missingInTarget: 0,
    missingInSource: 0,
  };

  const sortedKeys = Array.from(allKeys).sort((a, b) => a.localeCompare(b));
  for (const keyName of sortedKeys) {
    const source = sourceMap.get(keyName);
    const target = targetMap.get(keyName);

    if (source && !target) {
      summary.missingInTarget += 1;
      rows.push({ keyName, status: 'missing_in_target', source });
    } else if (!source && target) {
      summary.missingInSource += 1;
      rows.push({ keyName, status: 'missing_in_source', target });
    } else if (source && target) {
      const isEqual =
        source.value === target.value &&
        source.valueFingerprint === target.valueFingerprint;
      if (isEqual) {
        summary.identical += 1;
        rows.push({ keyName, status: 'identical', source, target });
      } else {
        summary.modified += 1;
        rows.push({ keyName, status: 'modified', source, target });
      }
    }
  }

  return { rows, summary };
}
