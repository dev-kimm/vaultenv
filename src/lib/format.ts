export function formatRelativeTime(iso: string | null | undefined): string {
  if (!iso) return 'Never';
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return 'Unknown';

  const diffMs = Date.now() - date.getTime();
  const absSec = Math.floor(Math.abs(diffMs) / 1000);

  if (diffMs < 0) {
    const days = Math.ceil(absSec / 86400);
    return days <= 1 ? 'in <1d' : `in ${days}d`;
  }

  if (absSec < 45) return 'Just now';
  if (absSec < 3600) return `${Math.floor(absSec / 60)}m ago`;
  if (absSec < 86400) return `${Math.floor(absSec / 3600)}h ago`;
  const days = Math.floor(absSec / 86400);
  if (days < 14) return `${days}d ago`;

  return date.toLocaleDateString('en-US', { month: 'short', day: 'numeric' });
}

export function formatExactTimestamp(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return date.toLocaleString('en-US', {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    hour12: false,
  });
}

export function maskSecretValue(value: string): string {
  const len = Math.min(20, Math.max(8, value.length));
  return '•'.repeat(len);
}
