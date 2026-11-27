import { useState } from 'react';
import { getAvatarUrl, getInitials } from '../lib/avatars';

interface AvatarProps {
  name: string;
  avatarKey?: string | null;
  size?: 'sm' | 'md';
}

export function Avatar({ name, avatarKey, size = 'md' }: AvatarProps) {
  const [failed, setFailed] = useState(false);
  const src = getAvatarUrl(avatarKey);
  const dims = size === 'sm' ? 'h-7 w-7 text-[11px]' : 'h-8 w-8 text-xs';

  if (src && !failed) {
    return (
      <img
        src={src}
        alt={name}
        referrerPolicy="no-referrer"
        onError={() => setFailed(true)}
        className={`${dims} shrink-0 rounded-full object-cover border border-slate-200 dark:border-slate-700`}
      />
    );
  }

  return (
    <span
      aria-hidden="true"
      className={`${dims} shrink-0 inline-flex items-center justify-center rounded-full bg-slate-200 dark:bg-slate-800 text-slate-700 dark:text-slate-200 font-medium border border-slate-300/70 dark:border-slate-700`}
    >
      {getInitials(name)}
    </span>
  );
}
