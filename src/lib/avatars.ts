const AVATAR_PATHS: Record<string, string> = {
  maya: '/src/assets/images/avatar_maya_1795720022300.jpg',
  devon: '/src/assets/images/avatar_devon_1795720023647.jpg',
  priya: '/src/assets/images/avatar_priya_1795720026789.jpg',
  tomas: '/src/assets/images/avatar_tomas_1795720024500.jpg',
};

export function getAvatarUrl(avatarKey: string | null | undefined): string | null {
  if (!avatarKey) return null;
  return AVATAR_PATHS[avatarKey] ?? null;
}

export function getInitials(name: string): string {
  const parts = name.trim().split(/\s+/).filter(Boolean);
  if (parts.length === 0) return 'VE';
  if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase();
  return `${parts[0][0]}${parts[parts.length - 1][0]}`.toUpperCase();
}
