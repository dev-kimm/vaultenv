import { Keyboard } from 'lucide-react';
import { Modal } from './Modal';

interface ShortcutsModalProps {
  open: boolean;
  onClose: () => void;
}

const SHORTCUT_GROUPS: Array<{
  title: string;
  items: Array<{ keys: string[]; desc: string }>;
}> = [
  {
    title: 'Navigation',
    items: [
      { keys: ['⌘', 'K'], desc: 'Open Quick Jump command palette (Ctrl+K on Windows/Linux)' },
      { keys: ['1'], desc: 'Switch to Secrets' },
      { keys: ['2'], desc: 'Switch to Environment Diff & Matrix' },
      { keys: ['3'], desc: 'Switch to Access & Roles' },
      { keys: ['4'], desc: 'Switch to CLI Sync' },
      { keys: ['5'], desc: 'Switch to Audit Log' },
    ],
  },
  {
    title: 'Secrets & Security',
    items: [
      { keys: ['/'], desc: 'Focus search filter in current view' },
      { keys: ['N'], desc: 'Add encrypted secret (when write access permitted)' },
      { keys: ['?'], desc: 'Open keyboard shortcuts guide' },
      { keys: ['Esc'], desc: 'Close modal or palette' },
    ],
  },
];

export function ShortcutsModal({ open, onClose }: ShortcutsModalProps) {
  return (
    <Modal
      open={open}
      onClose={onClose}
      title={
        <span className="inline-flex items-center gap-2">
          <Keyboard className="h-4 w-4 text-teal-700 dark:text-teal-400" aria-hidden="true" />
          Keyboard Shortcuts
        </span>
      }
      subtitle="Power-user navigation across VaultEnv (disabled while typing in inputs)."
      maxWidthClass="max-w-lg"
    >
      <div className="p-5 space-y-5">
        {SHORTCUT_GROUPS.map((group) => (
          <div key={group.title} className="space-y-2.5">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400 dark:text-slate-500">
              {group.title}
            </h3>
            <div className="divide-y divide-slate-100 dark:divide-slate-800/80 rounded-lg border border-slate-200 dark:border-slate-800 overflow-hidden">
              {group.items.map((item) => (
                <div
                  key={item.desc}
                  className="flex items-center justify-between gap-4 px-3.5 py-2.5 bg-white dark:bg-[#0B0F14]/50 text-xs"
                >
                  <span className="text-slate-700 dark:text-slate-300">{item.desc}</span>
                  <span className="inline-flex items-center gap-1 shrink-0">
                    {item.keys.map((k) => (
                      <kbd
                        key={k}
                        className="px-1.5 py-0.5 rounded font-mono text-[11px] font-medium border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-800 text-slate-700 dark:text-slate-200"
                      >
                        {k}
                      </kbd>
                    ))}
                  </span>
                </div>
              ))}
            </div>
          </div>
        ))}
      </div>
    </Modal>
  );
}
