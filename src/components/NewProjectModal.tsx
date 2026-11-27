import { useState } from 'react';
import { Modal } from './Modal';

interface NewProjectModalProps {
  open: boolean;
  onClose: () => void;
  onCreate: (input: {
    name: string;
    description: string;
    starterTemplate: 'empty' | 'api_starter';
  }) => Promise<void>;
}

export function NewProjectModal({ open, onClose, onCreate }: NewProjectModalProps) {
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [starterTemplate, setStarterTemplate] = useState<'empty' | 'api_starter'>('empty');
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (name.trim().length < 2) {
      setError('Project name must be at least 2 characters.');
      return;
    }
    setSubmitting(true);
    setError(null);
    try {
      await onCreate({ name: name.trim(), description: description.trim(), starterTemplate });
      setName('');
      setDescription('');
      setStarterTemplate('empty');
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create project.');
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <Modal
      open={open}
      onClose={onClose}
      closeDisabled={submitting}
      ariaLabelledBy="new-project-title"
      title="Create Encrypted Project"
      subtitle="Generates a dedicated 256-bit AES-GCM key locally in your browser."
      maxWidthClass="max-w-md"
    >
      <form onSubmit={handleSubmit} className="p-5 space-y-4">
        <div>
          <label
            htmlFor="new-project-name"
            className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5"
          >
            Project Name
          </label>
          <input
            id="new-project-name"
            type="text"
            required
            autoFocus
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="Billing Worker"
            className="w-full px-3 py-2 text-sm rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#0B0F14] text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-teal-700/30"
          />
        </div>

        <div>
          <label
            htmlFor="new-project-desc"
            className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5"
          >
            Description (optional)
          </label>
          <input
            id="new-project-desc"
            type="text"
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            placeholder="Background invoice jobs and PDF signing keys"
            className="w-full px-3 py-2 text-sm rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#0B0F14] text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-teal-700/30"
          />
        </div>

        <div>
          <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
            Starter Secrets
          </span>
          <div className="grid grid-cols-2 gap-2">
            <button
              type="button"
              onClick={() => setStarterTemplate('empty')}
              className={`p-2.5 rounded-md border text-left transition-colors ${
                starterTemplate === 'empty'
                  ? 'border-teal-700 dark:border-teal-400 bg-teal-700/[0.06] dark:bg-teal-400/[0.08]'
                  : 'border-slate-200 dark:border-slate-800 hover:border-slate-300 dark:hover:border-slate-700'
              }`}
            >
              <div className="text-xs font-medium text-slate-900 dark:text-slate-100">Empty Vault</div>
              <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                Start blank or import .env
              </div>
            </button>
            <button
              type="button"
              onClick={() => setStarterTemplate('api_starter')}
              className={`p-2.5 rounded-md border text-left transition-colors ${
                starterTemplate === 'api_starter'
                  ? 'border-teal-700 dark:border-teal-400 bg-teal-700/[0.06] dark:bg-teal-400/[0.08]'
                  : 'border-slate-200 dark:border-slate-800 hover:border-slate-300 dark:hover:border-slate-700'
              }`}
            >
              <div className="text-xs font-medium text-slate-900 dark:text-slate-100">
                API Starter Kit
              </div>
              <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                Seeds JWT &amp; webhook keys
              </div>
            </button>
          </div>
        </div>

        {error && (
          <p className="text-xs text-red-600 dark:text-red-400" role="alert">
            {error}
          </p>
        )}

        <div className="flex items-center justify-end gap-2 pt-2 border-t border-slate-100 dark:border-slate-800">
          <button
            type="button"
            disabled={submitting}
            onClick={onClose}
            className="px-3.5 py-2 rounded-md text-xs font-medium text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
          >
            Cancel
          </button>
          <button
            type="submit"
            disabled={submitting}
            className="px-4 py-2 rounded-md text-xs font-medium bg-teal-700 text-white hover:bg-teal-800 disabled:opacity-50 transition-colors"
          >
            {submitting ? 'Creating Vault...' : 'Create Project'}
          </button>
        </div>
      </form>
    </Modal>
  );
}
