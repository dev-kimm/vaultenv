import { useState } from 'react';
import { Eye, EyeOff, KeyRound, Lock, ShieldCheck, UserPlus } from 'lucide-react';
import type { DemoPersonaSummary, UserProfile } from '../types/vault';
import { estimateEntropyBits, getEntropyStrength } from '../lib/secretGen';
import { Avatar } from './Avatar';

interface AuthLockModalProps {
  lockedUser: UserProfile | null;
  demoPersonas: DemoPersonaSummary[];
  onUnlockWithPassphrase: (passphrase: string) => Promise<void>;
  onSignIn: (email: string, password: string, passphrase: string) => Promise<void>;
  onRegister: (input: {
    name: string;
    email: string;
    password: string;
    passphrase: string;
  }) => Promise<void>;
  onSelectDemoPersona: (email: string) => Promise<void>;
}

type AuthTab = 'unlock' | 'signin' | 'register';

export function AuthLockModal({
  lockedUser,
  demoPersonas,
  onUnlockWithPassphrase,
  onSignIn,
  onRegister,
  onSelectDemoPersona,
}: AuthLockModalProps) {
  const [tab, setTab] = useState<AuthTab>(lockedUser ? 'unlock' : 'signin');
  const [passphrase, setPassphrase] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [name, setName] = useState('');
  const [showPassphrase, setShowPassphrase] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const passphraseStrength =
    tab === 'register' && passphrase
      ? getEntropyStrength(estimateEntropyBits(passphrase))
      : null;

  async function handleUnlockSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!passphrase) {
      setError('Enter your master vault passphrase.');
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await onUnlockWithPassphrase(passphrase);
      setPassphrase('');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Incorrect master passphrase.');
    } finally {
      setBusy(false);
    }
  }

  async function handleSignInSubmit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await onSignIn(email.trim(), password, passphrase || password);
      setPassword('');
      setPassphrase('');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Sign-in failed.');
    } finally {
      setBusy(false);
    }
  }

  async function handleRegisterSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (password.length < 8) {
      setError('Login password must be at least 8 characters.');
      return;
    }
    if (passphrase.length < 8) {
      setError('Master vault passphrase must be at least 8 characters.');
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await onRegister({
        name: name.trim(),
        email: email.trim(),
        password,
        passphrase,
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Account creation failed.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="min-h-screen bg-[#F8F9FA] dark:bg-[#090D12] flex flex-col justify-center py-10 px-4 sm:px-6">
      <div className="mx-auto w-full max-w-2xl space-y-6">
        {/* Brand */}
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2.5">
            <div className="flex h-8 w-8 items-center justify-center rounded-md bg-teal-700 text-white shadow-xs">
              <ShieldCheck className="h-4 w-4" aria-hidden="true" />
            </div>
            <span className="font-display text-lg font-bold tracking-tight text-slate-900 dark:text-slate-100">
              VaultEnv
            </span>
          </div>
          <span className="text-xs text-slate-500 dark:text-slate-400">
            Zero-knowledge AES-256-GCM workspace
          </span>
        </div>

        {/* Main Card */}
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#11161D] shadow-sm overflow-hidden">
          <div
            className="flex border-b border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-900/40"
            role="tablist"
            aria-label="Vault authentication mode"
          >
            {lockedUser && (
              <button
                type="button"
                role="tab"
                aria-selected={tab === 'unlock'}
                onClick={() => {
                  setTab('unlock');
                  setError(null);
                }}
                className={`flex-1 py-3 px-3 sm:px-4 text-xs font-medium inline-flex items-center justify-center gap-1.5 border-b-2 transition-colors ${
                  tab === 'unlock'
                    ? 'border-teal-700 dark:border-teal-400 text-slate-900 dark:text-slate-100 bg-white dark:bg-[#11161D]'
                    : 'border-transparent text-slate-500 dark:text-slate-400 hover:text-slate-800 dark:hover:text-slate-200'
                }`}
              >
                <Lock className="h-3.5 w-3.5" aria-hidden="true" />
                Unlock Vault
              </button>
            )}
            <button
              type="button"
              role="tab"
              aria-selected={tab === 'signin'}
              onClick={() => {
                setTab('signin');
                setError(null);
              }}
              className={`flex-1 py-3 px-3 sm:px-4 text-xs font-medium inline-flex items-center justify-center gap-1.5 border-b-2 transition-colors ${
                tab === 'signin'
                  ? 'border-teal-700 dark:border-teal-400 text-slate-900 dark:text-slate-100 bg-white dark:bg-[#11161D]'
                  : 'border-transparent text-slate-500 dark:text-slate-400 hover:text-slate-800 dark:hover:text-slate-200'
              }`}
            >
              <KeyRound className="h-3.5 w-3.5" aria-hidden="true" />
              Sign In
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={tab === 'register'}
              onClick={() => {
                setTab('register');
                setError(null);
              }}
              className={`flex-1 py-3 px-3 sm:px-4 text-xs font-medium inline-flex items-center justify-center gap-1.5 border-b-2 transition-colors ${
                tab === 'register'
                  ? 'border-teal-700 dark:border-teal-400 text-slate-900 dark:text-slate-100 bg-white dark:bg-[#11161D]'
                  : 'border-transparent text-slate-500 dark:text-slate-400 hover:text-slate-800 dark:hover:text-slate-200'
              }`}
            >
              <UserPlus className="h-3.5 w-3.5" aria-hidden="true" />
              Create Personal Vault
            </button>
          </div>

          <div className="p-5 sm:p-6">
            {tab === 'unlock' && lockedUser && (
              <form onSubmit={handleUnlockSubmit} className="space-y-4">
                <div className="flex items-center gap-3 pb-3 border-b border-slate-100 dark:border-slate-800">
                  <Avatar name={lockedUser.name} avatarKey={lockedUser.avatarKey} size="md" />
                  <div className="min-w-0">
                    <div className="text-sm font-semibold text-slate-900 dark:text-slate-100 truncate">
                      {lockedUser.name}
                    </div>
                    <div className="text-xs text-slate-500 dark:text-slate-400 truncate">
                      {lockedUser.email} · Keys cleared from browser memory
                    </div>
                  </div>
                </div>

                <div>
                  <label
                    htmlFor="unlock-passphrase"
                    className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5"
                  >
                    Master Vault Passphrase
                  </label>
                  <div className="relative">
                    <input
                      id="unlock-passphrase"
                      type={showPassphrase ? 'text' : 'password'}
                      required
                      autoFocus
                      value={passphrase}
                      onChange={(e) => setPassphrase(e.target.value)}
                      placeholder={
                        lockedUser.isDemo
                          ? 'Demo passphrase: vaultenv-demo-workspace'
                          : 'Enter your master passphrase'
                      }
                      className="w-full pl-3 pr-10 py-2 text-sm rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#0B0F14] text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-teal-700/30"
                    />
                    <button
                      type="button"
                      onClick={() => setShowPassphrase((v) => !v)}
                      aria-label={showPassphrase ? 'Hide passphrase' : 'Show passphrase'}
                      className="absolute right-2.5 top-1/2 -translate-y-1/2 p-1 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
                    >
                      {showPassphrase ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                    </button>
                  </div>
                  {lockedUser.isDemo && (
                    <div className="mt-2 flex flex-wrap items-center justify-between gap-2 text-xs text-slate-500 dark:text-slate-400">
                      <span>
                        Demo passphrase:{' '}
                        <code className="font-mono text-slate-700 dark:text-slate-300">
                          vaultenv-demo-workspace
                        </code>
                      </span>
                      <button
                        type="button"
                        onClick={() => setPassphrase('vaultenv-demo-workspace')}
                        className="text-xs font-medium text-teal-700 dark:text-teal-400 hover:underline"
                      >
                        Fill demo passphrase
                      </button>
                    </div>
                  )}
                </div>

                {error && (
                  <p className="text-xs text-red-600 dark:text-red-400" role="alert">
                    {error}
                  </p>
                )}

                <div className="flex items-center justify-end gap-2">
                  <button
                    type="submit"
                    disabled={busy}
                    className="px-4 py-2 rounded-md text-xs font-medium bg-teal-700 text-white hover:bg-teal-800 disabled:opacity-50 transition-colors"
                  >
                    {busy ? 'Deriving PBKDF2 Key...' : 'Unlock Vault'}
                  </button>
                </div>
              </form>
            )}

            {tab === 'signin' && (
              <form onSubmit={handleSignInSubmit} className="space-y-4">
                <div>
                  <label
                    htmlFor="signin-email"
                    className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5"
                  >
                    Email Address
                  </label>
                  <input
                    id="signin-email"
                    type="email"
                    required
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    placeholder="you@company.dev"
                    className="w-full px-3 py-2 text-sm rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#0B0F14] text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-teal-700/30"
                  />
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div>
                    <label
                      htmlFor="signin-password"
                      className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5"
                    >
                      Account Password
                    </label>
                    <input
                      id="signin-password"
                      type="password"
                      required
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      className="w-full px-3 py-2 text-sm rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#0B0F14] text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-teal-700/30"
                    />
                  </div>
                  <div>
                    <label
                      htmlFor="signin-passphrase"
                      className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5"
                    >
                      Master Vault Passphrase
                    </label>
                    <input
                      id="signin-passphrase"
                      type={showPassphrase ? 'text' : 'password'}
                      required
                      value={passphrase}
                      onChange={(e) => setPassphrase(e.target.value)}
                      placeholder="Never leaves your browser"
                      className="w-full px-3 py-2 text-sm rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#0B0F14] text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-teal-700/30"
                    />
                  </div>
                </div>

                {error && (
                  <p className="text-xs text-red-600 dark:text-red-400" role="alert">
                    {error}
                  </p>
                )}

                <div className="flex items-center justify-between gap-2">
                  <button
                    type="button"
                    onClick={() => setShowPassphrase((v) => !v)}
                    className="text-xs text-slate-500 hover:text-slate-700 dark:hover:text-slate-300"
                  >
                    {showPassphrase ? 'Hide passphrase' : 'Show passphrase'}
                  </button>
                  <button
                    type="submit"
                    disabled={busy}
                    className="px-4 py-2 rounded-md text-xs font-medium bg-teal-700 text-white hover:bg-teal-800 disabled:opacity-50 transition-colors"
                  >
                    {busy ? 'Authenticating...' : 'Sign In & Decrypt'}
                  </button>
                </div>
              </form>
            )}

            {tab === 'register' && (
              <form onSubmit={handleRegisterSubmit} className="space-y-4">
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div>
                    <label
                      htmlFor="reg-name"
                      className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5"
                    >
                      Full Name
                    </label>
                    <input
                      id="reg-name"
                      type="text"
                      required
                      value={name}
                      onChange={(e) => setName(e.target.value)}
                      placeholder="Alex Rivera"
                      className="w-full px-3 py-2 text-sm rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#0B0F14] text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-teal-700/30"
                    />
                  </div>
                  <div>
                    <label
                      htmlFor="reg-email"
                      className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5"
                    >
                      Email Address
                    </label>
                    <input
                      id="reg-email"
                      type="email"
                      required
                      value={email}
                      onChange={(e) => setEmail(e.target.value)}
                      placeholder="alex@company.dev"
                      className="w-full px-3 py-2 text-sm rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#0B0F14] text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-teal-700/30"
                    />
                  </div>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div>
                    <label
                      htmlFor="reg-password"
                      className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5"
                    >
                      Account Password (min 8 chars)
                    </label>
                    <input
                      id="reg-password"
                      type="password"
                      required
                      minLength={8}
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      className="w-full px-3 py-2 text-sm rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#0B0F14] text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-teal-700/30"
                    />
                  </div>
                  <div>
                    <label
                      htmlFor="reg-passphrase"
                      className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5"
                    >
                      Master Vault Passphrase (min 8 chars)
                    </label>
                    <input
                      id="reg-passphrase"
                      type={showPassphrase ? 'text' : 'password'}
                      required
                      minLength={8}
                      value={passphrase}
                      onChange={(e) => setPassphrase(e.target.value)}
                      placeholder="Used only in browser PBKDF2"
                      className="w-full px-3 py-2 text-sm rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#0B0F14] text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-teal-700/30"
                    />
                    {passphraseStrength && (
                      <div className="mt-1.5 space-y-1">
                        <div className="h-1 w-full rounded-full bg-slate-100 dark:bg-slate-800 overflow-hidden">
                          <div
                            className={`h-full transition-all ${passphraseStrength.barClass}`}
                            style={{ width: `${passphraseStrength.percent}%` }}
                          />
                        </div>
                        <div className={`text-[11px] font-medium ${passphraseStrength.textClass}`}>
                          Strength: {passphraseStrength.label}
                        </div>
                      </div>
                    )}
                  </div>
                </div>

                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Your master passphrase derives an AES-256 Key Encryption Key locally via PBKDF2
                  (150,000 iterations) and is never sent to the server.
                </p>

                {error && (
                  <p className="text-xs text-red-600 dark:text-red-400" role="alert">
                    {error}
                  </p>
                )}

                <div className="flex items-center justify-between gap-2">
                  <button
                    type="button"
                    onClick={() => setShowPassphrase((v) => !v)}
                    className="text-xs text-slate-500 hover:text-slate-700 dark:hover:text-slate-300"
                  >
                    {showPassphrase ? 'Hide passphrase' : 'Show passphrase'}
                  </button>
                  <button
                    type="submit"
                    disabled={busy}
                    className="px-4 py-2 rounded-md text-xs font-medium bg-teal-700 text-white hover:bg-teal-800 disabled:opacity-50 transition-colors"
                  >
                    {busy ? 'Generating Keys...' : 'Create Encrypted Vault'}
                  </button>
                </div>
              </form>
            )}
          </div>
        </div>

        {/* Seeded Team Workspace Quick Switch */}
        {demoPersonas.length > 0 && (
          <div className="space-y-2.5">
            <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
              Or continue directly into the seeded team workspace
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
              {demoPersonas.map((persona) => (
                <button
                  key={persona.id}
                  type="button"
                  disabled={busy}
                  onClick={async () => {
                    setBusy(true);
                    setError(null);
                    try {
                      await onSelectDemoPersona(persona.email);
                    } catch (err) {
                      setError(err instanceof Error ? err.message : 'Unable to open workspace.');
                    } finally {
                      setBusy(false);
                    }
                  }}
                  className="flex items-center gap-3 p-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#11161D] hover:border-teal-700/50 dark:hover:border-teal-400/50 text-left transition-colors"
                >
                  <Avatar name={persona.name} avatarKey={persona.avatarKey} size="md" />
                  <div className="min-w-0">
                    <div className="text-[13px] font-semibold text-slate-900 dark:text-slate-100 truncate">
                      {persona.name}
                    </div>
                    <div className="text-xs text-slate-500 dark:text-slate-400 truncate">
                      {persona.roleSummary}
                    </div>
                  </div>
                </button>
              ))}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
