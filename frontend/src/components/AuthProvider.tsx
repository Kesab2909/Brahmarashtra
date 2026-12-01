"use client";

import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useState,
  type FormEvent,
  type ReactNode,
} from "react";
import { KeyRound, Lock, ShieldAlert, Unlock } from "lucide-react";

import {
  ApiError,
  getOperatorToken,
  loginOperator,
  logoutOperator,
  onUnauthorized,
} from "@/lib/api";

interface AuthContextValue {
  authVersion: number;
  isLocked: boolean;
  openLoginModal: () => void;
  lockSession: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue>({
  authVersion: 0,
  isLocked: false,
  openLoginModal: () => undefined,
  lockSession: async () => undefined,
});

export function useOperatorAuth(): AuthContextValue {
  return useContext(AuthContext);
}

export function AuthProvider({ children }: { children: ReactNode }) {
  const [authVersion, setAuthVersion] = useState(0);
  const [showModal, setShowModal] = useState(false);
  const [secretInput, setSecretInput] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [hasToken, setHasToken] = useState(false);

  useEffect(() => {
    setHasToken(Boolean(getOperatorToken()));
    return onUnauthorized(() => {
      setShowModal(true);
    });
  }, []);

  const openLoginModal = useCallback(() => {
    setErrorMsg(null);
    setShowModal(true);
  }, []);

  const lockSession = useCallback(async () => {
    await logoutOperator();
    setHasToken(false);
    setAuthVersion((v) => v + 1);
    setShowModal(true);
  }, []);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!secretInput.trim()) {
      setErrorMsg("Enter OPERATOR_SECRET_KEY to unlock.");
      return;
    }
    setSubmitting(true);
    setErrorMsg(null);
    try {
      await loginOperator(secretInput);
      setHasToken(true);
      setSecretInput("");
      setShowModal(false);
      setAuthVersion((v) => v + 1);
    } catch (err) {
      if (err instanceof ApiError) {
        setErrorMsg(err.message);
      } else {
        setErrorMsg("Unable to reach backend authentication endpoint.");
      }
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <AuthContext.Provider
      value={{
        authVersion,
        isLocked: showModal && !hasToken,
        openLoginModal,
        lockSession,
      }}
    >
      {children}

      {showModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/85 p-4 backdrop-blur-sm">
          <div className="w-full max-w-md rounded-xl border border-slate-700 bg-slate-900 p-6 shadow-2xl">
            <div className="mb-4 flex items-center gap-3">
              <div className="flex h-10 w-10 items-center justify-center rounded-lg border border-amber-500/40 bg-amber-500/10 text-amber-400">
                <Lock className="h-5 w-5" />
              </div>
              <div>
                <h2 className="text-base font-semibold text-slate-100">
                  Operator Command Gate
                </h2>
                <p className="text-xs text-slate-400">
                  Authenticate with <code className="font-mono text-slate-300">OPERATOR_SECRET_KEY</code>
                </p>
              </div>
            </div>

            <form onSubmit={handleSubmit} className="space-y-4">
              <div>
                <label
                  htmlFor="operator-secret-input"
                  className="mb-1.5 block text-xs font-medium uppercase tracking-wider text-slate-400"
                >
                  Operator Secret Key
                </label>
                <div className="relative">
                  <KeyRound className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-500" />
                  <input
                    id="operator-secret-input"
                    type="password"
                    autoFocus
                    value={secretInput}
                    onChange={(e) => setSecretInput(e.target.value)}
                    placeholder="dev-secret-key-change-me"
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 py-2 pl-9 pr-3 font-mono text-sm text-slate-100 placeholder:text-slate-600 focus:border-emerald-500 focus:outline-none"
                  />
                </div>
              </div>

              {errorMsg && (
                <div className="flex items-start gap-2 rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-300">
                  <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" />
                  <span>{errorMsg}</span>
                </div>
              )}

              <div className="flex items-center justify-end gap-2 pt-1">
                <button
                  type="button"
                  onClick={() => setShowModal(false)}
                  className="rounded-lg border border-slate-700 px-3 py-2 text-xs font-medium text-slate-300 hover:bg-slate-800"
                >
                  Dismiss
                </button>
                <button
                  type="submit"
                  disabled={submitting}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-4 py-2 text-xs font-semibold text-white hover:bg-emerald-500 disabled:opacity-50"
                >
                  <Unlock className="h-3.5 w-3.5" />
                  {submitting ? "Unlocking..." : "Unlock Dashboard"}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </AuthContext.Provider>
  );
}
