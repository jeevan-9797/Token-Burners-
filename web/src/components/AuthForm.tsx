import { useState, type FormEvent } from "react";
import type { SupabaseClient } from "@supabase/supabase-js";

export const MIN_PASSWORD_LENGTH = 12;
type Mode = "signin" | "signup" | "forgot";

const titles = {
  signin: "Sign in to ChainProof",
  signup: "Create a ChainProof account",
  forgot: "Reset your password",
};
const submitLabels = { signin: "Sign in", signup: "Create account", forgot: "Send reset link" };

export function AuthForm({ auth }: { auth: SupabaseClient["auth"] }) {
  const [mode, setMode] = useState<Mode>("signin");
  const [email, setEmail] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  const changeMode = (next: Mode) => {
    setMode(next);
    setShowPassword(false);
    setError("");
    setNotice("");
  };

  const submit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (pending) return;
    setError("");
    setNotice("");
    const form = event.currentTarget;
    const fields = new FormData(form);
    const address = email.trim();
    const password = String(fields.get("password") ?? "");
    if (!form.checkValidity() || !address) {
      setError("Enter a valid email address and fill in the required fields.");
      return;
    }
    if (mode === "signup") {
      if (password.length < MIN_PASSWORD_LENGTH) {
        setError(`Use at least ${MIN_PASSWORD_LENGTH} characters for your password.`);
        return;
      }
      if (fields.get("confirmation") !== password) {
        setError("Enter the same password twice.");
        return;
      }
    }

    setPending(true);
    try {
      if (mode === "forgot") {
        const redirectTo = new URL("/auth/reset", window.location.origin).href;
        await auth.resetPasswordForEmail(address, { redirectTo });
        setNotice("If an account exists for this email, you’ll receive a password reset link.");
      } else if (mode === "signup") {
        const { data, error: failure } = await auth.signUp({
          email: address, password, options: { emailRedirectTo: window.location.origin },
        });
        if (failure) {
          setError(failure.code === "signup_disabled"
            ? "Account creation is currently closed. Contact the ChainProof team for access."
            : "We couldn’t create an account. Check your details or try again later.");
        } else if (!data.session) {
          setNotice("Check your inbox to confirm your email, then sign in.");
        }
      } else {
        const { error: failure } = await auth.signInWithPassword({ email: address, password });
        if (failure) setError("Sign-in failed. Check your credentials or try again.");
      }
      for (const name of ["password", "confirmation"]) {
        const input = form.elements.namedItem(name);
        if (input instanceof HTMLInputElement) input.value = "";
      }
      setShowPassword(false);
    } catch {
      setError("The sign-in service is temporarily unavailable. Try again later.");
    } finally {
      setPending(false);
    }
  };

  return (
    <main className="wrap page">
      <div className="auth-panel">
        <h1 className="display">{titles[mode]}</h1>
        {error && <p className="field-error" role="alert">{error}</p>}
        {notice && <p role="status">{notice}</p>}
        <form className="auth-form" key={mode} onSubmit={(event) => void submit(event)} noValidate>
          <label className="field">
            Email<input name="email" type="email" value={email} onChange={(event) => setEmail(event.target.value)} autoComplete="username" required />
          </label>
          {mode !== "forgot" && (
            <>
              <label className="field">
                Password<input name="password" type={showPassword ? "text" : "password"} autoComplete={mode === "signup" ? "new-password" : "current-password"} required />
              </label>
              {mode === "signup" && (
                <label className="field">
                  Confirm password<input name="confirmation" type={showPassword ? "text" : "password"} autoComplete="new-password" required />
                </label>
              )}
              <button className="button small" type="button" onClick={() => setShowPassword(!showPassword)}>
                {showPassword ? "Hide password" : "Show password"}
              </button>
            </>
          )}
          <button className="button primary" disabled={pending} aria-busy={pending}>
            {pending ? "Submitting…" : submitLabels[mode]}
          </button>
        </form>
        <div className="auth-actions">
          {mode === "signin" ? (
            <>
              <button className="button small" type="button" disabled={pending} onClick={() => changeMode("signup")}>Create account</button>
              <button className="button small" type="button" disabled={pending} onClick={() => changeMode("forgot")}>Forgot password?</button>
            </>
          ) : (
            <button className="button small" type="button" disabled={pending} onClick={() => changeMode("signin")}>Back to sign in</button>
          )}
        </div>
      </div>
    </main>
  );
}
