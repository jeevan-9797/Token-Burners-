import { useEffect, useRef, useState, type FormEvent } from "react";
import { Link } from "react-router-dom";
import { createInviteAuth } from "../api/session";
import { MIN_PASSWORD_LENGTH } from "../components/AuthForm";

type PasswordIntent = "invite" | "recovery";

function linkSession(hash: string, intent: PasswordIntent) {
  const params = new URLSearchParams(hash.slice(1));
  const access_token = params.get("access_token") ?? "";
  const refresh_token = params.get("refresh_token") ?? "";
  if (
    params.get("type") !== intent ||
    params.has("error") ||
    params.has("error_code") ||
    !/^[\w.-]{20,8192}$/.test(access_token) ||
    !/^[\w.-]{8,2048}$/.test(refresh_token)
  ) return null;
  return { access_token, refresh_token };
}

export type PasswordAccount = {
  auth: NonNullable<ReturnType<typeof createInviteAuth>>;
  email: string;
};

export function InvitePage({
  fragment, intent = "invite", recoveryAccount, onDone,
}: {
  fragment: string;
  intent?: PasswordIntent;
  recoveryAccount?: PasswordAccount;
  onDone?: () => void;
}) {
  const expired = intent === "invite"
    ? "This invitation is invalid or expired. Ask for a new invitation."
    : "This password reset link is invalid or expired. Request a new reset link.";
  const credentials = useRef(linkSession(fragment, intent));
  const [account, setAccount] = useState<PasswordAccount | null>(recoveryAccount ?? null);
  const [pending, setPending] = useState(false);
  const [complete, setComplete] = useState(false);
  const [error, setError] = useState(credentials.current || recoveryAccount ? "" : expired);
  const inFlight = useRef(false);

  useEffect(() => {
    window.history.replaceState(window.history.state, "", window.location.pathname);
  }, []);

  useEffect(() => () => {
    if (!recoveryAccount) void account?.auth.dispose();
  }, [account, recoveryAccount]);

  const accept = async () => {
    const session = credentials.current;
    if (!session || inFlight.current) return;
    inFlight.current = true;
    setPending(true);
    setError("");
    credentials.current = null;
    let auth: ReturnType<typeof createInviteAuth> = null;
    let accepted = false;
    try {
      auth = createInviteAuth();
      if (!auth) {
        setError("The password service is unavailable. Reopen the email link and try again.");
        return;
      }
      const { data, error: failure } = await auth.setSession(session);
      if (failure || !data.user?.email) {
        setError(expired);
        return;
      }
      setAccount({ auth, email: data.user.email });
      accepted = true;
    } catch {
      setError("The link couldn’t be verified. Reopen it and try again.");
    } finally {
      if (!accepted) void auth?.dispose();
      inFlight.current = false;
      setPending(false);
    }
  };

  const savePassword = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!account || inFlight.current) return;
    const form = event.currentTarget;
    const fields = new FormData(form);
    const password = String(fields.get("password") ?? "");
    if (password.length < MIN_PASSWORD_LENGTH || fields.get("confirmation") !== password) {
      setError("Use at least 12 characters and enter the same password twice.");
      return;
    }
    inFlight.current = true;
    setPending(true);
    setError("");
    try {
      const { error: failure } = await account.auth.updateUser({ password });
      if (failure) {
        setError("The password couldn’t be saved. Try a different password or request a new link.");
        return;
      }
      form.reset();
      const signedOut = await account.auth.signOut({ scope: "local" }).catch(() => null);
      if (recoveryAccount && (!signedOut || signedOut.error)) {
        setError("Your password is set. Close this tab to clear the recovery session, then sign in.");
        setAccount(null);
        return;
      }
      setAccount(null);
      setComplete(true);
    } catch {
      setError("The password couldn't be saved. Try again.");
    } finally {
      inFlight.current = false;
      setPending(false);
    }
  };

  return (
    <main className="wrap page">
      <h1 className="display">Set your ChainProof password</h1>
      {error && <p role="alert">{error}</p>}
      {complete ? (
        <p role="status">Your password is set. <Link to="/" onClick={onDone}>Sign in to ChainProof</Link></p>
      ) : account ? (
        <form className="auth-form" onSubmit={(event) => void savePassword(event)}>
          <p>Set a password for {account.email}.</p>
          <label className="field">
            New password
            <input name="password" type="password" autoComplete="new-password" minLength={MIN_PASSWORD_LENGTH} required />
          </label>
          <label className="field">
            Confirm password
            <input name="confirmation" type="password" autoComplete="new-password" minLength={MIN_PASSWORD_LENGTH} required />
          </label>
          <button className="button primary" disabled={pending}>{pending ? "Saving…" : "Set password"}</button>
        </form>
      ) : (credentials.current || pending) ? (
        <button type="button" className="button primary" disabled={pending} onClick={() => void accept()}>
          {pending ? "Verifying…" : intent === "invite" ? "Verify invitation" : "Verify password reset link"}
        </button>
      ) : !recoveryAccount && <Link to="/">Back to sign-in</Link>}
    </main>
  );
}
