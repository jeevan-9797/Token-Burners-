import { useEffect, useState, type FormEvent, type ReactNode } from "react";
import { authClient, hosted } from "../api/session";

export function SignInGate({ children }: { children: ReactNode }) {
  const [signedIn, setSignedIn] = useState(false);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    if (!authClient) return;
    const { data } = authClient.auth.onAuthStateChange((_, session) => setSignedIn(!!session));
    return () => data.subscription.unsubscribe();
  }, []);
  if (!hosted) return children;
  const client = authClient;
  if (!client) {
    return <main className="wrap page"><p role="alert">The sign-in service is not connected.</p></main>;
  }

  const signIn = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const form = event.currentTarget;
    const values = new FormData(form);
    setError("");
    setPending(true);
    try {
      const { error: failure } = await client.auth.signInWithPassword({
        email: String(values.get("email") ?? ""), password: String(values.get("password") ?? ""),
      });
      if (failure) setError("Sign-in failed. Check your credentials or try again.");
    } catch {
      setError("Sign-in is temporarily unavailable.");
    } finally {
      form.reset();
      setPending(false);
    }
  };

  if (signedIn) return (
    <>
      <div className="wrap">
        <button type="button" className="button small" onClick={() => {
          void client.auth.signOut({ scope: "local" }).then(({ error: failure }) => {
            if (failure) setError("Sign-out failed. Close this tab to clear the local session.");
          });
        }}>Sign out</button>
        {error && <p role="alert">{error}</p>}
      </div>
      {children}
    </>
  );
  return (
    <main className="wrap page">
      <h1 className="display">Sign in to ChainProof</h1>
      {error && <p role="alert">{error}</p>}
      <form onSubmit={(event) => void signIn(event)}>
        <label className="field">Email<input name="email" type="email" autoComplete="username" required /></label>
        <label className="field">Password<input name="password" type="password" autoComplete="current-password" required /></label>
        <button className="button primary" disabled={pending}>{pending ? "Signing in…" : "Sign in"}</button>
      </form>
    </main>
  );
}
