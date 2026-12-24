import { Fragment, useEffect, useState, type ReactNode } from "react";
import { authClient, hosted } from "../api/session";
import { AuthForm } from "./AuthForm";

export function SignInGate({ children }: { children: ReactNode }) {
  const [owner, setOwner] = useState<string | null>(null);
  const [error, setError] = useState("");

  useEffect(() => {
    if (!authClient) return;
    const { data } = authClient.auth.onAuthStateChange((event, session) => {
      setOwner(event === "PASSWORD_RECOVERY" ? null : session?.user.id ?? null);
      setError("");
    });
    return () => data.subscription.unsubscribe();
  }, []);
  if (!hosted) return children;
  const client = authClient;
  if (!client) {
    return <main className="wrap page"><p role="alert">The sign-in service is not connected.</p></main>;
  }
  if (!owner) return <AuthForm auth={client.auth} />;
  return (
    <Fragment key={owner}>
      <div className="wrap">
        <button type="button" className="button small" onClick={() => {
          setError("");
          void client.auth.signOut({ scope: "local" }).then(({ error: failure }) => {
            if (failure) setError("Sign-out failed. Close this tab to clear the local session.");
          }).catch(() => setError("Sign-out failed. Close this tab to clear the local session."));
        }}>Sign out</button>
        {error && <p role="alert">{error}</p>}
      </div>
      {children}
    </Fragment>
  );
}
