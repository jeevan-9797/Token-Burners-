// @vitest-environment jsdom
import type { AuthChangeEvent, Session } from "@supabase/supabase-js";
import { act, cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useState } from "react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, expect, test, vi } from "vitest";
import { App } from "../App";
import { SignInGate } from "./SignInGate";

const { auth, listeners } = vi.hoisted(() => {
  const listeners = new Set<(event: AuthChangeEvent, session: Session | null) => void>();
  return {
    listeners,
    auth: {
      onAuthStateChange: vi.fn((listener: (event: AuthChangeEvent, session: Session | null) => void) => {
        listeners.add(listener);
        return { data: { subscription: { unsubscribe: () => listeners.delete(listener) } } };
      }),
      signInWithPassword: vi.fn(),
      signUp: vi.fn(),
      resetPasswordForEmail: vi.fn(),
      updateUser: vi.fn(),
      signOut: vi.fn(),
    },
  };
});
vi.mock("../api/session", () => ({ hosted: true, authClient: { auth } }));

const email = "verification@example.invalid";
const password = "test-password-123";
const session = (id: string) => ({ user: { id, email } }) as Session;
function emit(event: AuthChangeEvent, value: Session | null) {
  for (const listen of listeners) listen(event, value);
}

async function credentials() {
  await userEvent.type(screen.getByLabelText("Email"), email);
  await userEvent.type(screen.getByLabelText("Password", { exact: true }), password);
}

function open() {
  render(<SignInGate><p>Account workspace</p></SignInGate>);
}

afterEach(() => {
  cleanup();
  vi.resetAllMocks();
});

test("signs in and keeps provider error details private", async () => {
  auth.signInWithPassword.mockResolvedValueOnce({ error: { message: "provider debug" } });
  auth.signInWithPassword.mockImplementationOnce(() => {
    emit("SIGNED_IN", session("alice"));
    return Promise.resolve({ error: null });
  });
  open();
  await credentials();
  await userEvent.click(screen.getByRole("button", { name: "Show password" }));
  expect(screen.getByLabelText("Password", { exact: true })).toHaveProperty("type", "text");
  await userEvent.click(screen.getByRole("button", { name: /^Sign in$/ }));
  expect((await screen.findByRole("alert")).textContent).toMatch(/Check your credentials/);
  expect(screen.queryByText("provider debug")).toBeNull();
  await userEvent.type(screen.getByLabelText("Password", { exact: true }), password);
  await userEvent.click(screen.getByRole("button", { name: /^Sign in$/ }));
  expect(await screen.findByText("Account workspace")).toBeTruthy();
  expect(auth.signInWithPassword).toHaveBeenLastCalledWith({ email, password });
});

test.each([false, true])("creates an account with an immediate session: %s", async (immediate) => {
  auth.signUp.mockImplementationOnce(() => {
    if (immediate) emit("SIGNED_IN", session("alice"));
    return Promise.resolve({ data: { session: immediate ? session("alice") : null }, error: null });
  });
  open();
  await userEvent.click(screen.getByRole("button", { name: "Create account" }));
  await credentials();
  await userEvent.type(screen.getByLabelText("Confirm password"), "test-password-456");
  await userEvent.click(screen.getByRole("button", { name: "Create account" }));
  expect(screen.getByRole("alert").textContent).toContain("Enter the same password twice");
  expect(auth.signUp).not.toHaveBeenCalled();
  await userEvent.clear(screen.getByLabelText("Confirm password"));
  await userEvent.type(screen.getByLabelText("Confirm password"), password);
  await userEvent.click(screen.getByRole("button", { name: "Create account" }));
  expect(auth.signUp).toHaveBeenCalledWith({
    email, password, options: { emailRedirectTo: window.location.origin },
  });
  if (immediate) expect(await screen.findByText("Account workspace")).toBeTruthy();
  else {
    expect((await screen.findByRole("status")).textContent).toMatch(/Check your inbox/);
    expect(screen.queryByText("Account workspace")).toBeNull();
  }
});

test("uses a same-origin recovery callback and a non-enumerating response", async () => {
  auth.resetPasswordForEmail.mockResolvedValue({ error: { status: 404, message: "unknown user" } });
  open();
  await userEvent.click(screen.getByRole("button", { name: "Forgot password?" }));
  await userEvent.type(screen.getByLabelText("Email"), email);
  await userEvent.click(screen.getByRole("button", { name: "Send reset link" }));
  expect((await screen.findByRole("status")).textContent).toMatch(/If an account exists/);
  expect(auth.resetPasswordForEmail).toHaveBeenCalledWith(email, {
    redirectTo: window.location.origin + "/auth/reset",
  });
});

test("remounts private pages when the account changes", async () => {
  function PrivatePage() {
    const [report, setReport] = useState("");
    return <button onClick={() => setReport("Alice’s report")}>{report || "Load report"}</button>;
  }
  auth.signOut.mockImplementationOnce(() => {
    emit("SIGNED_OUT", null);
    return Promise.resolve({ error: null });
  });
  render(<SignInGate><PrivatePage /></SignInGate>);
  act(() => emit("SIGNED_IN", session("alice")));
  await userEvent.click(screen.getByText("Load report"));
  act(() => emit("SIGNED_IN", session("bob")));
  expect(screen.queryByText("Alice’s report")).toBeNull();
  expect(screen.getByText("Load report")).toBeTruthy();
  await userEvent.click(screen.getByRole("button", { name: "Sign out" }));
  expect(await screen.findByRole("heading", { name: "Sign in to ChainProof" })).toBeTruthy();
});

test("a recovery event hides private pages and updates the password before returning to sign-in", async () => {
  auth.updateUser.mockResolvedValue({ error: null });
  auth.signOut.mockResolvedValue({ error: null });
  render(<MemoryRouter initialEntries={["/history"]}><App /></MemoryRouter>);
  act(() => emit("PASSWORD_RECOVERY", session("alice")));
  expect(screen.queryByRole("navigation", { name: "Primary" })).toBeNull();
  await userEvent.type(screen.getByLabelText("New password"), password);
  await userEvent.type(screen.getByLabelText("Confirm password"), password);
  await userEvent.click(screen.getByRole("button", { name: "Set password" }));
  expect(auth.updateUser).toHaveBeenCalledWith({ password });
  await userEvent.click(await screen.findByRole("link", { name: "Sign in to ChainProof" }));
  expect(await screen.findByRole("heading", { name: "Sign in to ChainProof" })).toBeTruthy();
});
