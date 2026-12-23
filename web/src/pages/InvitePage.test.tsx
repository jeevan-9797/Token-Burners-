// @vitest-environment jsdom
import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { afterEach, expect, test, vi } from "vitest";
import { InvitePage } from "./InvitePage";

const { auth } = vi.hoisted(() => ({
  auth: {
    setSession: vi.fn(),
    updateUser: vi.fn(),
    signOut: vi.fn().mockResolvedValue({ error: null }),
    dispose: vi.fn().mockResolvedValue(undefined),
  },
}));
vi.mock("../api/session", () => ({ createInviteAuth: () => auth }));

const fragment = "#type=invite&access_token=fixture.access.token.value&refresh_token=fixture-refresh";

function open(hash: string) {
  window.history.replaceState(null, "", `/auth/invite${hash}`);
  render(<MemoryRouter><InvitePage fragment={hash} /></MemoryRouter>);
}

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

test("removes invite credentials from the address and sets a confirmed user's password", async () => {
  auth.setSession.mockResolvedValue({
    data: { user: { email: "invited@example.com" } },
    error: null,
  });
  auth.updateUser.mockResolvedValue({ error: null });
  open(fragment);
  expect(window.location.hash).toBe("");
  expect(auth.setSession).not.toHaveBeenCalled();

  await userEvent.click(screen.getByRole("button", { name: "Verify invitation" }));
  expect(await screen.findByText("Set a password for invited@example.com.")).toBeTruthy();
  expect(auth.setSession).toHaveBeenCalledWith({
    access_token: "fixture.access.token.value",
    refresh_token: "fixture-refresh",
  });
  await userEvent.type(screen.getByLabelText("New password"), "test-password-123");
  await userEvent.type(screen.getByLabelText("Confirm password"), "test-password-456");
  await userEvent.click(screen.getByRole("button", { name: "Set password" }));
  expect(await screen.findByRole("alert")).toBeTruthy();
  expect(auth.updateUser).not.toHaveBeenCalled();

  await userEvent.clear(screen.getByLabelText("Confirm password"));
  await userEvent.type(screen.getByLabelText("Confirm password"), "test-password-123");
  await userEvent.click(screen.getByRole("button", { name: "Set password" }));
  expect((await screen.findByRole("status")).textContent).toContain("Your password is set.");
  expect(auth.updateUser).toHaveBeenCalledWith({ password: "test-password-123" });
  expect(auth.signOut).toHaveBeenCalledWith({ scope: "local" });
});

test.each(["", fragment.replace("type=invite", "type=recovery"), fragment + "&error_code=otp_expired"])(
  "rejects fragments that cannot grant an invitation session",
  (hash) => {
    open(hash);
    expect(screen.getByRole("alert").textContent).toMatch(/invalid or expired/);
    expect(screen.queryByRole("button", { name: "Verify invitation" })).toBeNull();
    expect(auth.setSession).not.toHaveBeenCalled();
  },
);

test("does not show password input when Supabase rejects the invitation", async () => {
  auth.setSession.mockResolvedValue({ data: { user: null }, error: new Error("invalid") });
  open(fragment);
  await userEvent.click(screen.getByRole("button", { name: "Verify invitation" }));
  expect((await screen.findByRole("alert")).textContent).toMatch(/invalid or expired/);
  expect(screen.queryByLabelText("New password")).toBeNull();
});
