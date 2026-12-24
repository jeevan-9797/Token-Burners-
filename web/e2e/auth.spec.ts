import { expect, test } from "@playwright/test";

const password = "browser-fixture-password";
const email = "verification@example.invalid";
const supabase = "https://abcdefghijklmnopqrst.supabase.co/auth/v1";
const user = { id: "17faeef6-9b5c-4632-adf5-58ed8024aabc", email, aud: "authenticated", role: "authenticated" };
const token = [
  { alg: "HS256" }, { sub: user.id, exp: Math.floor(Date.now() / 1000) + 3600 },
].map((part) => Buffer.from(JSON.stringify(part)).toString("base64url")).join(".") + ".fixture";
const refresh = "fixture-refresh-token";

test.beforeEach(async ({ page }) => {
  await page.route(`${supabase}/**`, async (route) => {
    const url = new URL(route.request().url());
    if (url.pathname.endsWith("/signup")) {
      return route.fulfill({ json: { ...user, identities: [] } });
    }
    if (url.pathname.endsWith("/recover") || url.pathname.endsWith("/logout")) {
      return route.fulfill({ json: {} });
    }
    if (url.pathname.endsWith("/user")) {
      return route.fulfill({ json: user });
    }
    if (url.pathname.endsWith("/token")) {
      if (route.request().postDataJSON().password !== password) {
        return route.fulfill({ status: 400, json: { code: "invalid_credentials", msg: "private fixture details" } });
      }
      return route.fulfill({
        json: { user, access_token: token, refresh_token: refresh, token_type: "bearer", expires_in: 3600 },
      });
    }
    await route.abort();
  });
});

test("account confirmation, sign-in error, sign-in and sign-out", async ({ page }) => {
  await page.goto("/application");
  await page.getByRole("button", { name: "Create account" }).click();
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Password", { exact: true }).fill(password);
  await page.getByLabel("Confirm password").fill(password);
  await page.getByRole("button", { name: "Create account" }).click();
  await expect(page.getByRole("status")).toContainText("Check your inbox");
  await page.getByRole("button", { name: "Back to sign in" }).click();
  await page.getByLabel("Password", { exact: true }).fill("invalid-password");
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page.getByRole("alert")).toContainText("Check your credentials");
  await expect(page.getByRole("alert")).not.toContainText("private fixture");
  await page.getByLabel("Password", { exact: true }).fill(password);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page.getByLabel("Project ZIP")).toBeVisible();
  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page.getByRole("heading", { name: "Sign in to ChainProof" })).toBeVisible();
  await expect(page.getByLabel("Project ZIP")).toHaveCount(0);
});

test("requests recovery and sets a password without leaving tokens in the address", async ({ page }) => {
  await page.goto("/");
  await page.getByRole("button", { name: "Forgot password?" }).click();
  await page.getByLabel("Email").fill(email);
  const request = page.waitForRequest((req) => new URL(req.url()).pathname.endsWith("/recover"));
  await page.getByRole("button", { name: "Send reset link" }).click();
  expect(new URL((await request).url()).searchParams.get("redirect_to")).toBe(
    new URL("/auth/reset", page.url()).href,
  );
  await expect(page.getByRole("status")).toContainText("If an account exists");
  await page.goto(`/auth/reset#type=recovery&access_token=${token}&refresh_token=${refresh}`);
  await page.getByRole("button", { name: "Verify password reset link" }).click();
  await page.getByLabel("New password").fill(password);
  await page.getByLabel("Confirm password").fill(password);
  await page.getByRole("button", { name: "Set password" }).click();
  await expect(page.getByRole("status")).toContainText("Your password is set");
  expect(new URL(page.url()).hash).toBe("");
  await page.getByRole("link", { name: "Sign in to ChainProof" }).click();
  await expect(page.getByRole("heading", { name: "Sign in to ChainProof" })).toBeVisible();
});
