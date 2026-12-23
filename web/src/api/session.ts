import { createClient } from "@supabase/supabase-js";

export const hosted = import.meta.env.MODE === "vercel";
const url = import.meta.env.VITE_SUPABASE_URL ?? "";
const key = import.meta.env.VITE_SUPABASE_PUBLISHABLE_KEY ?? "";
const authConfigured =
  hosted && /^https:\/\/[a-z0-9]{20}\.supabase\.co\/?$/.test(url) &&
  /^sb_publishable_[a-zA-Z0-9_-]{16,200}$/.test(key);

export const authClient = authConfigured
  ? createClient(url, key, { auth: { persistSession: false, detectSessionInUrl: false } })
  : null;

export function createInviteAuth() {
  if (!authConfigured) return null;
  return createClient(url, key, {
    auth: {
      storageKey: "chainproof-invite",
      persistSession: false,
      detectSessionInUrl: false,
      autoRefreshToken: false,
    },
  }).auth;
}
