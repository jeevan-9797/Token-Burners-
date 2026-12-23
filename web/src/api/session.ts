import { createClient } from "@supabase/supabase-js";

export const hosted = import.meta.env.MODE === "vercel";
const url = import.meta.env.VITE_SUPABASE_URL ?? "";
const key = import.meta.env.VITE_SUPABASE_PUBLISHABLE_KEY ?? "";
export const authClient =
  hosted && /^https:\/\/[a-z0-9]{20}\.supabase\.co\/?$/.test(url) &&
  /^sb_publishable_[a-zA-Z0-9_-]{16,200}$/.test(key)
    ? createClient(url, key, {
        auth: { persistSession: false, detectSessionInUrl: false },
      })
    : null;
