import type { Finding } from "./types.js";

/**
 * Trust tiers. The default report shows only findings you can act on without a second opinion.
 *  confirmed  – a live test demonstrated it (proof attached)
 *  likely     – checks whose evidence is structural and has been right on real code (a table with RLS off, a live key in source)
 *  review     – heuristic: plausible but frequently wrong without human context. Shown with --all.
 */
export type Tier = "confirmed" | "likely" | "review";

const LIKELY = new Set([
  "secrets/hardcoded", "secrets/env-not-ignored", "secrets/git-history", "secrets/client-exposed-env", "secrets/service-role-in-client",
  "ai/key-in-client", "supabase/rls-missing", "supabase/policy-open", "supabase/anon-grants", "supabase/policy-missing-check", "supabase/storage",
  "supabase/edge-jwt-off", "firebase/rules-open", "appwrite/permissions", "pocketbase/rules", "convex/auth", "deps/vulnerable", "deps/typosquat",
  "payments/client-trusted-price", "authz/mass-assignment",
]);

export function tierOf(f: Finding): Tier {
  if (f.proof) return "confirmed";
  if (LIKELY.has(f.checkId) && f.confidence >= 0.8) return "likely";
  // two independent signals agree: no longer a lone heuristic
  if (f.corroboratedBy?.length && (f.severity === "high" || f.severity === "critical") && f.confidence >= 0.55) return "likely";
  // injection / command-exec / service-role-write class: severe enough that hiding a real one costs more than showing a noisy one
  if (f.severity === "critical" && f.confidence >= 0.6) return "likely";
  return "review";
}

export function splitTiers(findings: Finding[]): { shown: Finding[]; review: Finding[] } {
  const shown: Finding[] = [], review: Finding[] = [];
  for (const f of findings) { f.tier = tierOf(f); (f.tier === "review" ? review : shown).push(f); }
  return { shown, review };
}
