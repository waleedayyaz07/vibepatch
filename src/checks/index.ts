import type { Check } from "../core/types.js";
import { hardcodedSecrets, envNotIgnored, envInHistory, clientExposedEnv, serviceRoleInClient } from "./secrets.js";
import { supabaseChecks } from "./supabase.js";
import { authzChecks } from "./authz.js";
import { appChecks } from "./app.js";
import { extraChecks } from "./extra.js";
import { flowChecks } from "./flows.js";
import { backendChecks } from "./backends.js";

export const ALL_CHECKS: Check[] = [
  hardcodedSecrets, envNotIgnored, envInHistory, clientExposedEnv, serviceRoleInClient,
  ...supabaseChecks,
  ...authzChecks,
  ...appChecks,
  ...extraChecks,
  ...flowChecks,
  ...backendChecks,
];
