export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type Risk = "safe" | "review" | "risky";

export interface Location {
  file: string; // project-relative, forward slashes
  line?: number;
  column?: number;
  snippet?: string;
}

/** A concrete, mechanical edit to one file. */
export interface Edit {
  file: string;
  /** Exact text to replace (must occur exactly once unless replaceAll). */
  find?: string;
  replace?: string;
  replaceAll?: boolean;
  /** Create (or overwrite) a file with this content. */
  create?: string;
  /** Append to the end of a file (created if missing). */
  append?: string;
}

export interface Fix {
  summary: string;
  /** safe = batchable; review = show diff; risky = one-by-one, could change who can access data. */
  risk: Risk;
  edits: Edit[];
  /** What could break if this is applied. */
  mayBreak: string;
  /** Human follow-up steps that cannot be automated (e.g. rotate a key). */
  manualSteps?: string[];
}

/** Evidence that a finding is actually exploitable, produced by the verifier. */
export interface Proof {
  kind: "http" | "static-trace";
  summary: string;
  /** Reproduction the user can run (secrets redacted). */
  reproduce?: string;
  evidence?: string;
  verifiedAt: string;
}

export interface Finding {
  id: string; // stable: checkId + hash of location/subject
  checkId: string;
  title: string;
  severity: Severity;
  /** 0..1: how sure the static analysis is. Proof raises it to 1. */
  confidence: number;
  locations: Location[];
  /** Plain-language: what is wrong. */
  what: string;
  /** Plain-language: what an attacker can do. */
  impact: string;
  /** Plain-language: why this happens in AI-generated code. */
  why?: string;
  fix?: Fix;
  /** Opaque data for the verifier (e.g. table name). */
  subject?: Record<string, string>;
  proof?: Proof;
  cwe?: string;
  /** Why confidence/priority were adjusted (shown with --verbose and in JSON). */
  confidenceNotes?: string[];
  /** severity x confidence x proof, used for ordering. Higher = read first. */
  priority?: number;
  /** Rule snippet for agent rules files so the bug isn't regenerated. */
  agentRule?: string;
  /** Set when a finding was filtered out, and why (triage rule, ignore file...). */
  filteredBy?: string;
  /** Independent signals that agree with this finding (set by corroborate). */
  corroboratedBy?: string[];
  /** confirmed (proven live) | likely | review (heuristic; hidden unless --all). Set by splitTiers. */
  tier?: "confirmed" | "likely" | "review";
}

export interface SourceFile {
  path: string; // project-relative
  abs: string;
  text: string;
  ext: string;
}

export interface Project {
  root: string;
  files: SourceFile[];
  stack: StackInfo;
  fileByPath: Map<string, SourceFile>;
  /** Parsed env files: path -> key -> value */
  env: Map<string, Map<string, string>>;
}

export interface StackInfo {
  frameworks: string[]; // nextjs, vite, express, remix, sveltekit, nuxt...
  backends: string[]; // supabase, firebase, stripe, openai, anthropic, prisma...
  packageManager?: string;
  deps: Record<string, string>;
  hasGit: boolean;
}

export interface CheckContext {
  project: Project;
  model: import("../model/appModel.js").AppModel;
}

export interface Check {
  id: string;
  title: string;
  run(ctx: CheckContext): Finding[];
}

export interface ScanOptions {
  root: string;
  only?: string[];
  skip?: string[];
  minSeverity?: Severity;
  /** Skip measured-precision demotion (.vibepatch/precision.json). */
  strict?: boolean;
  onProgress?: (done: number, total: number, checkId: string) => void;
}

export const SEVERITY_ORDER: Severity[] = ["info", "low", "medium", "high", "critical"];
export const sevRank = (s: Severity) => SEVERITY_ORDER.indexOf(s);
