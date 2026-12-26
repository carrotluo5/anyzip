export type FileKind =
  | "archive"
  | "masked_archive"
  | "ssefe_encrypted"
  | "sfx_executable"
  | "not_archive"
  | "unknown";

export type PasswordState = "no_password" | "needs_password" | "unknown";

export type TaskStatus =
  | "success"
  | "partial_success"
  | "skipped"
  | "needs_password"
  | "failed"
  | "cancelled";

export type ConflictMode =
  | "rename"
  | "skip"
  | "overwrite"
  | "overwrite_older"
  | "keep_larger"
  | "ask";
export type LayoutMode = "smart" | "folder" | "direct";
export type ThemeMode = "system" | "light" | "dark";
export type ConcurrencyMode = "manual" | "auto";

export interface Detection {
  path: string;
  size: number;
  kind: FileKind;
  container: string;
  format?: string | null;
  offset?: number | null;
  stub_size?: number | null;
  total_entries: number;
  encrypted_entries: number;
  top_level: string[];
  total_uncompressed: number;
  password_state: PasswordState;
  hints: string[];
  quick_entry?: string | null;
  listing_ok_no_pw: boolean;
  office_like: boolean;
  carved_path?: string | null;
  carved_from?: number | null;
  fingerprint?: string | null;
  notes: string[];
}

export interface SplitVolumeInfo {
  index: number;
  name: string;
  path: string;
  size: number;
}

export interface SplitGroupInfo {
  familyId: string;
  displayName: string;
  format: string;
  encrypted: boolean;
  volumes: SplitVolumeInfo[];
  expectedVolumes?: number | null;
  missingFirst: boolean;
  missingHint?: string | null;
  totalBytes: number;
}

export interface NestedPending {
  resumeId?: string;
  originPath?: string;
  depth: number;
  consumedDepth?: number;
  maxDepth?: number;
  isSplit?: boolean;
  expectedFirstName?: string | null;
  innerPaths: string[];
  resumeEntry: string;
  destDir: string;
  reason: string;
  cause: "needs_password" | "missing_volume" | "max_depth" | "extract_failed" | string;
  missingHint?: string | null;
}

export type PreviewConflictKind = "file_exists" | "dir_exists" | "type_conflict";

export interface PreviewNodeDto {
  path: string;
  name: string;
  isDir: boolean;
  size: number;
  packed: number;
  encrypted: boolean;
  modified?: string | null;
  childCount: number;
  fileCount: number;
  conflict?: PreviewConflictKind | null;
  existingSize?: number | null;
  existingMtimeMs?: number | null;
}

export interface PreviewChildrenPage {
  parentPath: string;
  nodes: PreviewNodeDto[];
  total: number;
  offset: number;
  hasMore: boolean;
}

export interface PreviewSummaryDto {
  previewId: number;
  path: string;
  name: string;
  kind: FileKind;
  format?: string | null;
  archiveSize: number;
  totalFiles: number;
  totalDirs: number;
  totalUncompressed: number;
  hasNestedArchives?: boolean;
  sizeEstimateScope?: "exact" | "outer_only" | string;
  encrypted: boolean;
  needsPassword: boolean;
  passwordError?: string | null;
  destRoot: string;
  foldered: boolean;
  freeSpace?: number | null;
  requiredSpace: number;
  spaceWarning: boolean;
  conflictCount: number;
  conflictsTruncated: boolean;
  conflictsSample: PreviewNodeDto[];
  split?: SplitGroupInfo | null;
  rootChildren: PreviewNodeDto[];
  rootTotal: number;
  rootHasMore: boolean;
  treeTruncated: boolean;
  notes: string[];
}

export interface PreviewProgressPayload {
  previewId: number;
  scanned: number;
  totalBytes: number;
}

export interface PreviewErrorPayload {
  previewId: number;
  message: string;
  cancelled: boolean;
}

export type ConflictKindDto = "file_vs_file" | "file_vs_dir" | "dir_vs_file";

export interface ConflictPromptDto {
  id: number;
  taskId: number;
  archivePath: string;
  targetPath: string;
  kind: ConflictKindDto;
  incomingSize: number;
  incomingMtimeMs?: number | null;
  existingSize: number;
  existingMtimeMs?: number | null;
}

export interface HistoryRecord {
  id: string;
  timestampMs: number;
  sourcePath: string;
  sourceName: string;
  relatedCount: number;
  destPath?: string | null;
  outputs: string[];
  status: TaskStatus;
  errorKind?: string | null;
  files: number;
  skippedFiles: number;
  bytes: number;
  elapsedMs: number;
  reason?: string | null;
  sourceWindow: string;
}

export type NestedVerifyFailureKind =
  | "missing_volume"
  | "input_changed"
  | "input_missing"
  | "unverifiable_identity"
  | "invalid_record"
  | "expired";

export interface NestedResumeCheckDto {
  valid: boolean;
  failureKind?: NestedVerifyFailureKind | null;
  reason?: string | null;
  missingPaths: string[];
  split?: SplitGroupInfo | null;
}

export interface TaskOutcome {
  task_id: number;
  status: TaskStatus | null;
  path: string;
  detection: Detection | null;
  dest?: string | null;
  files: number;
  bytes: number;
  skipped_files?: number;
  renamed_items?: number;
  outputs?: string[];
  integrity_issues?: boolean;
  nested_pending?: NestedPending | null;
  reason?: string | null;
  password_source?: string | null;
  passwords_tried: number;
  elapsed_ms: number;
  warnings?: string[];
  related_paths?: string[];
}

export interface Summary {
  total: number;
  success: number;
  partial_success: number;
  skipped: number;
  needs_password: number;
  failed: number;
  cancelled: number;
  bytes: number;
  elapsed_ms: number;
}

export type TaskEvent =
  | {
      type: "task_queued";
      id: number;
      path: string;
      size: number;
      split?: SplitGroupInfo | null;
    }
  | { type: "task_stage"; id: number; stage: string; detail?: string | null }
  | { type: "task_detected"; id: number; detection: Detection }
  | {
      type: "task_progress";
      id: number;
      percent: number | null;
      line?: string | null;
      processed_bytes?: number | null;
      total_bytes?: number | null;
    }
  | { type: "task_password_attempt"; id: number; source: string; ok: boolean; tried: number }
  | { type: "task_password_missing"; id: number; tried: number }
  | { type: "task_finished"; id: number; outcome: TaskOutcome }
  | { type: "log"; line: string };

export interface Settings {
  outputRoot: string | null;
  jobs: number;
  concurrencyMode: ConcurrencyMode;
  conflict: ConflictMode;
  layout: LayoutMode;
  skipProcessed: boolean;
  forceDocuments: boolean;
  keepBroken: boolean;
  stripJunk: boolean;
  nested: boolean;
  maxDepth: number;
  stopOnError: boolean;
  tryEmptyPassword: boolean;
  allowExecuteSfx: boolean;
  recursive: boolean;
  minFreeRatio: number;
  theme: ThemeMode;
  doubleClickAutoExtract: boolean;
  quickOpenFolder: boolean;
  quickDeleteArchive: boolean;
  quickCloseOnDone: boolean;
  updateMirror: string;
  settingsVersion?: number;
}

export interface AppInfo {
  version: string;
  configDir: string;
  configPath: string;
  settingsPath: string;
  sevenZip: string | null;
  sevenZipVersion: string | null;
  logPath?: string | null;
  logDir?: string | null;
  stagingPrefix: string;
  customTitlebar?: boolean;
}

export interface UpdateMirrorOption {
  id: string;
  label: string;
  prefix: string;
}

export interface UpdateConfig {
  repo: string;
  currentVersion: string;
  platform: string;
  manifestUrl: string;
  releasesUrl: string;
  mirrors?: UpdateMirrorOption[];
  envMirrorOverride?: string | null;
  canAutoApply?: boolean;
}

export interface UpdateCheckResult {
  currentVersion: string;
  latestVersion: string;
  hasUpdate: boolean;
  releaseUrl: string;
  publishedAt: string | null;
  notes: string | null;
  assetName: string | null;
  assetUrl: string | null;
  assetSize: number | null;
  assetSha256: string | null;
  packageKind: "update" | "full" | null;
  source: "manifest" | "github-api";
  routeLabel?: string | null;
}

export interface UpdateProgressEvent {
  downloaded: number;
  total: number | null;
  percent: number | null;
  routeLabel?: string | null;
}

export interface DownloadedUpdate {
  path: string;
  assetName: string;
  size: number;
  sha256: string;
  verified: boolean;
  routeLabel?: string | null;
}

export interface ApplyUpdateResult {
  mode: "restarting" | "manual_reveal";
  path: string | null;
  message: string;
}

export interface OpenPathsPayload {
  paths: string[];
  autoStart: boolean;
  layout?: LayoutMode | null;
  source: string;
}

export interface ScannedEntryDto {
  path: string;
  size: number;
  split?: SplitGroupInfo | null;
}

export interface ScanBatchPayload {
  scanId: number;
  source: string;
  autoStart: boolean;
  layout?: LayoutMode | null;
  entries: ScannedEntryDto[];
  totalFound: number;
  dirsScanned: number;
  done: boolean;
  cancelled: boolean;
}

export interface QuickOutcomeBrief {
  taskId?: number;
  key?: string;
  path: string;
  status: TaskStatus | null;
  dest: string | null;
  revealTarget?: string | null;
  reason: string | null;
  format?: string | null;
  split?: SplitGroupInfo | null;
  files: number;
  bytes?: number;
  skippedFiles?: number;
  renamedItems?: number;
  outputs?: string[];
  warnings?: string[];
  integrityIssues?: boolean;
  nestedPending?: NestedPending | null;
}

export interface ConflictClearedPayload {
  window: "main" | "quick";
  batchId: number;
  conflictId?: number | null;
}

export interface QuickPlanPayload {
  attemptId: number;
  scanning: boolean;
  tasks: ScannedEntryDto[];
}

export interface QuickDonePayload {
  attemptId?: number;
  summary: Summary;
  openTargets: string[];
  deletedCount: number;
  deleteErrors: string[];
  outcomes: QuickOutcomeBrief[];
}

export interface IntegrationStatus {
  platform: string;
  contextMenuSupported: boolean;
  contextMenuEnabled: boolean;
  fileAssocSupported: boolean;
  fileAssocEnabled: boolean;
  fileAssocManagedByBundle: boolean;
  needsPathRefresh: boolean;
  registeredExe: string | null;
  currentExe: string;
  extensions: string[];
}

export interface Diagnostics {
  version?: string;
  os?: string;
  arch?: string;
  configDir?: string;
  settingsPath?: string;
  sevenZip?: string | null;
  sevenZipVersion?: string | null;
  logPath?: string | null;
  logDir?: string | null;
  processedPath?: string | null;
  processedCount?: number;
  passwordCount?: number;
  stagingPrefix?: string;
  settingsJson?: string;
}

export interface BatchState {
  running: boolean;
  paused: boolean;
  summary: Summary | null;
}

export interface StartRequest {
  files: string[];
  password: string | null;
  rememberPassword: boolean;
  settings: Settings;
}

export interface Task {
  key: string;
  id?: number | null;
  path: string;
  name: string;
  size?: number | null;
  phase: "queued" | "running" | "done";
  status?: TaskStatus | null;
  stage?: string;
  stageDetail?: string | null;
  percent?: number | null;
  line?: string | null;
  dest?: string | null;
  reason?: string | null;
  warnings?: string[];
  warningsOpen?: boolean;
  files?: number;
  bytes?: number;
  skipped_files?: number;
  renamed_items?: number;
  outputs?: string[];
  integrity_issues?: boolean;
  nestedPending?: NestedPending | null;
  splitGroup?: SplitGroupInfo | null;
  volumesOpen?: boolean;
  processedBytes?: number | null;
  totalBytes?: number | null;
  elapsed_ms?: number;
  password_source?: string | null;
  detection?: Detection | null;
}

export type LiveCounts = Omit<Summary, "elapsed_ms">;

export type Tab = "queue" | "passwords" | "logs" | "settings";

export const DEFAULT_SETTINGS: Settings = {
  outputRoot: null,
  jobs: 2,
  concurrencyMode: "manual",
  conflict: "rename",
  layout: "smart",
  skipProcessed: false,
  forceDocuments: false,
  keepBroken: false,
  stripJunk: true,
  nested: true,
  maxDepth: 4,
  stopOnError: false,
  tryEmptyPassword: false,
  allowExecuteSfx: false,
  recursive: true,
  minFreeRatio: 1.1,
  theme: "system",
  doubleClickAutoExtract: true,
  quickOpenFolder: true,
  quickDeleteArchive: false,
  quickCloseOnDone: true,
  updateMirror: "auto",
  settingsVersion: 2,
};

export const REQUEUE: Partial<Task> = {
  phase: "queued",
  status: null,
  stage: undefined,
  stageDetail: null,
  percent: null,
  line: null,
  dest: null,
  reason: null,
  warnings: undefined,
  warningsOpen: false,
  files: undefined,
  bytes: undefined,
  skipped_files: undefined,
  renamed_items: undefined,
  outputs: undefined,
  integrity_issues: undefined,
  nestedPending: null,
  processedBytes: null,
  totalBytes: null,
  elapsed_ms: undefined,
  password_source: null,
};

export const EMPTY_COUNTS: LiveCounts = {
  total: 0,
  success: 0,
  partial_success: 0,
  skipped: 0,
  needs_password: 0,
  failed: 0,
  cancelled: 0,
  bytes: 0,
};
