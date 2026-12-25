import type { ShellPreference } from "../config/hosts-policy.js";

export type RemotePlatform = "unix" | "windows";
export type RemoteShell = "bash" | "zsh" | "sh" | "pwsh" | "powershell";

export interface RemoteEnvironment {
  platform: RemotePlatform;
  shell: RemoteShell;
  home: string;
}

export interface RemoteStatResult {
  exists: boolean;
  type: "file" | "directory" | "symlink" | "other" | "missing";
  size: number;
  mode?: number;
  mtimeMs?: number;
}

export interface RemoteDirEntry {
  name: string;
  type: "file" | "directory" | "symlink" | "other";
  size: number;
  mode?: string;
  mtime?: string;
}

export interface RemoteFindEntry {
  path: string;
  isDirectory: boolean;
}

export interface RemoteGrepMatch {
  path: string;
  fullPath: string;
  lineNumber: number;
  line: string;
}

export interface RemoteGrepOptions {
  glob?: string;
  ignoreCase?: boolean;
  literal?: boolean;
  limit: number;
}

export interface RemoteReadLinesResult {
  text: string;
  totalLines: number;
  startLine: number;
  endLine: number;
}

export interface RemoteWriteOptions {
  createDirs?: boolean;
  mode?: number;
  overwrite?: boolean;
  /** Resolve an existing symlink to its canonical target path so editing preserves the symlink. */
  followSymlinks?: boolean;
}

export interface RemoteExecOptions {
  timeoutSeconds?: number;
  maxOutputBytes?: number;
  shellOverride?: RemoteShell;
  signal?: AbortSignal;
}

export interface RemoteExecResult {
  stdout: string;
  stderr: string;
  exitCode: number | null;
  stdoutTruncated: boolean;
  stderrTruncated: boolean;
}

export interface SelectAdapterOptions {
  preference?: ShellPreference;
  expectedPlatform?: RemotePlatform;
  expectedShell?: RemoteShell;
}

export interface RemoteAdapter {
  readonly platform: RemotePlatform;
  readonly shell: RemoteShell;

  inspectEnvironment(): Promise<RemoteEnvironment>;
  stat(remotePath: string, signal?: AbortSignal): Promise<RemoteStatResult>;
  sha256(remotePath: string, signal?: AbortSignal): Promise<string>;
  readFileRaw(remotePath: string, signal?: AbortSignal): Promise<Buffer>;
  readFileLines(
    remotePath: string,
    startLine: number,
    endLine: number,
    signal?: AbortSignal,
  ): Promise<RemoteReadLinesResult>;
  writeFileAtomic(
    remotePath: string,
    content: Buffer,
    options?: RemoteWriteOptions,
    signal?: AbortSignal,
  ): Promise<{ created: boolean }>;
  mkdir(remotePath: string, signal?: AbortSignal): Promise<void>;
  listDirectory(
    remotePath: string,
    options?: { showHidden?: boolean; maxEntries?: number },
    signal?: AbortSignal,
  ): Promise<{ entries: RemoteDirEntry[]; truncated: boolean }>;
  findEntries(
    remotePath: string,
    pattern: string,
    limit: number,
    signal?: AbortSignal,
  ): Promise<RemoteFindEntry[]>;
  grep(
    remotePath: string,
    pattern: string,
    options: RemoteGrepOptions,
    signal?: AbortSignal,
  ): Promise<RemoteGrepMatch[]>;
  exec(
    command: string,
    cwd: string,
    options?: RemoteExecOptions,
  ): Promise<RemoteExecResult>;
}
