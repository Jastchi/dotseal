import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { ENV_VAR_NAME, KEY_FILE_NAME } from "./core";
import { loadKeyBytes } from "./crypto";
import { MasterKeyNotFoundError } from "./errors";

export interface KeyOptions {
  masterKey?: string;
  keyFile?: string;
  /** A keyFile set only in workspace settings, which are not honored. */
  ignoredWorkspaceKeyFile?: string;
}

export function findKeyFile(startDir: string): string | undefined {
  let current = path.resolve(startDir);
  while (true) {
    const candidate = path.join(current, KEY_FILE_NAME);
    if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
      return candidate;
    }

    const parent = path.dirname(current);
    if (parent === current) {
      return undefined;
    }
    current = parent;
  }
}

// Upward discovery can reach shared directories (/tmp, /Users/Shared), so a
// discovered key must be owned by us (or root, for mounted secrets), not
// world-writable, and reached through no symlink or extra hard link another
// user could have created. It is checked on the open descriptor (the file
// checked is the file read) and opened non-blocking so a planted FIFO cannot
// hang the extension host. Windows has no POSIX uids: no ownership check there.
function readDiscoveredKey(file: string): string {
  if (typeof process.geteuid !== "function") {
    return fs.readFileSync(file, "utf8").trim();
  }
  const trusted = [process.geteuid(), 0];
  const refusal = new MasterKeyNotFoundError(
    `Refusing to use ${file}: another user could have placed it (it is owned by someone else, ` +
      "writable by everyone, or linked in). If it is yours, fix its ownership and run " +
      "`chmod 600`; otherwise configure the key explicitly or set DOTSEAL_MASTER_KEY."
  );
  if (!trusted.includes(fs.lstatSync(file).uid)) {
    throw refusal;
  }
  const fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NONBLOCK);
  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile() || !trusted.includes(st.uid) || (st.mode & 0o002) !== 0 || st.nlink !== 1) {
      throw refusal;
    }
    return fs.readFileSync(fd, "utf8").trim();
  } finally {
    fs.closeSync(fd);
  }
}

export function resolveMasterKey(searchDir: string, options: KeyOptions = {}): string {
  if (options.masterKey?.trim()) {
    return options.masterKey.trim();
  }

  if (options.keyFile?.trim()) {
    // An explicitly configured key file must never be silently skipped:
    // falling through to the env var / discovery could decrypt or encrypt
    // with a different key than the user asked for.
    const keyFile = resolveUserPath(options.keyFile.trim());
    if (!fs.existsSync(keyFile) || !fs.statSync(keyFile).isFile()) {
      throw new MasterKeyNotFoundError(
        `Key file not found: ${keyFile} (from the dotseal.keyFile setting).`
      );
    }
    return fs.readFileSync(keyFile, "utf8").trim();
  }

  if (options.ignoredWorkspaceKeyFile?.trim()) {
    // Falling through to the env var / discovery would use a different key
    // than the one the workspace names, so refuse instead.
    throw new MasterKeyNotFoundError(
      `dotseal.keyFile (${options.ignoredWorkspaceKeyFile}) is set in workspace settings, ` +
        "which dotseal ignores because they are typically committed to git. " +
        "Set it in your user settings, or remove it to use DOTSEAL_MASTER_KEY or .dotseal.key."
    );
  }

  const envValue = process.env[ENV_VAR_NAME];
  if (envValue?.trim()) {
    return envValue.trim();
  }

  const keyFile = findKeyFile(searchDir);
  if (keyFile) {
    return readDiscoveredKey(keyFile);
  }

  throw new MasterKeyNotFoundError(
    `No master key found. Provide one in settings, set the ${ENV_VAR_NAME} environment variable, or run \`dotseal init\` to create a local ${KEY_FILE_NAME} file.`
  );
}

export function resolveKeyBytes(searchDir: string, options: KeyOptions = {}): Buffer {
  return loadKeyBytes(resolveMasterKey(searchDir, options));
}

function resolveUserPath(input: string): string {
  if (input === "~") {
    return os.homedir();
  }
  if (input.startsWith("~/")) {
    return path.join(os.homedir(), input.slice(2));
  }
  return path.resolve(input);
}
