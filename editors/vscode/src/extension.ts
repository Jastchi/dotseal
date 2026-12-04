import * as vscode from "vscode";
import { SelectiveEncryptionOptions } from "./dotseal/core";
import { KeyOptions } from "./dotseal/keys";
import { isEncryptedEnvFile } from "./envFile";
import {
  DOTSEAL_SCHEME,
  DotsealFsProvider,
  fileSystemError,
  toDotsealUri
} from "./provider";

export function activate(context: vscode.ExtensionContext): void {
  const provider = new DotsealFsProvider(readKeyOptions, readSelectiveEncryptionOptions);

  context.subscriptions.push(
    vscode.workspace.registerFileSystemProvider(DOTSEAL_SCHEME, provider, {
      isCaseSensitive: process.platform !== "win32"
    }),
    vscode.commands.registerCommand("dotseal.openEncrypted", openEncrypted),
    vscode.workspace.onDidOpenTextDocument((document) => {
      void maybeRedirectEncryptedDocument(document);
    }),
    vscode.window.onDidChangeActiveTextEditor((editor) => {
      if (editor !== undefined) {
        void maybeRedirectEncryptedDocument(editor.document);
      }
    })
  );
}

export function deactivate(): void {
  // Nothing to clean up; subscriptions are disposed by VS Code.
}

async function openEncrypted(uri?: vscode.Uri): Promise<boolean> {
  const target = uri ?? (await pickEncryptedFile());
  if (target === undefined) {
    return false;
  }

  if (!isEncryptedEnvFile(target)) {
    await vscode.window.showWarningMessage(
      "Dotseal only opens dotenv-style encrypted files (e.g. .env.enc, .env.production.enc)."
    );
    return false;
  }

  try {
    const editor = await vscode.window.showTextDocument(toDotsealUri(target), {
      preview: false
    });
    await setEnvLanguage(editor.document);
    return true;
  } catch (error) {
    const fsError = fileSystemError(error);
    await vscode.window.showErrorMessage(`dotseal: ${fsError.message}`);
    return false;
  }
}

async function maybeRedirectEncryptedDocument(document: vscode.TextDocument): Promise<void> {
  if (document.uri.scheme !== "file" || !isEncryptedEnvFile(document.uri)) {
    return;
  }

  const autoOpen = vscode.workspace
    .getConfiguration("dotseal", document.uri)
    .get<boolean>("autoOpen", true);
  if (!autoOpen) {
    return;
  }

  if (await openEncrypted(document.uri)) {
    await closeTabForUri(document.uri);
  }
}

async function closeTabForUri(uri: vscode.Uri): Promise<void> {
  for (const group of vscode.window.tabGroups.all) {
    const tab = group.tabs.find((candidate) => tabMatchesUri(candidate, uri));
    if (tab !== undefined) {
      await vscode.window.tabGroups.close(tab);
      return;
    }
  }
}

function tabMatchesUri(tab: vscode.Tab, uri: vscode.Uri): boolean {
  const input = tab.input;
  if (input instanceof vscode.TabInputText) {
    return input.uri.toString() === uri.toString();
  }
  if (input instanceof vscode.TabInputTextDiff) {
    return input.original.toString() === uri.toString() || input.modified.toString() === uri.toString();
  }
  return false;
}

async function pickEncryptedFile(): Promise<vscode.Uri | undefined> {
  const active = vscode.window.activeTextEditor?.document.uri;
  if (active !== undefined && isEncryptedEnvFile(active)) {
    return active;
  }

  const [selection] =
    (await vscode.window.showOpenDialog({
      canSelectFiles: true,
      canSelectFolders: false,
      canSelectMany: false,
      filters: {
        "dotseal encrypted env": ["enc"]
      },
      title: "Open encrypted env file with dotseal"
    })) ?? [];
  return selection;
}

const warnedAboutWorkspaceSetting = new Set<string>();

function isSet(value: unknown): boolean {
  return Array.isArray(value) ? value.length > 0 : String(value ?? "").trim() !== "";
}

// Workspace settings are routinely committed to git, so a teammate (or a
// cloned repo) could set them. Settings that choose the key or decide which
// secrets stay unencrypted are only honored from user (global) settings; a
// workspace value is ignored with a one-time warning.
export function userOnlySetting<T>(config: vscode.WorkspaceConfiguration, name: string): T | undefined {
  const inspected = config.inspect<T>(name);
  const workspaceSet = [inspected?.workspaceFolderValue, inspected?.workspaceValue].some(isSet);
  if (workspaceSet && !warnedAboutWorkspaceSetting.has(name)) {
    warnedAboutWorkspaceSetting.add(name);
    void vscode.window.showWarningMessage(
      `dotseal: ignoring dotseal.${name} from workspace settings, which are ` +
        "typically committed to git. Set it in your user settings instead."
    );
  }
  return inspected?.globalValue;
}

function readKeyOptions(): KeyOptions {
  const config = vscode.workspace.getConfiguration("dotseal");
  const keyFile = config.inspect<string>("keyFile");
  return {
    masterKey: userOnlySetting<string>(config, "masterKey") ?? "",
    keyFile: userOnlySetting<string>(config, "keyFile") ?? "",
    ignoredWorkspaceKeyFile: keyFile?.workspaceFolderValue ?? keyFile?.workspaceValue
  };
}

function readSelectiveEncryptionOptions(_fileUri: vscode.Uri): SelectiveEncryptionOptions {
  // User-only settings do not vary per folder, so no resource scope is needed.
  const config = vscode.workspace.getConfiguration("dotseal");
  return {
    plainKeys: userOnlySetting<string[]>(config, "plaintextKeys") ?? [],
    plainKeyRegex: userOnlySetting<string[]>(config, "plaintextKeyRegex") ?? []
  };
}

async function setEnvLanguage(document: vscode.TextDocument): Promise<void> {
  try {
    await vscode.languages.setTextDocumentLanguage(document, "dotenv");
  } catch {
    try {
      await vscode.languages.setTextDocumentLanguage(document, "properties");
    } catch {
      // Keep the virtual editor usable even when no dotenv/properties language is available.
    }
  }
}
