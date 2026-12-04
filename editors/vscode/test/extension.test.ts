import type * as vscode from "vscode";
import { describe, expect, it, vi } from "vitest";

const { showWarningMessage } = vi.hoisted(() => ({ showWarningMessage: vi.fn() }));
vi.mock("vscode", () => ({ window: { showWarningMessage } }));

import { userOnlySetting } from "../src/extension";

function config(inspected: object): vscode.WorkspaceConfiguration {
  return { inspect: () => inspected } as unknown as vscode.WorkspaceConfiguration;
}

describe("userOnlySetting", () => {
  it("ignores a committed workspace value and warns once", () => {
    const committed = config({ globalValue: ["PUBLIC"], workspaceValue: [".*"] });

    expect(userOnlySetting(committed, "plaintextKeyRegex")).toEqual(["PUBLIC"]);
    expect(userOnlySetting(committed, "plaintextKeyRegex")).toEqual(["PUBLIC"]);
    expect(showWarningMessage).toHaveBeenCalledTimes(1);
  });

  it("ignores a workspace-folder value with no user value", () => {
    expect(userOnlySetting(config({ workspaceFolderValue: [".*"] }), "plaintextKeys")).toBeUndefined();
  });
});
