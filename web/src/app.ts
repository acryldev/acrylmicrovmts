import type { SetupInfo, VaultSession } from "./session.js";

export type Route = "items" | "agents" | "activity" | "settings";

export interface DesktopIsolation {
  readonly mode: "microvm" | "process";
  readonly reason?: string;
  readonly agentAccess?: boolean;
}

export interface App {
  session: VaultSession | null;
  setup: SetupInfo | null;
  route: Route;
  search: string;
  folder: string | null; // null = all, "__none__" = unfiled, else folder id
  desktop?: DesktopIsolation;
  setSession(session: VaultSession): void;
  signOut(message?: string): void;
  navigate(route: Route): void;
  render(): void;
  refreshSetup(): Promise<void>;
}
