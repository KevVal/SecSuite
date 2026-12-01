// Accès au core-engine. L'interface ne fait AUCUNE action privilégiée elle-même : les commandes Tauri
// (src-tauri/src/lib.rs) relaient vers le service par le canal IPC sécurisé (docs/ipc.md).
import { invoke } from "@tauri-apps/api/core";

export type CoreStatus =
  | { state: "connected"; version: string; proto: number; sid: string; actions: string[]; latency_ms: number }
  | { state: "unavailable"; reason: string }
  | { state: "untrusted"; reason: string };

export function isTauri(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

export async function coreStatus(): Promise<CoreStatus> {
  if (!isTauri()) return { state: "unavailable", reason: "navigateur (hors application Tauri)" };
  return invoke<CoreStatus>("core_status");
}
