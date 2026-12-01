// Présentation de l'état du core-engine (logique pure, testée).
import type { CoreStatus } from "./core";
import { tr } from "./i18n";

export type Level = "ok" | "info" | "warn" | "danger" | "off";

export interface CoreView {
  level: Level;
  title: string;
  detail: string;
}

/** SID affiché partiellement : identifiant d'utilisateur, à ne pas étaler en entier à l'écran. */
export function maskSid(sid: string): string {
  const parts = sid.split("-");
  if (parts.length <= 4) return sid;
  return `${parts.slice(0, 3).join("-")}-…-${parts[parts.length - 1]}`;
}

export function describeCore(s: CoreStatus): CoreView {
  switch (s.state) {
    case "connected":
      return {
        level: "ok",
        title: tr("Moteur de protection connecté"),
        detail: tr("Version {v} · protocole {p} · réponse en {ms} ms", { v: s.version, p: s.proto, ms: s.latency_ms }),
      };
    case "untrusted":
      return {
        level: "danger",
        title: tr("Moteur de protection refusé"),
        detail: tr("Le programme qui répond n'est pas le service de la suite (non administrateur) : aucune donnée ne lui est envoyée."),
      };
    case "unavailable":
      return {
        level: "warn",
        title: tr("Moteur de protection indisponible"),
        detail: tr("Le service core-engine ne répond pas. Les fonctions qui demandent des droits restent dans l'interface Tkinter pour l'instant."),
      };
  }
}
