import { readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

import { CATALOGS, pickLanguage, setLanguage, tr } from "./i18n";
import { PAGES } from "./nav";
import { describeCore, maskSid } from "./status";

function sources(dir: string): string[] {
  return readdirSync(dir).flatMap((n: string) => {
    const p = join(dir, n);
    if (statSync(p).isDirectory()) return sources(p);
    return /\.tsx?$/.test(n) && !n.endsWith(".test.ts") ? [p] : [];
  });
}

describe("i18n", () => {
  it("choisit la langue comme le prototype (repli anglais)", () => {
    expect(pickLanguage(["fr-CA"])).toBe("fr");
    expect(pickLanguage(["zh-Hans-CN"])).toBe("zh");
    expect(pickLanguage(["ar-EG", "de-DE"])).toBe("de");
    expect(pickLanguage(["ko-KR"])).toBe("en");
  });

  it("traduit, interpole et se replie", () => {
    setLanguage("en");
    expect(tr("Accueil")).toBe("Home");
    expect(tr("Texte absent {n}", { n: 3 })).toBe("Texte absent 3");
    setLanguage("fr");
    expect(tr("{n} page(s)", { n: 2 })).toBe("2 page(s)");
  });

  // Équivalent de test_i18n (Python) : tout tr("…") littéral de l'interface a sa traduction dans CHAQUE langue
  it("chaque texte de l'interface est traduit dans toutes les langues", () => {
    const keys = new Set<string>();
    for (const f of sources(import.meta.dirname)) {
      for (const m of readFileSync(f, "utf8").matchAll(/\btr\(\s*"((?:[^"\\]|\\.)*)"/g)) keys.add(JSON.parse(`"${m[1]}"`));
    }
    PAGES.forEach((p) => keys.add(p.label));
    const missing: string[] = [];
    for (const [lang, cat] of Object.entries(CATALOGS)) {
      for (const k of keys) if (!(k in cat)) missing.push(`${lang}: ${k}`);
    }
    expect(missing).toEqual([]);
    expect(keys.size).toBeGreaterThan(15);
  });
});

describe("état du core-engine", () => {
  it("niveau selon l'état", () => {
    setLanguage("fr");
    expect(describeCore({ state: "connected", version: "0.1.0", proto: 1, sid: "S", actions: [], latency_ms: 3 }).level).toBe("ok");
    expect(describeCore({ state: "untrusted", reason: "x" }).level).toBe("danger");
    expect(describeCore({ state: "unavailable", reason: "x" }).level).toBe("warn");
  });

  it("masque le SID", () => {
    expect(maskSid("S-1-5-21-1111-2222-3333-1001")).toBe("S-1-5-…-1001");
    expect(maskSid("S-1-5-18")).toBe("S-1-5-18");
  });

  it("même liste de pages que le registre NAV Tkinter", () => {
    const app = readFileSync(join(import.meta.dirname, "../../prototype-python/secsuite/ui/app.py"), "utf8");
    // Registre des pages = bloc `NAV = [ … ]` (la barre latérale Tkinter regroupe ces pages en catégories).
    const start = app.indexOf("NAV = [");
    const nav = app.slice(start, app.indexOf("\n]", start));
    const keys = [...nav.matchAll(/\("(\w+)", "\w+", tr\("/g)].map((m) => m[1]);
    expect(PAGES.map((p) => p.key)).toEqual(keys);
  });
});
