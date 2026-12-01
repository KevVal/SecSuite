// Traductions : mêmes catalogues et même règle que le prototype (secsuite/i18n) — le texte français EST la clé,
// repli anglais puis français. Les textes techniques (noms d'actions IPC, SID, chemins) ne passent jamais par tr().
import de from "@locales/de.json";
import en from "@locales/en.json";
import es from "@locales/es.json";
import ja from "@locales/ja.json";
import pt from "@locales/pt.json";
import ru from "@locales/ru.json";
import zh from "@locales/zh.json";

type Catalog = Record<string, string>;
export const CATALOGS: Record<string, Catalog> = { en, de, es, ja, pt, ru, zh };
export const LANGUAGES = ["fr", ...Object.keys(CATALOGS)];

let current = "fr";

/** Code de langue pris en charge le plus proche (« fr-CA » → « fr », « zh-Hans » → « zh »), sinon anglais. */
export function pickLanguage(preferred: readonly string[]): string {
  for (const tag of preferred) {
    const code = tag.toLowerCase().split(/[-_]/)[0];
    if (LANGUAGES.includes(code)) return code;
  }
  return "en";
}

export function setLanguage(code: string): void {
  current = LANGUAGES.includes(code) ? code : "en";
}

export function language(): string {
  return current;
}

export function tr(text: string, vars: Record<string, string | number> = {}): string {
  let out = text;
  if (current !== "fr") out = CATALOGS[current]?.[text] ?? CATALOGS.en[text] ?? text;
  return out.replace(/\{(\w+)\}/g, (m, k: string) => (k in vars ? String(vars[k]) : m));
}
