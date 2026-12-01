// Stockage local des comptes 2FA (amorce).
// TODO: remplacer par un stockage chiffré réel (Keystore Android / Keychain iOS via un plugin sécurisé),
// avec dérivation Argon2id comme le bureau. Pour l'instant : localStorage, suffisant pour l'aperçu de l'UI.

import type { Account } from "./totp";

const KEY = "secsuite.2fa.accounts";

export function loadAccounts(): Account[] {
  try {
    const raw = localStorage.getItem(KEY);
    return raw ? (JSON.parse(raw) as Account[]) : [];
  } catch {
    return [];
  }
}

export function saveAccounts(accounts: Account[]): void {
  localStorage.setItem(KEY, JSON.stringify(accounts));
}
