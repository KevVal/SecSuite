// UI minimale de l'app mobile 2FA (amorce) : liste des comptes, codes en temps réel, ajout par URI otpauth://.
// Un vrai scanner de QR (caméra) et un stockage chiffré viendront ensuite (voir README).

import { useEffect, useState } from "react";
import { Account, accountTitle, parseOtpauth, timeRemaining, totp } from "./totp";
import { loadAccounts, saveAccounts } from "./store";

interface Row {
  account: Account;
  code: string;
  left: number;
}

export default function App() {
  const [accounts, setAccounts] = useState<Account[]>(() => loadAccounts());
  const [rows, setRows] = useState<Row[]>([]);
  const [uri, setUri] = useState("");

  useEffect(() => saveAccounts(accounts), [accounts]);

  useEffect(() => {
    let active = true;
    const refresh = async () => {
      const now = Date.now() / 1000;
      const next = await Promise.all(
        accounts.map(async (account) => ({
          account,
          code: await totp(account, now).catch(() => "——————"),
          left: Math.ceil(timeRemaining(account.period, now)),
        }))
      );
      if (active) setRows(next);
    };
    refresh();
    const t = setInterval(refresh, 1000);
    return () => {
      active = false;
      clearInterval(t);
    };
  }, [accounts]);

  const add = () => {
    try {
      const account = parseOtpauth(uri);
      setAccounts((prev) => [...prev, account]);
      setUri("");
    } catch (e) {
      alert((e as Error).message);
    }
  };

  const remove = (i: number) => setAccounts((prev) => prev.filter((_, idx) => idx !== i));

  return (
    <main style={{ fontFamily: "system-ui, sans-serif", padding: 16, maxWidth: 480, margin: "0 auto" }}>
      <h1 style={{ fontSize: 20 }}>Security Suite — 2FA</h1>
      <p style={{ color: "#667", fontSize: 13 }}>
        Collez une URI <code>otpauth://</code> (depuis le QR du bureau) pour ajouter un compte.
      </p>
      <div style={{ display: "flex", gap: 8, marginBottom: 16 }}>
        <input
          value={uri}
          onChange={(e) => setUri(e.target.value)}
          placeholder="otpauth://totp/..."
          style={{ flex: 1, padding: 8 }}
        />
        <button onClick={add}>Ajouter</button>
      </div>
      <ul style={{ listStyle: "none", padding: 0 }}>
        {rows.map((r, i) => (
          <li key={i} style={{ border: "1px solid #ddd", borderRadius: 8, padding: 12, marginBottom: 10 }}>
            <div style={{ fontSize: 12, color: "#667" }}>{accountTitle(r.account)}</div>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "baseline" }}>
              <span style={{ fontSize: 28, letterSpacing: 3, fontVariantNumeric: "tabular-nums" }}>
                {r.code.length === 6 ? `${r.code.slice(0, 3)} ${r.code.slice(3)}` : r.code}
              </span>
              <span style={{ color: r.left <= 5 ? "#c0392b" : "#667" }}>{r.left}s</span>
            </div>
            <button onClick={() => remove(i)} style={{ marginTop: 6, fontSize: 12 }}>
              Supprimer
            </button>
          </li>
        ))}
        {rows.length === 0 && <p style={{ color: "#999" }}>Aucun compte pour l'instant.</p>}
      </ul>
    </main>
  );
}
