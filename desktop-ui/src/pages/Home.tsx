import { useCallback, useEffect, useState } from "react";

import { type CoreStatus, coreStatus } from "../core";
import { tr } from "../i18n";
import { PAGES } from "../nav";
import { describeCore, maskSid } from "../status";

const REFRESH_MS = 5000;

export function Home() {
  const [status, setStatus] = useState<CoreStatus | null>(null);

  const refresh = useCallback(() => {
    coreStatus()
      .then(setStatus)
      .catch((e: unknown) => setStatus({ state: "unavailable", reason: String(e) }));
  }, []);

  useEffect(() => {
    refresh();
    const t = window.setInterval(refresh, REFRESH_MS);
    return () => window.clearInterval(t);
  }, [refresh]);

  const ported = PAGES.filter((p) => p.ported).length;
  const view = status ? describeCore(status) : null;

  return (
    <>
      <h1>{tr("Accueil")}</h1>
      <p className="subtitle">{tr("Nouvelle interface (Tauri) : migration progressive depuis l'interface Tkinter.")}</p>

      <section className="card" aria-live="polite">
        <h2>
          {tr("Moteur de protection (core-engine)")}
          {view && <span className={`pill ${view.level}`}>{view.title}</span>}
        </h2>
        {!view && <p className="muted">{tr("Connexion au moteur de protection…")}</p>}
        {view && <p className="muted">{view.detail}</p>}
        {status?.state === "connected" && (
          <dl className="facts">
            <dt>{tr("Compte authentifié")}</dt>
            <dd>{maskSid(status.sid)}</dd>
            <dt>{tr("Actions autorisées")}</dt>
            <dd className="actions">
              {status.actions.map((a) => (
                <code key={a}>{a}</code>
              ))}
            </dd>
          </dl>
        )}
        {status && status.state !== "connected" && <p className="muted">{status.reason}</p>}
        <button type="button" className="btn" onClick={refresh}>
          {tr("Réessayer")}
        </button>
      </section>

      <section className="card">
        <h2>{tr("Migration de l'interface")}</h2>
        <p className="muted">
          {tr("{n} page(s) sur {total} disponibles ici ; les autres restent dans l'interface Tkinter pour l'instant.", {
            n: ported,
            total: PAGES.length,
          })}
        </p>
        <progress className="progress" value={ported} max={PAGES.length} />
      </section>
    </>
  );
}
