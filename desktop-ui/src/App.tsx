import { lazy, Suspense, useState } from "react";

import { tr } from "./i18n";
import { PAGES } from "./nav";
import { Home } from "./pages/Home";

// Guides embarque Three.js (gros module WebGL) : chargé seulement quand la page est ouverte.
const Guides = lazy(() => import("./pages/Guides").then((m) => ({ default: m.Guides })));

export function App() {
  const [page, setPage] = useState("home");

  return (
    <div className="app">
      <nav className="sidebar" aria-label={tr("Navigation")}>
        <div className="brand">
          <strong>SECURITY SUITE</strong>
          <span>All-In-One</span>
        </div>
        <ul className="nav">
          {PAGES.map((p) => (
            <li key={p.key}>
              <button
                type="button"
                disabled={!p.ported}
                aria-current={page === p.key ? "page" : undefined}
                title={p.ported ? undefined : tr("Encore dans l'interface Tkinter")}
                onClick={() => setPage(p.key)}
              >
                {tr(p.label)}
                {!p.ported && <span className="soon">{tr("bientôt")}</span>}
              </button>
            </li>
          ))}
        </ul>
        <p className="foot">{tr("Aperçu Tauri · sans droits administrateur")}</p>
      </nav>
      <main>
        {page === "home" && <Home />}
        {page === "guides" && (
          <Suspense fallback={null}>
            <Guides />
          </Suspense>
        )}
      </main>
    </div>
  );
}
