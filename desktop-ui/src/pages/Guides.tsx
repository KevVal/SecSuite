import { useEffect, useRef, useState } from "react";

import hardwareRaw from "../data/hardware.json";
import { partKeys } from "../guides/layout";
import { GuideScene, type Mode } from "../guides/scene";
import { tr } from "../i18n";

// Contenu des fiches, généré depuis secsuite/guides/hardware.py (python -m secsuite.guides.export_json).
// Les chaînes sont en français = clés de traduction (déjà dans les catalogues partagés), rendues par tr().
interface Info {
  name: string;
  summary: string;
  sections: [string, string[]][];
  table: [string, string[], string[][]] | null;
}
const HARDWARE = hardwareRaw as unknown as Record<string, Info>;
const KEYS = partKeys();

export function Guides() {
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const sceneRef = useRef<GuideScene | null>(null);
  const [mode, setMode] = useState<Mode>("3d");
  const [hover, setHover] = useState<string | null>(null);
  const [selected, setSelected] = useState<string | null>(null);
  const [modelLoaded, setModelLoaded] = useState<boolean | null>(null);

  useEffect(() => {
    if (!canvasRef.current) return;
    const labels: Record<string, string> = {};
    for (const k of KEYS) labels[k] = tr(HARDWARE[k].name);
    const scene = new GuideScene(canvasRef.current, labels, {
      onPick: (comp) => setSelected(comp),
      onHover: (comp) => setHover(comp),
      onModel: (loaded) => setModelLoaded(loaded),
      modelUrl: "/models/motherboard.glb",
    });
    sceneRef.current = scene;
    return () => {
      scene.dispose();
      sceneRef.current = null;
    };
  }, []);

  useEffect(() => sceneRef.current?.setMode(mode), [mode]);
  useEffect(() => sceneRef.current?.select(selected), [selected]);

  const info = selected ? HARDWARE[selected] : null;

  return (
    <>
      <h1>{tr("Guides")}</h1>
      <p className="subtitle">{tr("Survolez un composant pour le mettre en évidence, cliquez pour tout savoir.")}</p>
      {modelLoaded === false && (
        <p className="hint">
          {tr("Déposez un modèle 3D réaliste (motherboard.glb) dans public/models/ pour remplacer ce schéma.")}
        </p>
      )}

      <div className="guide-wrap">
        <div className="card guide-stage">
          <canvas ref={canvasRef} className="guide-canvas" />
          <div className="seg" role="group" aria-label={tr("Composants du PC")}>
            <button type="button" className={mode === "3d" ? "on" : ""} aria-pressed={mode === "3d"}
              onClick={() => setMode("3d")}>3D</button>
            <button type="button" className={mode === "2d" ? "on" : ""} aria-pressed={mode === "2d"}
              onClick={() => setMode("2d")}>2D</button>
          </div>
        </div>

        <div className="card guide-side">
          {!info && (
            <>
              <h2>{tr("Composants du PC")}</h2>
              <ul className="guide-list">
                {KEYS.map((k) => (
                  <li key={k}>
                    <button type="button" className={hover === k ? "hot" : ""}
                      onMouseEnter={() => sceneRef.current?.highlight(k)}
                      onMouseLeave={() => sceneRef.current?.highlight(null)}
                      onClick={() => setSelected(k)}>
                      {tr(HARDWARE[k].name)}
                    </button>
                  </li>
                ))}
              </ul>
            </>
          )}
          {info && (
            <div className="guide-detail">
              <button type="button" className="link-back" onClick={() => setSelected(null)}>
                {tr("←  Tous les composants")}
              </button>
              <h2>{tr(info.name)}</h2>
              <p className="muted">{tr(info.summary)}</p>
              {info.sections.map(([title, bullets]) => (
                <section key={title} className="guide-block">
                  <h3>{tr(title)}</h3>
                  <ul>
                    {bullets.map((b) => (
                      <li key={b}>{tr(b)}</li>
                    ))}
                  </ul>
                </section>
              ))}
              {info.table && (
                <section className="guide-block">
                  <h3>{tr(info.table[0])}</h3>
                  <table className="guide-table">
                    <thead>
                      <tr>
                        {info.table[1].map((h) => (
                          <th key={h}>{tr(h)}</th>
                        ))}
                      </tr>
                    </thead>
                    <tbody>
                      {info.table[2].map((row) => (
                        <tr key={row[0]}>
                          {row.map((cell, j) => (
                            <td key={cell + j}>{tr(cell)}</td>
                          ))}
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </section>
              )}
            </div>
          )}
        </div>
      </div>
    </>
  );
}
