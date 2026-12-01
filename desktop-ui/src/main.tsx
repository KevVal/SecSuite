import { StrictMode } from "react";
import { createRoot } from "react-dom/client";

import { App } from "./App";
import { pickLanguage, setLanguage } from "./i18n";
import "./theme.css";

setLanguage(pickLanguage(navigator.languages ?? [navigator.language]));
document.documentElement.lang = navigator.language || "fr";

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
