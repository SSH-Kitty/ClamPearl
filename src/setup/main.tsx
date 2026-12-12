import React from "react";
import ReactDOM from "react-dom/client";
import "@fontsource/geist-sans/400.css";
import "@fontsource/geist-sans/500.css";
import "@fontsource/geist-sans/600.css";
import "@fontsource/geist-mono/400.css";
import "../theme.css";
import Setup from "./Setup";

// Follows the system's light or dark mode, like the app does by default.
const m = matchMedia("(prefers-color-scheme: light)");
const theme = () => { document.documentElement.dataset.theme = m.matches ? "light" : "dark"; };
m.addEventListener("change", theme);
theme();

addEventListener("contextmenu", e => { if (!(e.target as HTMLElement).closest("input")) e.preventDefault(); });

ReactDOM.createRoot(document.getElementById("root") as HTMLElement).render(
  <React.StrictMode>
    <Setup />
  </React.StrictMode>,
);
