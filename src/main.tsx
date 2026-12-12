import React from "react";
import ReactDOM from "react-dom/client";
import { invoke } from "@tauri-apps/api/core";
import "@fontsource/geist-sans/400.css";
import "@fontsource/geist-sans/500.css";
import "@fontsource/geist-sans/600.css";
import "@fontsource/geist-sans/700.css";
import "@fontsource/geist-mono/400.css";
import "@fontsource/geist-mono/500.css";
import "@fontsource/geist-mono/600.css";
import "./theme.css";
import { settings } from "./api";
import App, { applyTheme } from "./App";
import { Crash } from "./ui";

// Animations pause (see :root[data-away] in theme.css) while the window is minimized, hidden or in the background,
// so an idle ClamPearl behind other windows doesn't keep drawing frames nobody is looking at.
const root = document.documentElement;
const away = () => root.toggleAttribute("data-away", document.hidden || !document.hasFocus());
document.addEventListener("visibilitychange", away);
addEventListener("blur", away);
addEventListener("focus", away);
away();
applyTheme(settings.get().theme); // before the first frame, so a light theme never flashes dark

// No browser menu (Back, Reload, Inspect Element); text boxes and selected text keep it for copy and paste.
addEventListener("contextmenu", e => {
  const t = e.target as HTMLElement;
  if (t.closest("input, textarea") || String(getSelection() ?? "").trim()) return;
  e.preventDefault();
});
// Reloading would drop a running scan's progress and its Cancel button while the scan carries on; printing a
// window makes no sense. Development keeps them.
if (import.meta.env.PROD) addEventListener("keydown", e => {
  const mod = e.ctrlKey || e.metaKey;
  if (e.key === "F5" || (mod && ["r", "R", "p", "P"].includes(e.key))) e.preventDefault();
});

ReactDOM.createRoot(document.getElementById("root") as HTMLElement).render(
  <React.StrictMode>
    <Crash><App /></Crash>
  </React.StrictMode>,
);
// The window starts hidden; it's shown once its first frame is drawn, unless ClamPearl was started at login.
// A hidden WebKitGTK window may never be given an animation frame, so a timer makes sure `ready` is sent anyway.
let sent = false;
const ready = () => { if (sent) return; sent = true; invoke("ready", { tray: settings.get().tray }).catch(() => {}); };
requestAnimationFrame(() => requestAnimationFrame(ready));
setTimeout(ready, 400);
