// Writes each draft as <n>-<key>.svg (full colour) and <n>-<key>-tray.svg (white silhouette).
import "./drafts.js";
import { writeFileSync } from "node:fs";
const { MOODS, DRAFTS, logo } = globalThis.CP_LOGOS;
const dir = new URL(".", import.meta.url);
DRAFTS.forEach((d, i) => {
  writeFileSync(new URL(`${i + 1}-${d.key}.svg`, dir), logo(d, MOODS.idle, "l"));
  writeFileSync(new URL(`${i + 1}-${d.key}-tray.svg`, dir), logo(d, MOODS.idle, "t", true));
});
