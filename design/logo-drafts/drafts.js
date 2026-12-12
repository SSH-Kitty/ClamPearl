// Five ClamPearl logo drafts, each as SVG markup (512×512). `logo(draft, palette, id, mono)`:
// full colour on its own tile, or `mono`: a white silhouette on transparent for the tray, with a gap cut around the pearl.
// Used by the comparison page (index.html) and by `node design/logo-drafts/export.mjs`, which writes the .svg files.
(function (root) {
  const MOODS = {
    idle: { a: "#22d3ee", a2: "#3b82f6", soft: "#a5f3fc", deep: "#0e7490" },
    scanning: { a: "#3b82f6", a2: "#a855f7", soft: "#bfdbfe", deep: "#1d4ed8" },
    threat: { a: "#f43f5e", a2: "#f59e0b", soft: "#fecdd3", deep: "#be123c" },
    safe: { a: "#2dd4bf", a2: "#22d3ee", soft: "#99f6e4", deep: "#0f766e" },
  };
  const rad = d => d * Math.PI / 180;
  const at = (cx, cy, r, deg) => [cx + r * Math.cos(rad(deg)), cy + r * Math.sin(rad(deg))].map(v => +v.toFixed(1));
  const octagon = (cx, cy, r) => Array.from({ length: 8 }, (_, i) => at(cx, cy, r, i * 45 + 22.5).join(",")).join(" ");

  // Each draft returns its artwork with {{PEARL}} where the pearl goes, the pearl itself, and whether it's a cut gem.
  // Colours come in as `c`: c.shell / c.edge / c.line (fills and strokes), c.a, c.soft, c.deep.
  const DRAFTS = [
    {
      key: "scallop-shield", name: "Scallop Shield",
      blurb: "A fan-ribbed scallop whose outline is a shield, with the pearl set in its heart. Clam and protection in one shape.",
      draw(c) {
        const shell = "M96 196 Q124 136 160 160 Q190 110 224 146 Q256 96 288 146 Q322 110 352 160 Q388 136 416 196 C416 300 340 392 256 436 C172 392 96 300 96 196 Z";
        const ribs = [[160, 160], [224, 146], [288, 146], [352, 160]].map(([x, y]) => `M256 436 L${x} ${y}`).join(" ");
        return { pearl: [256, 262, 52], art: `
          <path d="${shell}" fill="${c.shell}" stroke="${c.edge}" stroke-width="12" stroke-linejoin="round"/>
          <path d="${ribs}" stroke="${c.line}" stroke-opacity="${c.mono ? 0 : .35}" stroke-width="8" stroke-linecap="round" fill="none"/>
          {{PEARL}}` };
      },
    },
    {
      key: "pearl-eye", name: "Pearl Eye",
      blurb: "An open clam with a face: the pearl is its glowing eye and the lower shell smiles. Built to be the mascot.",
      draw(c) {
        return { pearl: [256, 240, 58], pupil: true, art: `
          <path d="M92 252 C100 116 388 88 424 210 C330 192 190 210 92 252 Z" fill="${c.shell}" stroke="${c.edge}" stroke-width="12" stroke-linejoin="round"/>
          {{PEARL}}
          <path d="M84 286 C200 262 312 262 428 286 C420 410 92 410 84 286 Z" fill="${c.shell}" stroke="${c.edge}" stroke-width="12" stroke-linejoin="round"/>
          <path d="M196 334 Q256 370 316 334" fill="none" stroke="${c.mono ? "#000" : c.a}" stroke-width="13" stroke-linecap="round"/>` };
      },
    },
    {
      key: "pearl-radar", name: "Pearl Radar",
      blurb: "The pearl sends scan waves up out of a crescent shell. Stays readable down to 16 px.",
      draw(c) {
        const arc = r => { const [x0, y0] = at(256, 250, r, 215), [x1, y1] = at(256, 250, r, 325); return `M${x0} ${y0} A${r} ${r} 0 0 1 ${x1} ${y1}`; };
        return { pearl: [256, 250, 62], art: `
          <path d="${arc(112)}" fill="none" stroke="${c.edge}" stroke-width="20" stroke-linecap="round"/>
          <path d="${arc(166)}" fill="none" stroke="${c.edge}" stroke-width="16" stroke-linecap="round" opacity="${c.mono ? 1 : .5}"/>
          <path d="M110 300 C130 446 382 446 402 300 C344 362 168 362 110 300 Z" fill="${c.shell}" stroke="${c.edge}" stroke-width="12" stroke-linejoin="round"/>
          {{PEARL}}` };
      },
    },
    {
      key: "cp-monogram", name: "CP Monogram",
      blurb: "The shell curls into a C and the pearl is the bowl of a P. Pairs with the ClamPearl wordmark.",
      draw(c) {
        const [x0, y0] = at(220, 256, 150, 62), [x1, y1] = at(220, 256, 150, 298);
        return { pearl: [330, 226, 36], art: `
          <path d="M${x0} ${y0} A150 150 0 1 1 ${x1} ${y1}" fill="none" stroke="${c.edge}" stroke-width="50" stroke-linecap="round"/>
          <path d="M296 340 V170 H330 A56 56 0 0 1 330 282 H296" fill="none" stroke="${c.mono ? "#fff" : c.soft}" stroke-width="26" stroke-linecap="round" stroke-linejoin="round"/>
          {{PEARL}}` };
      },
    },
    {
      key: "faceted-clam", name: "Faceted Clam",
      blurb: "A geometric scallop cut into flat facets, holding a cut-gem pearl. The boldest silhouette for a tray icon.",
      draw(c) {
        const pts = Array.from({ length: 7 }, (_, i) => at(256, 392, 250, 198 + i * 24));
        const facets = pts.slice(0, -1).map(([x, y], i) => { const [x2, y2] = pts[i + 1];
          return `<path d="M256 392 L${x} ${y} L${x2} ${y2} Z" fill="${c.mono ? "#fff" : i % 2 ? c.deep : c.a}" opacity="${c.mono ? 1 : i % 2 ? .92 : .8}" stroke="${c.mono ? "#000" : "#0a0e15"}" stroke-width="6" stroke-linejoin="round"/>`; }).join("");
        return { pearl: [256, 356, 46], gem: true, art: `${facets}
          <path d="M150 392 L362 392 L330 434 L182 434 Z" fill="${c.shell}" stroke="${c.mono ? "#fff" : c.a}" stroke-width="8" stroke-linejoin="round"/>
          {{PEARL}}` };
      },
    },
  ];

  function logo(d, p, id, mono = false) {
    const c = mono ? { mono, shell: "#fff", edge: "#fff", line: "#fff", a: "#fff", soft: "#fff", deep: "#fff" }
      : { mono, shell: `url(#${id}shell)`, edge: `url(#${id}edge)`, line: p.a, a: p.a, soft: p.soft, deep: p.deep };
    const { art, pearl: [cx, cy, r], gem, pupil } = d.draw(c);
    const shape = (rr, fill, extra = "") => gem ? `<polygon points="${octagon(cx, cy, rr)}" fill="${fill}" ${extra}/>` : `<circle cx="${cx}" cy="${cy}" r="${rr}" fill="${fill}" ${extra}/>`;
    let pearl, body;
    if (mono) {
      // the pearl stands alone: everything else is cut away 14 units around it
      pearl = shape(r, "#fff") + (pupil ? `<circle cx="${cx + 14}" cy="${cy + 6}" r="${r * .38}" fill="#000"/>` : "");
      body = `<mask id="${id}cut" maskUnits="userSpaceOnUse" x="0" y="0" width="512" height="512"><rect width="512" height="512" fill="#fff"/>${shape(r + 14, "#000")}</mask>
        <g mask="url(#${id}cut)">${art.replace("{{PEARL}}", "")}</g>${pearl}`;
    } else {
      pearl = `<circle cx="${cx}" cy="${cy}" r="${r * 2.1}" fill="url(#${id}glow)"/>`
        + shape(r, `url(#${id}pearl)`, gem ? `stroke="#0a0e15" stroke-width="6" stroke-linejoin="round"` : "")
        + (pupil ? `<circle cx="${cx + 14}" cy="${cy + 6}" r="${r * .38}" fill="#0a1320"/><circle cx="${cx + 5}" cy="${cy - 4}" r="${r * .12}" fill="#fff"/>`
          : `<ellipse cx="${cx - r * .32}" cy="${cy - r * .36}" rx="${r * .22}" ry="${r * .14}" fill="#fff" opacity=".9" transform="rotate(-35 ${cx - r * .32} ${cy - r * .36})"/>`);
      body = `<rect width="512" height="512" rx="112" fill="url(#${id}bg)"/>${art.replace("{{PEARL}}", pearl)}`;
    }
    return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512"><defs>
      <linearGradient id="${id}bg" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#131c2b"/><stop offset="1" stop-color="#0a0e15"/></linearGradient>
      <linearGradient id="${id}shell" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#2a3b54"/><stop offset="1" stop-color="#121b29"/></linearGradient>
      <linearGradient id="${id}edge" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="${p.a}"/><stop offset="1" stop-color="${p.a2}"/></linearGradient>
      <radialGradient id="${id}pearl" cx="38%" cy="34%" r="72%"><stop offset="0" stop-color="#fff"/><stop offset=".42" stop-color="${p.soft}"/><stop offset="1" stop-color="${p.deep}"/></radialGradient>
      <radialGradient id="${id}glow"><stop offset="0" stop-color="${p.a}" stop-opacity=".55"/><stop offset="1" stop-color="${p.a}" stop-opacity="0"/></radialGradient>
    </defs>${body}</svg>`;
  }
  root.CP_LOGOS = { MOODS, DRAFTS, logo };
})(globalThis);
