// Writes THIRD_PARTY_NOTICES.txt: the license texts of every npm and Rust package shipped in the app.
// Packages with identical license text share one entry. Run with `npm run notices` before each release.
import { execFileSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";

const LICENSE_FILE = /^(licen[cs]e|copying|notice|unlicense|copyright)/i;
const texts = new Map(); // license text -> ["name version (license)"]
const put = (text, label) => texts.set(text, [...(texts.get(text) ?? []), label]);
const byRepo = new Map(); // "repository\0license" -> text, from packages that do ship a license file
const missing = []; // packages without one, filled in once every package has been read
const add = (dir, id, license, repo, holder) => {
  const files = existsSync(dir) ? readdirSync(dir).filter(f => LICENSE_FILE.test(f)).sort() : [];
  const text = files.map(f => readFileSync(join(dir, f), "utf8").replace(/\r\n?/g, "\n").trim()).join("\n\n");
  if (!text) return missing.push({ id, license, repo, holder });
  if (repo) byRepo.set(`${repo}\0${license}`, text);
  put(text, `${id} (${license ?? "unknown"})`);
};
const people = list => list.map(a => (typeof a === "string" ? a : a?.name ?? "").replace(/\s*[<(].*$/, "").trim()).filter(Boolean).join(", ");

// Standard texts for packages that ship none. MIT and BSD name the copyright holder, filled in from the package's authors;
// Apache, MPL and Boost name nobody, so any other package's copy of them is the same text.
const MIT = who => `MIT License

Copyright (c) ${who}

Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.`;
const BSD3 = who => `Copyright (c) ${who}

Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimer in the documentation and/or other materials provided with the distribution.

3. Neither the name of the copyright holder nor the names of its contributors may be used to endorse or promote products derived from this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.`;
const TEMPLATE = { "MIT": MIT, "BSD-3-Clause": BSD3 };
const GENERIC = { "Apache-2.0": /^\s*Apache License\s+Version 2\.0/, "MPL-2.0": /^\s*Mozilla Public License,? Version 2\.0/, "BSL-1.0": /^\s*Boost Software License - Version 1\.0/ };

// npm: runtime dependencies only; dev tools are not shipped
const lock = JSON.parse(readFileSync("package-lock.json", "utf8"));
for (const [path, p] of Object.entries(lock.packages)) {
  if (!path || p.dev) continue;
  const pkg = JSON.parse(readFileSync(join(path, "package.json"), "utf8"));
  const repo = typeof pkg.repository === "object" ? pkg.repository.url : pkg.repository;
  add(path, `${pkg.name} ${pkg.version}`, typeof pkg.license === "object" ? pkg.license.type : pkg.license, repo,
    people([pkg.author, ...(pkg.contributors ?? [])]) || `the ${pkg.name} authors`);
}

// Rust: every crate in the lock file except the app itself
const meta = JSON.parse(execFileSync("cargo", ["metadata", "--format-version", "1", "--locked"], { cwd: "src-tauri", maxBuffer: 1 << 28 }));
for (const c of meta.packages) if (c.name !== "clampearl") {
  add(dirname(c.manifest_path), `${c.name} ${c.version}`, c.license, c.repository, people(c.authors) || `the ${c.name} authors${c.repository ? ` (${c.repository})` : ""}`);
}

// No license file: the one from another package in the same repository under the same license, else the standard text.
// For a choice of licenses ("MIT OR Apache-2.0") the shortest standard one is used, as the choice allows.
const generic = {};
for (const text of texts.keys()) for (const [l, re] of Object.entries(GENERIC)) if (re.test(text)) generic[l] ??= text;
for (const { id, license, repo, holder } of missing) {
  const sibling = repo && byRepo.get(`${repo}\0${license}`);
  if (sibling) { put(sibling, `${id} (${license})`); continue; }
  const options = (license ?? "").split(/\s+OR\s+|\//).map(l => l.replace(/[()]/g, "").trim());
  const pick = [...Object.keys(TEMPLATE), ...Object.keys(GENERIC)].find(l => options.includes(l) && (TEMPLATE[l] || generic[l]));
  if (!pick) { put(`Licensed under ${license ?? "an unspecified license"}; the package ships no license file.`, `${id} (${license ?? "unknown"})`); continue; }
  put(TEMPLATE[pick]?.(holder) ?? generic[pick], `${id} (${options.length > 1 ? `${license}, used under ${pick}` : license})`);
}

const sections = [...texts].sort((a, b) => a[1][0].localeCompare(b[1][0]))
  .map(([text, ids]) => `${"=".repeat(78)}\n${ids.sort().join("\n")}\n${"-".repeat(78)}\n\n${text}\n`);
writeFileSync("THIRD_PARTY_NOTICES.txt", `ClamPearl includes the following open-source software.
Each component is licensed under the terms shown below its name.
Source code for MPL-2.0 components is available at https://crates.io.

${sections.join("\n")}`);
console.log(`THIRD_PARTY_NOTICES.txt: ${[...texts.values()].flat().length} packages, ${texts.size} license texts`);
