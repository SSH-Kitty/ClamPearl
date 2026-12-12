// Run with: node tests/parse.test.ts (Node 22+ strips the types)
import assert from "node:assert/strict";
import { ago, calendarOf, daemonLines, decodeSig, isDue, lastSlot, mergeThreats, moodOf, nextSlot, parseDbDate, parseStats, scanPct, updateDue, type Env, type Schedule, type Settings, type Summary } from "../src/api.ts";

// clamd STATS, as clamd 1.5 sends it
const stats = `POOLS: 1

STATE: VALID PRIMARY
THREADS: live 2  idle 1 max 12 idle-timeout 30
QUEUE: 3 items
	STATS 0.000000

MEMSTATS: heap N/A mmap N/A used N/A free N/A releasable N/A pools 1 pools_used 1306.427M pools_total 1306.502M
END`;
assert.deepEqual(parseStats(stats), { live: 2, idle: 1, max: 12, queue: 3, memMb: 1306 });
assert.equal(parseStats("UNKNOWN COMMAND"), null);

const t = parseDbDate("Mon Oct 19 09:26:01 2026")!;
const d = new Date(t * 1000);
assert.deepEqual([d.getFullYear(), d.getMonth(), d.getDate(), d.getHours(), d.getMinutes()], [2026, 9, 19, 9, 26]);
assert.equal(parseDbDate(null), null);
assert.equal(parseDbDate("Mon Xyz 19 09:26:01 2026"), null);

assert.equal(ago(1000, 1030), "just now");
assert.equal(ago(1000, 1000 + 7200), "2 h ago");
assert.equal(ago(1000, 1000 + 86400 * 3), "3 days ago");

const clean = { outcome: "clean" } as Summary;
assert.equal(moodOf(0, false, false, undefined), "idle");
assert.equal(moodOf(0, false, false, clean), "safe");
assert.equal(moodOf(0, true, false, clean), "scanning");
assert.equal(moodOf(1, true, false, clean), "threat");
assert.equal(moodOf(0, false, true, null), "updating");

// threats waiting for the user: kept across scans, never twice, and not brought back once dealt with
const a = { path: "/a", name: "Eicar" }, b = { path: "/b", name: "Eicar" }, c = { path: "/c", name: "Eicar" };
assert.deepEqual(mergeThreats([a], [a, b], new Set()), [a, b]);
assert.deepEqual(mergeThreats([a], [b, c, b], new Set(["/c"])), [a, b]);

// the percentage counts every file reported on and stays under 100 until the scan has ended
assert.equal(scanPct({ done: 5, total: null }), null);
assert.equal(scanPct({ done: 50, total: 200 }), 0.25);
assert.equal(scanPct({ done: 300, total: 200 }), 0.99);

// signatures update by themselves once a day, only where nothing else does and no password is needed
const day = 86400;
const st = { autoUpdate: true, lastAutoUpdate: 0 } as Settings;
const win = { platform: "windows", freshclam_service: false, tools: [{ name: "freshclam", path: "C:\\ClamAV\\freshclam.exe" }] } as Env;
assert.ok(updateDue(st, win, day));
assert.ok(!updateDue({ ...st, lastAutoUpdate: day }, win, day * 1.5), "already tried today");
assert.ok(!updateDue({ ...st, autoUpdate: false }, win, day));
assert.ok(!updateDue(st, { ...win, freshclam_service: true }, day), "the system service does it");
assert.ok(!updateDue(st, { ...win, platform: "linux" }, day), "would need the admin password");
assert.ok(!updateDue(st, { ...win, tools: [] }, day), "no freshclam");

// schedules, in local time: Tue 20 Oct 2026 10:30
const at = (d: number, h: number, m = 0) => new Date(2026, 9, d, h, m).getTime() / 1000;
const now = new Date(2026, 9, 20, 10, 30);
const daily: Schedule = { every: "day", at: "09:00", day: 0, kind: "quick", last: 0 };
assert.equal(lastSlot(daily, now), at(20, 9));
assert.equal(lastSlot({ ...daily, at: "11:00" }, now), at(19, 11), "later today: yesterday's slot");
assert.equal(nextSlot({ ...daily, at: "11:00" }, now), at(20, 11));
const weekly: Schedule = { ...daily, every: "week", day: 2 }; // Tuesday
assert.equal(lastSlot(weekly, now), at(20, 9));
assert.equal(lastSlot({ ...weekly, at: "11:00" }, now), at(13, 11), "this Tuesday's is still to come");
assert.equal(lastSlot({ ...weekly, day: 0 }, now), at(18, 9), "Sunday");
assert.equal(lastSlot({ ...daily, every: "off" }, now), null);
assert.ok(isDue({ ...daily, last: at(19, 9) }, now), "missed while closed: catches up");
assert.ok(!isDue({ ...daily, last: at(20, 9, 1) }, now), "already ran");
assert.ok(!isDue({ ...daily, every: "off" }, now));

// signature names, timer calendars and the clamd.conf lines that mirror Settings
assert.deepEqual(decodeSig("Win.Trojan.Agent-12345-0"), { platform: "Windows", category: "Trojan", family: "Agent" });
assert.equal(decodeSig("PUA.Win.Packer.Upx").category, "Potentially unwanted (Win)".replace("(Win)", "(Packer)"));
assert.equal(decodeSig("Eicar-Test-Signature").family, "Eicar-Test-Signature");
assert.equal(calendarOf({ every: "week", at: "09:30", day: 1, kind: "quick", last: 0 }), "Mon *-*-* 09:30:00");
assert.equal(calendarOf({ every: "off", at: "09:30", day: 1, kind: "quick", last: 0 }), null);
const dl = daemonLines({ pua: true, strict: false, structured: false, alertLimits: false, maxRecursion: 0, maxFiles: 500, maxScanTime: 30, maxFileMb: 100,
  followLinks: false, crossFs: true, archives: true, skipTypes: ["pdf"] } as unknown as Settings);
assert.ok(dl.includes("DetectPUA yes") && dl.includes("MaxRecursion") && dl.includes("MaxFiles 500") && dl.includes("MaxScanTime 30000") && dl.includes("ScanPDF no") && dl.includes("ScanPE"));
assert.ok(dl.every(l => /^[A-Za-z0-9]+( [A-Za-z0-9]+)?$/.test(l)), "every line passes system.rs's check");
console.log("parse tests passed");
