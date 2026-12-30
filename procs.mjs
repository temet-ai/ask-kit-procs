// Processes and ports for ask-kit: what runs on this machine, which process holds a port, what
// uses the CPU and memory, what a session left running, and stopping it when asked. Linux reads
// /proc; macOS and the BSDs use ps and lsof; Windows uses PowerShell.
//
// Two rules. Answers go to a cloud model, so an environment is read only for the variables named, with
// the values of keys, tokens and passwords hidden, and command lines are redacted. And the calls that stop a process exist only when the
// caller asked for a change (act); they never stop this process, its parents (the agent that
// asked) or pid 1.
import { execFile } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const PLATFORM = process.platform;
const HOME = os.homedir();

const sh = (bin, args, { timeoutMs = 10_000 } = {}) =>
  new Promise((resolve) => {
    execFile(bin, args, { timeout: timeoutMs, maxBuffer: 32 << 20, encoding: "utf8", windowsHide: true }, (err, stdout, stderr) => {
      if (err?.code === "ENOENT") resolve({ code: 127, out: "", err: `${bin} is not installed` });
      else resolve({ code: err ? (typeof err.code === "number" ? err.code : 1) : 0, out: stdout ?? "", err: stderr ?? "" });
    });
  });

// ---- redaction: command lines carry credentials ----
const CRED = "(?:pass(?:word|wd)?|pwd|secret|token|api[-_]?key|access[-_]?key|private[-_]?key|auth|credential|bearer|session[-_]?key|client[-_]?secret)";
const RULES = [
  [new RegExp(`(--?[\\w-]*${CRED}[\\w-]*)(=|\\s+)("[^"]*"|'[^']*'|[^\\s"']+)`, "gi"), "$1$2<redacted>"],
  [new RegExp(`\\b([A-Za-z0-9_]*${CRED}[A-Za-z0-9_]*)=("[^"]*"|'[^']*'|[^\\s"']+)`, "gi"), "$1=<redacted>"],
  [/\b([a-z][a-z0-9+.-]*:\/\/[^\s:/@]+):[^\s@/]+@/gi, "$1:<redacted>@"],
  [/((?:authorization|x-api-key|cookie)\s*[:=]\s*)(?:bearer\s+|basic\s+)?[^\s"']+/gi, "$1<redacted>"],
  [/(^|\s)(-u\s*|--user[= ])([^\s:]+):[^\s]+/g, "$1$2$3:<redacted>"],
  [/\b(sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[abprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,})\b/g, "<redacted>"],
];
export const redact = (s) => RULES.reduce((t, [re, to]) => t.replace(re, to), String(s ?? ""));

// Environment variables whose value is never shown, whatever it looks like: only that they are set.
const HIDDEN = new RegExp(`${CRED}|key|pass|cookie|dsn|signature`, "i");
export const envValue = (name, value) => (HIDDEN.test(name) ? "<hidden>" : redact(value).slice(0, 300));
// "HERDR_APP_HOME", "XDG_*" or a list of them, as one test on a variable's name.
export function envNames(names) {
  const list = [].concat(names ?? []).flatMap((n) => String(n).split(/[\s,]+/)).filter(Boolean);
  if (!list.length) throw new Error("env needs the names of the variables, such as [\"HERDR_APP_HOME\", \"XDG_*\"]");
  for (const n of list) if (!/^\w{2,}\*?$/.test(n)) throw new Error(`env: "${n}" is not a variable name; give a name, or its start and a * ("XDG_*")`);
  return (name) => list.some((n) => (n.endsWith("*") ? name.startsWith(n.slice(0, -1)) : name === n));
}

const tilde = (p) => (p && (p === HOME || p.startsWith(HOME + path.sep)) ? `~${p.slice(HOME.length)}` : p);
const human = (bytes) => (bytes >= 2 ** 30 ? `${(bytes / 2 ** 30).toFixed(1)} GB` : bytes >= 2 ** 20 ? `${Math.round(bytes / 2 ** 20)} MB` : `${Math.round(bytes / 1024)} KB`);
export const age = (seconds) => {
  const s = Math.max(0, Math.round(seconds));
  return s < 90 ? `${s}s` : s < 5400 ? `${Math.round(s / 60)} min` : s < 129_600 ? `${(s / 3600).toFixed(1)} h` : `${Math.round(s / 86_400)} days`;
};

// ---- Linux: /proc ----
let users = null;
const userOf = (uid) => {
  if (!users) {
    users = new Map();
    try {
      for (const l of fs.readFileSync("/etc/passwd", "utf8").split("\n")) {
        const [name, , id] = l.split(":");
        if (id != null) users.set(Number(id), name);
      }
    } catch {}
  }
  return users.get(uid) ?? String(uid);
};
const TICK = 100; // USER_HZ, the unit of /proc's times; 100 on every Linux in use
let boot = null;
const bootTime = () => (boot ??= Number(/^btime (\d+)/m.exec(fs.readFileSync("/proc/stat", "utf8"))?.[1] ?? 0));

function linuxOne(pid) {
  try {
    const stat = fs.readFileSync(`/proc/${pid}/stat`, "utf8");
    const close = stat.lastIndexOf(")");
    const comm = stat.slice(stat.indexOf("(") + 1, close);
    const f = stat.slice(close + 2).split(" "); // f[0] is the state, field 3
    const cmdline = fs.readFileSync(`/proc/${pid}/cmdline`, "utf8").split("\0").filter(Boolean);
    let cwd = null;
    let exe = null;
    try {
      cwd = fs.readlinkSync(`/proc/${pid}/cwd`);
    } catch {}
    try {
      exe = fs.readlinkSync(`/proc/${pid}/exe`).replace(/ \(deleted\)$/, "");
    } catch {}
    let uid = null;
    let own = null; // memory no other process shares, swapped out or not
    try {
      const status = fs.readFileSync(`/proc/${pid}/status`, "utf8");
      const kb = (field) => Number(new RegExp(`^${field}:\\s+(\\d+) kB`, "m").exec(status)?.[1] ?? 0) * 1024;
      uid = Number(/^Uid:\s+(\d+)/m.exec(status)?.[1]);
      own = kb("RssAnon") + kb("VmSwap");
    } catch {}
    const started = bootTime() + Number(f[19]) / TICK;
    // node names its main thread node-MainThread; a long name is cut to 15 characters.
    return { pid, ppid: Number(f[1]), state: f[0], name: exe && (comm === `${path.basename(exe)}-MainThread` || (comm.length === 15 && path.basename(exe).startsWith(comm))) ? path.basename(exe) : comm, user: uid == null ? null : userOf(uid), cpuSeconds: (Number(f[11]) + Number(f[12])) / TICK, rss: Number(f[21]) * 4096, own, threads: Number(f[17]), started, command: cmdline.length ? cmdline.join(" ") : `[${comm}]`, kernel: !cmdline.length && !exe, cwd, exe };
  } catch {
    return null; // it ended, or it is not ours to read
  }
}
const linuxAll = () =>
  fs
    .readdirSync("/proc")
    .filter((d) => /^\d+$/.test(d))
    .map((d) => linuxOne(Number(d)))
    .filter(Boolean);

// Bytes read from and written to disk since the process started; null for another user's process.
function linuxIo(pid) {
  try {
    const t = fs.readFileSync(`/proc/${pid}/io`, "utf8");
    return { read: Number(/^read_bytes: (\d+)/m.exec(t)[1]), write: Number(/^write_bytes: (\d+)/m.exec(t)[1]) };
  } catch {
    return null;
  }
}
// The share of the last 10 seconds in which some process waited for the CPU, memory or disk.
function linuxPressure() {
  const out = {};
  for (const what of ["cpu", "memory", "io"]) {
    try {
      out[what] = Math.round(Number(/^some avg10=([\d.]+)/m.exec(fs.readFileSync(`/proc/pressure/${what}`, "utf8"))[1]));
    } catch {}
  }
  return Object.keys(out).length ? out : null;
}

// The systemd unit a process runs in, and whether systemd itself started it (it then carries its own pid in
// SYSTEMD_EXEC_PID; what it starts inherits the number, so theirs differs). started is null when it cannot be read.
function linuxUnit(pid) {
  let unit = null;
  let started = null;
  try {
    unit = /([^/\n]+\.(?:service|scope))\n?$/.exec(fs.readFileSync(`/proc/${pid}/cgroup`, "utf8"))?.[1] ?? null;
    started = /(?:^|\0)SYSTEMD_EXEC_PID=(\d+)/.exec(fs.readFileSync(`/proc/${pid}/environ`, "utf8"))?.[1] === String(pid);
  } catch {}
  return { unit, started };
}

// ---- grouping by project ----
// The checkout (repository or worktree) a folder is in, or null.
const repoOf = (cache) => (dir) => {
  if (!dir) return null;
  if (cache.has(dir)) return cache.get(dir);
  const up = path.dirname(dir);
  const found = fs.existsSync(path.join(dir, ".git")) ? dir : up === dir ? null : repoOf(cache)(up);
  cache.set(dir, found);
  return found;
};
const BUILD = /^(cargo(-\w+)?|rustc|clippy-driver|rustdoc|cc1(plus)?|ld(\.\w+)?|mold|lld|collect2|tsc|esbuild|webpack|rollup|vitest|jest|pytest|gradle|mvn|javac|make|ninja|cmake|go|xcodebuild|swift-build)$/;
const BUILD_CMD = /^\S*(node|bun|deno|python[\d.]*|java)\s[^|;]*?\b(vitest|jest|pytest|tsc|webpack|rollup|playwright test|vite(\.js)? build|gradle)\b/;
// esbuild --service is the idle helper of a dev server, not a build.
const isBuild = (r) => (BUILD.test(r.name) && !/ --service=/.test(r.command)) || BUILD_CMD.test(r.command);
const counts = (rows) => Object.fromEntries(Object.entries(rows.reduce((a, r) => ((a[r.name] = (a[r.name] ?? 0) + 1), a), {})).sort((a, b) => b[1] - a[1]).slice(0, 6));

// ---- macOS, BSD (and Linux as a cross-check): ps ----
const MONTHS = { Jan: 0, Feb: 1, Mar: 2, Apr: 3, May: 4, Jun: 5, Jul: 6, Aug: 7, Sep: 8, Oct: 9, Nov: 10, Dec: 11 };
const cpuTime = (t) => {
  // [dd-]hh:mm:ss or mm:ss.cc
  const m = /^(?:(\d+)-)?(?:(\d+):)?(\d+):(\d+(?:\.\d+)?)$/.exec(t);
  return m ? Number(m[1] ?? 0) * 86_400 + Number(m[2] ?? 0) * 3600 + Number(m[3]) * 60 + Number(m[4]) : 0;
};
export function parsePs(out) {
  const rows = [];
  for (const line of out.split("\n")) {
    // pid ppid user state rss(KB) cputime lstart(5 words) command
    const m = /^\s*(\d+)\s+(\d+)\s+(\S+)\s+(\S+)\s+(\d+)\s+(\S+)\s+\w{3}\s+(\w{3})\s+(\d+)\s+(\d+):(\d+):(\d+)\s+(\d{4})\s+(.*)$/.exec(line);
    if (!m) continue;
    const started = new Date(Number(m[12]), MONTHS[m[7]] ?? 0, Number(m[8]), Number(m[9]), Number(m[10]), Number(m[11])).getTime() / 1000;
    const command = m[13];
    rows.push({ pid: Number(m[1]), ppid: Number(m[2]), user: m[3], state: m[4][0], rss: Number(m[5]) * 1024, cpuSeconds: cpuTime(m[6]), started, name: path.basename(command.split(" ")[0].replace(/^-/, "")), command, kernel: /^\[.*\]$/.test(command), cwd: null, exe: null });
  }
  return rows;
}
async function psAll() {
  const r = await sh("ps", ["-axo", "pid=,ppid=,user=,state=,rss=,time=,lstart=,command="], { timeoutMs: 15_000 });
  if (r.code !== 0) throw new Error(`ps: ${(r.err || r.out).trim().slice(0, 200)}`);
  return parsePs(r.out);
}
// Working folders through lsof, for the pids asked about: {pid: cwd}.
async function lsofCwds(pids) {
  if (!pids.length) return {};
  const r = await sh("lsof", ["-a", "-d", "cwd", "-p", pids.slice(0, 200).join(","), "-Fpn"]);
  const out = {};
  let pid = null;
  for (const l of r.out.split("\n")) {
    if (l[0] === "p") pid = Number(l.slice(1));
    else if (l[0] === "n" && pid != null) out[pid] = l.slice(1);
  }
  return out;
}

// ---- Windows: PowerShell ----
async function winAll() {
  const script = "Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,Name,CommandLine,ExecutablePath,WorkingSetSize,KernelModeTime,UserModeTime,@{n='Started';e={[int64](($_.CreationDate.ToUniversalTime() - [datetime]'1970-01-01').TotalSeconds)}} | ConvertTo-Json -Compress";
  const r = await sh("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", script], { timeoutMs: 30_000 });
  if (r.code !== 0) throw new Error(`powershell: ${(r.err || r.out).trim().slice(0, 200)}`);
  const rows = JSON.parse(r.out || "[]");
  return [].concat(rows).map((p) => ({ pid: p.ProcessId, ppid: p.ParentProcessId, user: null, state: "R", rss: Number(p.WorkingSetSize ?? 0), cpuSeconds: (Number(p.KernelModeTime ?? 0) + Number(p.UserModeTime ?? 0)) / 1e7, started: Number(p.Started ?? 0), name: p.Name, command: p.CommandLine || p.Name, kernel: false, cwd: null, exe: p.ExecutablePath ?? null }));
}

// ---- listeners ----
const splitAddr = (a) => {
  const i = a.lastIndexOf(":");
  return { address: a.slice(0, i).replace(/^\[|\]$/g, "").replace(/%.*$/, "") || "*", port: Number(a.slice(i + 1)) };
};
async function listenersSs() {
  const r = await sh("ss", ["-H", "-ltnp"]);
  if (r.code !== 0) return null;
  const out = [];
  for (const l of r.out.split("\n")) {
    const c = l.trim().split(/\s+/);
    if (c.length < 4) continue;
    const { address, port } = splitAddr(c[3]);
    const pids = [...l.matchAll(/pid=(\d+)/g)].map((m) => Number(m[1]));
    out.push({ proto: "tcp", address, port, pids });
  }
  return { by: "ss", rows: out };
}
async function listenersLsof() {
  const r = await sh("lsof", ["-nP", "-iTCP", "-sTCP:LISTEN", "-Fpn"]);
  if (r.code === 127) return null;
  const out = [];
  let pid = null;
  for (const l of r.out.split("\n")) {
    if (l[0] === "p") pid = Number(l.slice(1));
    else if (l[0] === "n" && pid != null) out.push({ proto: "tcp", ...splitAddr(l.slice(1)), pids: [pid] });
  }
  return { by: "lsof", rows: out };
}
// Without ss or lsof: listening sockets from /proc/net/tcp, matched to processes by socket inode.
export function listenersProc() {
  const socks = new Map(); // inode -> {address, port}
  for (const [file, v6] of [["/proc/net/tcp", false], ["/proc/net/tcp6", true]]) {
    let text;
    try {
      text = fs.readFileSync(file, "utf8");
    } catch {
      continue;
    }
    for (const l of text.split("\n").slice(1)) {
      const c = l.trim().split(/\s+/);
      if (c[3] !== "0A") continue; // LISTEN
      const [hex, port] = c[1].split(":");
      const address = v6 ? (/^0+$/.test(hex) ? "*" : /^0+1000000$|^0{24}01000000$/.test(hex) ? "::1" : "ipv6") : hex.match(/../g).reverse().map((b) => parseInt(b, 16)).join(".");
      socks.set(c[9], { proto: "tcp", address: address === "0.0.0.0" ? "*" : address, port: parseInt(port, 16), pids: [] });
    }
  }
  let unreadable = 0;
  for (const d of fs.readdirSync("/proc").filter((d) => /^\d+$/.test(d))) {
    let fds;
    try {
      fds = fs.readdirSync(`/proc/${d}/fd`);
    } catch {
      unreadable++;
      continue;
    }
    for (const fd of fds) {
      try {
        const m = /^socket:\[(\d+)\]$/.exec(fs.readlinkSync(`/proc/${d}/fd/${fd}`));
        if (m && socks.has(m[1])) socks.get(m[1]).pids.push(Number(d));
      } catch {}
    }
  }
  return { by: "/proc", rows: [...socks.values()], ...(unreadable ? { note: `${unreadable} processes of other users could not be read; their ports show no process` } : {}) };
}
async function listenersWin() {
  const r = await sh("netstat", ["-ano", "-p", "TCP"]);
  if (r.code !== 0) return null;
  const out = [];
  for (const l of r.out.split("\n")) {
    const c = l.trim().split(/\s+/);
    if (c[0] === "TCP" && c[3] === "LISTENING") out.push({ proto: "tcp", ...splitAddr(c[1]), pids: [Number(c[4])] });
  }
  return { by: "netstat", rows: out };
}

export function make({ push = () => {}, act = false, settings = {} } = {}) {
  const forcePs = settings.PROCS_USE_PS === "1"; // tests: the ps path on Linux
  const note = (detail, started, size) => push({ kind: "procs", detail, ms: Date.now() - started, code: 0, size });

  // Every process, with the fields each platform can give. Command lines are redacted here, once.
  const all = async ({ cwd = false } = {}) => {
    const started = Date.now();
    let rows;
    let by;
    if (PLATFORM === "linux" && !forcePs) (rows = linuxAll()), (by = "/proc");
    else if (PLATFORM === "win32") (rows = await winAll()), (by = "powershell");
    else (rows = await psAll()), (by = "ps");
    if (cwd && by === "ps") {
      const mine = rows.filter((r) => !r.kernel).map((r) => r.pid);
      const cw = await lsofCwds(mine);
      for (const r of rows) r.cwd = cw[r.pid] ?? null;
    }
    const now = Date.now() / 1000;
    for (const r of rows) {
      r.command = redact(r.command).slice(0, 600);
      r.age = Math.max(0, now - r.started);
    }
    note(`list processes (${by})`, started, rows.length);
    return rows;
  };

  const view = (r) => ({ pid: r.pid, ppid: r.ppid, name: r.name, user: r.user, state: r.state, memory: human(r.rss), rssBytes: r.rss, cpuSeconds: Math.round(r.cpuSeconds * 10) / 10, started: new Date(r.started * 1000).toISOString(), age: age(r.age), ...(r.cwd ? { cwd: tilde(r.cwd) } : {}), command: r.command });

  // Words that must all be in the name, the command or the folder (any case), or a /regex/.
  const matches = (match) => {
    const rx = match && /^\/(.+)\/([a-z]*)$/.exec(String(match));
    const re = rx && new RegExp(rx[1], "i");
    const words = match && !rx ? String(match).toLowerCase().split(/\s+/).filter(Boolean) : [];
    return (r) => {
      const hay = `${r.name} ${r.command} ${r.cwd ?? ""}`;
      return re ? re.test(hay) : words.every((w) => hay.toLowerCase().includes(w));
    };
  };

  // Use summed per checkout; a process outside every checkout counts under its program's name.
  const grouped = (rows, measured, disk, limit) => {
    const repo = repoOf(new Map());
    const pct = new Map(measured.map((x) => [x.r.pid, x.pct]));
    const sets = new Map();
    for (const r of rows) {
      const folder = repo(r.cwd);
      const key = folder ?? r.name;
      if (!sets.has(key)) sets.set(key, { ...(folder ? { folder: tilde(folder) } : { program: r.name }), rows: [] });
      sets.get(key).rows.push(r);
    }
    const all = [...sets.values()].map(({ rows: rs, ...g }) => {
      const cpu = rs.reduce((n, r) => n + (pct.get(r.pid) ?? 0), 0);
      const mem = rs.reduce((n, r) => n + (r.own ?? r.rss), 0);
      return { g: { ...g, cpuPercent: Math.round(cpu), ownMemory: human(mem), processes: rs.length, programs: counts(rs) }, cpu, mem };
    });
    const top = new Set([...[...all].sort((a, b) => b.cpu - a.cpu).filter((x) => x.cpu >= 1).slice(0, limit), ...[...all].sort((a, b) => b.mem - a.mem).slice(0, limit)]);
    const groups = [...top].sort((a, b) => b.cpu - a.cpu || b.mem - a.mem).map((x) => x.g);
    const where = new Map();
    for (const r of rows.filter(isBuild)) {
      const k = tilde(repo(r.cwd) ?? r.cwd) ?? "folder not known";
      where.set(k, [...(where.get(k) ?? []), r]);
    }
    const builds = [...where].map(([folder, rs]) => {
      const first = rs.reduce((a, r) => (r.started < a.started ? r : a));
      return { folder, running: counts(rs), cpuPercent: Math.round(rs.reduce((n, r) => n + (pct.get(r.pid) ?? 0), 0)), oldest: { pid: first.pid, age: age(first.age), command: first.command.slice(0, 160) } };
    }).sort((a, b) => b.cpuPercent - a.cpuPercent);
    if (!disk) return { groups, builds };
    const rate = (n) => `${(n / disk.seconds / 2 ** 20).toFixed(1)} MB/s`;
    const moved = measured.map(({ r }) => {
      const [was, now] = [disk.io.get(r.pid), linuxIo(r.pid)];
      return was && now ? { r, read: now.read - was.read, write: now.write - was.write } : null;
    }).filter((x) => x && (x.read + x.write) / disk.seconds >= 100_000).sort((a, b) => b.read + b.write - a.read - a.write).slice(0, limit);
    return { groups, builds, disk: moved.map(({ r, read, write }) => ({ pid: r.pid, name: r.name, read: rate(read), write: rate(write), ...(r.cwd ? { cwd: tilde(r.cwd) } : {}), command: r.command.slice(0, 160) })) };
  };

  const self = process.pid;
  const protectedPids = async () => {
    const rows = await all();
    const by = new Map(rows.map((r) => [r.pid, r]));
    const out = new Set([1, self]);
    for (let p = by.get(self)?.ppid; p && p > 1 && !out.has(p); p = by.get(p)?.ppid) out.add(p);
    return out;
  };

  const api = {
    /** The pids that are never stopped: this process, its parents (the agent that asked) and pid 1. */
    protected: async () => [...(await protectedPids())],

    /** Which platform reader is in use, and this process's own pid (the ask-kit server; its parents are the agent that asked). */
    info: () => ({ platform: PLATFORM, self, reader: PLATFORM === "linux" && !forcePs ? "/proc" : PLATFORM === "win32" ? "powershell" : "ps" }),

    /**
     * Processes, kernel threads left out. o.match: words that must all be in the name, command or folder (any case), or a /regex/;
     * o.user; o.sort: "memory" (default), "cpu" (CPU time used so far), "age" (oldest first) or "new"; o.limit default 30.
     * Each: {pid, ppid, name, user, state, memory, rssBytes, cpuSeconds, started, age, cwd?, command}. Command lines have credentials redacted.
     */
    async list(o = {}) {
      const rows = (await all({ cwd: true })).filter((r) => !r.kernel);
      const fits = matches(o.match);
      let kept = rows.filter((r) => (!o.user || r.user === o.user) && fits(r));
      const key = { memory: (r) => -r.rss, cpu: (r) => -r.cpuSeconds, age: (r) => r.started, new: (r) => -r.started }[o.sort ?? "memory"] ?? ((r) => -r.rss);
      kept = kept.sort((a, b) => key(a) - key(b));
      const limit = o.limit ?? 30;
      return { total: kept.length, processes: kept.slice(0, limit).map(view), ...(kept.length > limit ? { leftOut: kept.length - limit } : {}) };
    },

    /**
     * What started each of these processes: {pid: {startedBy, orphan}}. orphan: what started it has ended. A process whose
     * parent is systemd (pid 1 or the user's own) is a service when systemd started it, and an orphan handed over when not.
     */
    async starters(pids) {
      const rows = await all();
      const by = new Map(rows.map((r) => [r.pid, r]));
      const guard = await protectedPids();
      const manager = (r) => !r || r.pid === 1 || (r.name === "systemd" && / --user\b/.test(r.command));
      const linux = PLATFORM === "linux" && !forcePs;
      const units = new Map(linux ? rows.filter((r) => manager(by.get(r.ppid))).map((r) => [r.pid, linuxUnit(r.pid)]) : []);
      // Units with a process systemd started: anything else handed over in them was left behind by it.
      const led = new Set([...units.values()].filter((u) => u.started).map((u) => u.unit));
      const gone = { startedBy: "gone: what started it has ended", orphan: true };
      return Object.fromEntries([].concat(pids).map((pid) => {
        const parent = by.get(by.get(Number(pid))?.ppid);
        if (!manager(parent)) return [pid, { startedBy: guard.has(parent.pid) ? "this session" : `${parent.name} (pid ${parent.pid})`, orphan: false }];
        const u = units.get(Number(pid));
        if (u?.unit?.endsWith(".service") && (u.started || !led.has(u.unit))) return [pid, { startedBy: `systemd, as ${u.unit}`, orphan: false }];
        if (u?.unit?.startsWith("app-")) return [pid, { startedBy: `the desktop, as ${u.unit}`, orphan: false }];
        return [pid, u?.unit ? { ...gone, startedBy: `${gone.startedBy} (in ${u.unit})` } : gone];
      }));
    },

    /** One process by pid ("self" is this one): its row, or null when no such process. */
    async get(pid) {
      const want = pid === "self" ? self : Number(pid);
      const r = (await all({ cwd: true })).find((x) => x.pid === want);
      return r ? view(r) : null;
    },

    /** A process's parents (nearest first, up to pid 1) and its children, as rows: {process, parents:[...], children:[...]}. */
    async tree(pid) {
      const want = pid === "self" ? self : Number(pid);
      const rows = await all({ cwd: true });
      const by = new Map(rows.map((r) => [r.pid, r]));
      const me = by.get(want);
      if (!me) return { process: null, parents: [], children: [] };
      const parents = [];
      for (let p = by.get(me.ppid); p && parents.length < 20; p = by.get(p.ppid)) parents.push(view(p));
      const kids = [];
      const walk = (id, depth) => {
        for (const r of rows.filter((x) => x.ppid === id && x.pid !== id)) {
          kids.push({ depth, ...view(r) });
          if (kids.length < 200) walk(r.pid, depth + 1);
        }
      };
      walk(want, 1);
      return { process: view(me), parents, children: kids.slice(0, 60), ...(kids.length > 60 ? { childrenLeftOut: kids.length - 60 } : {}) };
    },

    /**
     * TCP listeners with the process that holds each: [{port, address, proto, pid, name, command, cwd?, age}]. o.port keeps one port.
     * `by` says what found them (ss, lsof, /proc or netstat); `note` says when processes of other users could not be read.
     */
    async ports(o = {}) {
      const started = Date.now();
      const found = PLATFORM === "win32" ? await listenersWin() : (await listenersSs()) ?? (await listenersLsof()) ?? (PLATFORM === "linux" ? listenersProc() : null);
      if (!found) return { by: null, listeners: [], note: "no way to list listeners here: ss, lsof and netstat are all missing" };
      const rows = await all({ cwd: true });
      const by = new Map(rows.map((r) => [r.pid, r]));
      const seen = new Set();
      const out = [];
      for (const l of found.rows) {
        if (o.port != null && l.port !== Number(o.port)) continue;
        for (const pid of l.pids.length ? l.pids : [null]) {
          const k = `${l.port}|${l.address}|${pid}`;
          if (seen.has(k)) continue;
          seen.add(k);
          const p = pid == null ? null : by.get(pid);
          out.push({ port: l.port, address: l.address, proto: l.proto, pid, ...(p ? { name: p.name, user: p.user, age: age(p.age), ...(p.cwd ? { cwd: tilde(p.cwd) } : {}), command: p.command } : { name: null, note: "the process could not be read (another user's, or it ended)" }) });
        }
      }
      note(`list listeners (${found.by})`, started, out.length);
      return { by: found.by, listeners: out.sort((a, b) => a.port - b.port), ...(found.note ? { note: found.note } : {}) };
    },

    /**
     * What is using the CPU now: two readings `seconds` apart (default 1), so the share is of this moment, not of the
     * process's whole life. {seconds, cores, processes:[{pid, name, cpuPercent (100 = one core), memory, command, cwd?}]}.
     * o.groups: true adds `groups` (the same use summed per checkout, or per program outside one), `builds` (compilers and
     * test runs per folder) and `disk` (what reads and writes most; Linux, own processes).
     */
    async busy(o = {}) {
      const seconds = Math.min(Math.max(Number(o.seconds ?? 1), 0.2), 10);
      const a = await all();
      const linux = PLATFORM === "linux" && !forcePs;
      const io = new Map(o.groups && linux ? a.map((r) => [r.pid, linuxIo(r.pid)]) : []);
      const ioAt = Date.now();
      await new Promise((r) => setTimeout(r, seconds * 1000));
      const b = await all({ cwd: true });
      const before = new Map(a.map((r) => [r.pid, r]));
      const both = b
        .filter((r) => !r.kernel && before.has(r.pid) && before.get(r.pid).started === r.started)
        .map((r) => ({ r, pct: ((r.cpuSeconds - before.get(r.pid).cpuSeconds) / seconds) * 100 }));
      const extra = o.groups ? grouped(b.filter((r) => !r.kernel), both, linux ? { io, seconds: (Date.now() - ioAt) / 1000 } : null, o.limit ?? 10) : {};
      const rows = both
        .filter((x) => x.pct >= (o.min ?? 0.5))
        .sort((x, y) => y.pct - x.pct)
        .slice(0, o.limit ?? 10);
      return { seconds, cores: os.cpus().length, load: os.loadavg().map((n) => Math.round(n * 100) / 100), processes: rows.map(({ r, pct }) => ({ pid: r.pid, name: r.name, cpuPercent: Math.round(pct), memory: human(r.rss), age: age(r.age), ...(r.cwd ? { cwd: tilde(r.cwd) } : {}), command: r.command.slice(0, 200) })), ...extra };
    },

    /**
     * The value of named environment variables in the processes that have them, grouped by value. names: a name, or a list,
     * each exact or a start and a * ("XDG_*"). o.match and o.pid keep some processes; o.value keeps values holding that text.
     * `from` is where a value comes in: processes that have it while their parent does not. The rest inherited it.
     */
    async env(names, o = {}) {
      const wanted = envNames(names);
      if (PLATFORM !== "linux") return { readable: false, note: "another process's environment can be read on Linux only", variables: [] };
      const started = Date.now();
      const rows = (await all({ cwd: true })).filter((r) => !r.kernel);
      const by = new Map(rows.map((r) => [r.pid, r]));
      const envs = new Map();
      for (const r of rows) {
        try {
          const vars = fs.readFileSync(`/proc/${r.pid}/environ`, "utf8").split("\0").map((l) => [l.slice(0, l.indexOf("=")), l.slice(l.indexOf("=") + 1)]);
          envs.set(r.pid, new Map(vars.filter(([k]) => k && wanted(k))));
        } catch {} // another user's, or it has ended
      }
      const asked = rows.filter((r) => (o.pid == null || r.pid === Number(o.pid)) && matches(o.match)(r));
      const read = asked.filter((r) => envs.has(r.pid));
      const guard = await protectedPids();
      const found = new Map(); // name, then value -> processes
      for (const r of read) for (const [k, v] of envs.get(r.pid)) if (o.value == null || (!HIDDEN.test(k) && v.includes(String(o.value)))) found.set(`${k}\0${v}`, [...(found.get(`${k}\0${v}`) ?? []), r]);
      const variables = [...found].map(([key, holders]) => {
        const name = key.slice(0, key.indexOf("\0"));
        const value = key.slice(name.length + 1);
        // The parent's own environment decides, whether or not the parent was asked about.
        const from = holders.filter((r) => envs.get(r.ppid)?.get(name) !== value).sort((a, b) => a.started - b.started);
        const row = (r) => ({ ...view(r), command: r.command.slice(0, 200), startedBy: by.has(r.ppid) ? `${by.get(r.ppid).name} (pid ${r.ppid})` : null, ...(guard.has(r.pid) ? { asking: true } : {}) });
        return { name, value: envValue(name, value), total: holders.length, programs: counts(holders), from: from.slice(0, o.limit ?? 10).map(row), ...(from.length > (o.limit ?? 10) ? { fromLeftOut: from.length - (o.limit ?? 10) } : {}), pids: holders.map((r) => r.pid).slice(0, 60) };
      }).sort((a, b) => a.name.localeCompare(b.name) || b.total - a.total);
      note("read named environment variables (/proc)", started, variables.length);
      return { readable: true, asked: asked.length, unreadable: asked.length - read.length, without: read.filter((r) => !envs.get(r.pid).size).length, variables };
    },

    /** Memory of the machine: {total, free, used, usedPercent} in bytes and text; on Linux also swap and pressure. */
    memory() {
      const total = os.totalmem();
      let free = os.freemem();
      let swap = null;
      try {
        const info = fs.readFileSync("/proc/meminfo", "utf8");
        const kb = (f) => Number(new RegExp(`^${f}:\\s+(\\d+) kB`, "m").exec(info)?.[1] ?? NaN) * 1024;
        if (kb("MemAvailable")) free = kb("MemAvailable"); // what can be given to a program, caches included
        if (kb("SwapTotal")) swap = { total: human(kb("SwapTotal")), used: human(kb("SwapTotal") - kb("SwapFree")) };
      } catch {}
      const pressure = linuxPressure();
      return { total: human(total), available: human(free), used: human(total - free), usedPercent: Math.round(((total - free) / total) * 100), ...(swap ? { swap } : {}), ...(pressure ? { pressure } : {}) };
    },
  };

  /**
   * Stop a process: SIGTERM, then SIGKILL after o.wait seconds (default 5) when it is still there and o.force is not false.
   * o.tree also stops its children, children first. Refused for this process, its parents (the agent that asked) and pid 1.
   * Returns {pid, name, stopped, signal, waited, children?}. Only when the caller asked for a change (act: true).
   */
  api.kill = async (pid, o = {}) => {
    if (!act) throw new Error("not in this ask: procs.kill stops a process, which changes things, and the caller did not ask for a change (act: true)");
    const want = Number(pid);
    if (!Number.isInteger(want) || want <= 0) throw new Error("kill needs a pid");
    const guard = await protectedPids();
    if (guard.has(want)) throw new Error(`not allowed: pid ${want} is ${want === 1 ? "the init process" : want === self ? "the process answering this question" : "a parent of the process answering this question (the agent that asked)"}; stopping it would end the session`);
    const rows = await all();
    const me = rows.find((r) => r.pid === want);
    if (!me) return { pid: want, stopped: false, note: "no such process (it may have ended already)" };
    const targets = [];
    if (o.tree) {
      const walk = (id) => {
        for (const r of rows.filter((x) => x.ppid === id && x.pid !== id)) (walk(r.pid), targets.push(r));
      };
      walk(want);
    }
    targets.push(me);
    // A zombie (ended, not yet collected by its parent) still answers signal 0: it counts as stopped.
    const alive = (p) => {
      try {
        process.kill(p, 0);
      } catch (e) {
        return e.code === "EPERM";
      }
      if (PLATFORM !== "linux") return true;
      try {
        const stat = fs.readFileSync(`/proc/${p}/stat`, "utf8");
        return stat.slice(stat.lastIndexOf(")") + 2)[0] !== "Z";
      } catch {
        return false;
      }
    };
    const started = Date.now();
    const sent = [];
    for (const t of targets) {
      if (guard.has(t.pid)) continue;
      try {
        process.kill(t.pid, o.signal ?? "SIGTERM");
        sent.push(t.pid);
      } catch (e) {
        if (t.pid === want) return { pid: want, name: me.name, stopped: false, error: e.code === "EPERM" ? "not permitted: the process belongs to another user" : e.message };
      }
    }
    const wait = Math.min(Math.max(Number(o.wait ?? 5), 0), 30) * 1000;
    while (Date.now() - started < wait && sent.some(alive)) await new Promise((r) => setTimeout(r, 100));
    let signal = o.signal ?? "SIGTERM";
    if (sent.some(alive) && o.force !== false && signal !== "SIGKILL") {
      for (const p of sent.filter(alive)) {
        try {
          process.kill(p, "SIGKILL");
        } catch {}
      }
      signal = "SIGTERM, then SIGKILL";
      await new Promise((r) => setTimeout(r, 300));
    }
    push({ kind: "procs", detail: `kill ${want} (${me.name})${o.tree ? " and its children" : ""}`, ms: Date.now() - started, code: 0, size: sent.length });
    return { pid: want, name: me.name, command: me.command.slice(0, 200), stopped: !alive(want), signal, waited: `${Math.round((Date.now() - started) / 100) / 10}s`, ...(o.tree ? { children: sent.filter((p) => p !== want).length } : {}) };
  };
  return api;
}
