// Offline: named environment variables, hidden values, where a value comes in, and use per checkout.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { envNames, envValue, make } from "../procs.mjs";
import env from "../scripts/env.mjs";
import running from "../scripts/running.mjs";
import top from "../scripts/top.mjs";

assert.ok(envNames("XDG_*, HOME")("XDG_CACHE_HOME"));
assert.ok(!envNames("HOME")("HOMEPAGE"));
for (const bad of [undefined, "", "*", "A=B"]) assert.throws(() => envNames(bad));
for (const n of ["CLACKS_TOKEN", "AWS_ACCESS_KEY_ID", "DB_PASS", "SENTRY_DSN"]) assert.equal(envValue(n, "vetinari"), "<hidden>");
assert.equal(envValue("DATABASE_URL", "postgres://vimes:swordfish@example.com/watch"), "postgres://vimes:<redacted>@example.com/watch");

if (process.platform === "linux") {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "procs-kit-"));
  fs.mkdirSync(path.join(dir, ".git"));
  fs.mkdirSync(path.join(dir, "src"));
  // A parent that carries the setting and a child that inherits it.
  const child = "setInterval(() => {}, 1000)";
  const parent = `require("node:child_process").spawn(process.execPath, ["-e", ${JSON.stringify(child)}], { stdio: "ignore" }); console.log("up"); ${child}`;
  const p = spawn(process.execPath, ["-e", parent], { cwd: path.join(dir, "src"), detached: true, stdio: ["ignore", "pipe", "inherit"], env: { ...process.env, ANKH_DAEMON: "ssh://unseen", ANKH_TOKEN: "swordfish" } });
  try {
    await new Promise((r) => p.stdout.once("data", r));
    const procs = make();
    const r = await env({ procs }, { name: "ANKH_*" });
    const daemon = r.variables.find((v) => v.name === "ANKH_DAEMON");
    assert.equal(daemon.value, "ssh://unseen");
    assert.equal(daemon.total, 2);
    assert.deepEqual(daemon.from.map((f) => f.pid), [p.pid]);
    assert.ok(!JSON.stringify(r).includes("swordfish"));
    // A hidden value cannot be found by guessing at it.
    assert.equal((await env({ procs }, { name: "ANKH_TOKEN", value: "sword" })).variables.length, 0);
    assert.match((await env({ procs }, { name: "ANKH_DAEMON", value: "ssh://mac" })).verdict, /^none of the/);
    const t = await top({ procs }, { n: 1000, seconds: 0.2 });
    const group = t.groups.find((g) => g.folder?.endsWith(path.basename(dir)));
    assert.equal(group.processes, 2);
    assert.ok(Array.isArray(t.builds) && Array.isArray(t.disk));
    // Matching only the child must not make its live parent look gone.
    assert.equal((await running({ procs }, { match: `/^(?!.*child_process).*${path.basename(dir)}/` })).processes[0].startedBy, `${daemon.from[0].name} (pid ${p.pid})`);
    // The parent ends: the child is handed to init or to systemd --user, and is an orphan either way.
    process.kill(p.pid, "SIGKILL");
    await new Promise((r) => p.once("exit", r));
    const left = (await running({ procs }, { under: dir })).processes;
    assert.equal(left.length, 1);
    assert.equal(left[0].orphan, true, left[0].startedBy);
  } finally {
    process.kill(-p.pid, "SIGKILL");
    fs.rmSync(dir, { recursive: true });
  }
}
console.log("env-and-groups: ok");
