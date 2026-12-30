export const meta = {
  purpose:
    "What is using the machine right now: the processes using the most CPU at this moment (two readings a second apart) and the most memory, with the machine's load, free memory, swap and pressure; the same use summed per project folder or worktree; which folders run compilers and tests; and what reads and writes the disk most. The answer to 'why is my machine slow', 'what is eating CPU', 'what is using all the memory', 'which worktrees are building', 'what drives the load'.",
  params: { n: "how many of each, default 8", seconds: "time between the two CPU readings, default 1" },
  returns: "{verdict, cores, load:[1, 5, 15 min], memory:{total, available, used, usedPercent, swap?:{total, used}, pressure?:{cpu, memory, io}}, cpu:[{pid, name, cpuPercent, memory, age, cwd?, command}], mem:[{pid, name, memory, cpuSeconds, age, cwd?, command}], groups:[{folder | program, cpuPercent, ownMemory, processes, programs}], builds:[{folder, running, cpuPercent, oldest}], disk?:[{pid, name, read, write, cwd?, command}]}. pressure is the percent of the last 10 seconds in which something waited for it; ownMemory leaves out memory shared between processes; disk is Linux only and covers this user's processes",
  example: 'await scripts.run("top")',
};

export default async function ({ procs }, { n = 8, seconds = 1 } = {}) {
  const [busy, mem] = await Promise.all([procs.busy({ seconds: Number(seconds), limit: Number(n), groups: true }), procs.list({ sort: "memory", limit: Number(n) })]);
  const memory = procs.memory();
  const top = busy.processes[0];
  const big = mem.processes[0];
  const loaded = busy.load[0] > busy.cores;
  const verdict =
    `${top && top.cpuPercent >= 50 ? `${top.name} (pid ${top.pid}) is using ${top.cpuPercent}% of a core` : "no process is using much CPU right now"}; ` +
    `load ${busy.load[0]} on ${busy.cores} cores${loaded ? " (more work than cores)" : ""}; ` +
    `memory ${memory.usedPercent}% used${big ? `, the most by ${big.name} (pid ${big.pid}, ${big.memory})` : ""}; ` +
    `${busy.builds.length ? `builds or tests in ${busy.builds.length} folder${busy.builds.length === 1 ? "" : "s"}: ${busy.builds.slice(0, 4).map((b) => b.folder).join(", ")}${busy.builds.length > 4 ? " and more" : ""}` : "no builds or tests running"}`;
  return { verdict, cores: busy.cores, load: busy.load, memory, cpu: busy.processes, mem: mem.processes.map(({ rssBytes, ppid, state, user, started, ...p }) => ({ ...p, command: p.command.slice(0, 200) })), groups: busy.groups, builds: busy.builds, ...(busy.disk ? { disk: busy.disk } : {}) };
}
