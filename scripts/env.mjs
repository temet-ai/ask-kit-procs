export const meta = {
  purpose:
    "Which processes have an environment variable, and with what value: grouped by value, with how many processes, which programs, and where the value comes in (the process that has it while its parent does not). The answer to 'which processes still carry the old X setting', 'what is X set to in this program', 'which parent passes X on'. Linux only; values of keys, tokens and passwords are hidden.",
  params: { name: "the variable, or several with commas, each exact or a start and a * (HERDR_APP_HOME, XDG_*)", match: "only processes with these words in the name, command or folder, or a /regex/, optional", pid: "only this process, optional", value: "only values holding this text, optional", limit: "how many starting processes per value, default 10" },
  returns: "{verdict, asked, unreadable, without, variables:[{name, value, total, programs, from:[{pid, name, started, age, cwd?, command, startedBy, asking?}], fromLeftOut?, pids}], note}",
  example: 'await scripts.run("env", { name: "TEMET_WORK_DAEMON", value: "ssh://" })',
};

export default async function ({ procs }, { name, match, pid, value, limit = 10 } = {}) {
  const r = await procs.env(name, { match, pid, value, limit: Number(limit) });
  if (!r.readable) return { verdict: r.note, variables: [] };
  const who = pid != null ? `pid ${pid}` : match ? `processes matching "${match}"` : "processes";
  const shown = r.variables.slice(0, 40);
  const verdict = !r.asked
    ? `no running ${pid != null ? `process ${pid}` : `process matches "${match}"`}`
    : shown.length
      ? shown.slice(0, 4).map((v) => `${v.name}=${v.value} in ${v.total} (${v.from.length ? `from ${v.from.slice(0, 3).map((p) => `${p.name} pid ${p.pid}`).join(", ")}${v.from.length > 3 || v.fromLeftOut ? " and more" : ""}` : "all inherited"})`).join("; ") + (r.variables.length > 4 ? `; and ${r.variables.length - 4} more values` : "")
      : `none of the ${r.asked - r.unreadable} ${who} that could be read has ${name}${value != null ? ` holding "${value}"` : ""}`;
  return { verdict, asked: r.asked, unreadable: r.unreadable, without: r.without, variables: shown, ...(r.variables.length > shown.length ? { leftOut: r.variables.length - shown.length } : {}), note: "the environment each process was started with; one that changed its own later does not show it. Processes of other users cannot be read." };
}
