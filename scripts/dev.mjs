import { spawn } from "node:child_process";

const procs = [
  { name: "server", cmd: "pnpm", args: ["--filter", "@blocktrace/server", "dev"] },
  { name: "client", cmd: "pnpm", args: ["--filter", "@blocktrace/client", "dev"] },
];

const children = procs.map((p) => {
  const child = spawn(p.cmd, p.args, {
    stdio: "inherit",
    env: process.env,
  });
  child.on("exit", (code) => {
    if (code && code !== 0) {
      console.error(`[${p.name}] exited with code ${code}`);
    }
  });
  return child;
});

function shutdown() {
  for (const c of children) {
    c.kill("SIGTERM");
  }
  process.exit(0);
}

process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);
