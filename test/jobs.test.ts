import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterAll, expect, it } from "vitest";

const ws = fs.mkdtempSync(path.join(os.tmpdir(), "hunter-jobs-"));
process.env.HUNTER_WORKSPACE = ws;
const { jobStart, jobStatus, jobOutput, jobList, jobStop } = await import("../src/tools/jobs.js");

const json = (r: any) => JSON.parse(r.content[0].text);
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

afterAll(() => {
  try {
    fs.rmSync(ws, { recursive: true, force: true });
  } catch {
    /* ignore */
  }
});

it("job_start roda em background, job_status/job_output acompanham e o log fica em jobs/", async () => {
  const started = json(await jobStart.run({ command: "echo job-hello; echo job-err >&2", label: "echo-test" } as never));
  expect(started.job_id).toMatch(/^job_/);
  expect(started.status).toBe("running");
  expect(started.pid || started.status === "done").toBeTruthy();
  let st: any;
  for (let i = 0; i < 40; i += 1) {
    await sleep(100);
    st = json(await jobStatus.run({ job_id: started.job_id } as never));
    if (st.status !== "running") break;
  }
  expect(st.status).toBe("done");
  expect(st.exitCode).toBe(0);
  expect(st.tail).toContain("job-hello");
  expect(st.tail).toContain("job-err");
  const out = json(await jobOutput.run({ job_id: started.job_id, offset: 0, max_bytes: 4096 } as never));
  expect(out.chunk).toContain("job-hello");
  expect(out.eof).toBe(true);
  expect(fs.existsSync(started.logPath)).toBe(true);
  expect(fs.existsSync(started.metaPath)).toBe(true);
  const list = json(await jobList.run({} as never));
  expect(list.jobs.some((j: any) => j.job_id === started.job_id && j.label === "echo-test")).toBe(true);
  const filtered = json(await jobList.run({ status: "running" } as never));
  expect(filtered.jobs.every((j: any) => j.status === "running")).toBe(true);
});

it("job_stop mata um job longo", async () => {
  const started = json(await jobStart.run({ command: 'node -e "setInterval(function(){}, 1000)"', label: "long" } as never));
  expect(started.job_id).toBeTruthy();
  await sleep(200);
  const running = json(await jobStatus.run({ job_id: started.job_id } as never));
  expect(["running", "error", "done"]).toContain(running.status);
  const stopped = json(await jobStop.run({ job_id: started.job_id } as never));
  expect(["killed", "done", "error"]).toContain(stopped.status);
  if (running.status === "running") expect(stopped.status).toBe("killed");
  await sleep(300);
  const after = json(await jobStatus.run({ job_id: started.job_id } as never));
  expect(after.status).not.toBe("running");
});

it("job_start valida cwd dentro do workspace e job inexistente", async () => {
  const bad = await jobStart.run({ command: "echo x", cwd: "../fora" } as never);
  expect(bad.isError).toBe(true);
  const missing = await jobStatus.run({ job_id: "job_nao_existe" } as never);
  expect(missing.isError).toBe(true);
  const missingStop = await jobStop.run({ job_id: "job_nao_existe" } as never);
  expect(missingStop.isError).toBe(true);
});
