import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { PROJECT_ROOT } from "./db.js";

export class InputError extends Error {
  statusCode: number;
  constructor(message: string, statusCode = 400) {
    super(message);
    this.statusCode = statusCode;
  }
}

let activeAnalyses = 0;

function resolvePythonExecutable(): string {
  const venvPy = path.join(PROJECT_ROOT, ".venv", "bin", "python");
  if (fs.existsSync(venvPy)) {
    return venvPy;
  }
  return "python3";
}

export interface AnalysisRequestPayload {
  mode?: "upload" | "demo" | "benchmark";
  demo?: boolean;
  transactions?: string;
  networkLogs?: string;
  format?: "csv" | "json" | "auto";
  networkFormat?: "csv" | "json" | "auto";
  contamination?: number;
}

export async function runPythonAnalysis(payload: AnalysisRequestPayload): Promise<any> {
  if (activeAnalyses >= 3) {
    throw new InputError("Analysis concurrency limit reached. Please retry in a moment.", 429);
  }
  activeAnalyses++;

  try {
    const pyBin = resolvePythonExecutable();
    const scriptPath = path.join(PROJECT_ROOT, "engine", "analyze.py");

    return await new Promise((resolve, reject) => {
      const child = spawn(pyBin, [scriptPath], {
        cwd: path.join(PROJECT_ROOT, "engine"),
        stdio: ["pipe", "pipe", "pipe"],
        env: {
          ...process.env,
          OMP_NUM_THREADS: "1",
          OPENBLAS_NUM_THREADS: "1",
          PYTHONWARNINGS: "ignore",
        },
      });

      let stdout = "";
      let stderr = "";
      let settled = false;

      const finishErr = (err: Error) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        reject(err);
      };

      const timer = setTimeout(() => {
        child.kill("SIGKILL");
        finishErr(new InputError("Analysis timed out after 90 seconds. Try a smaller dataset.", 504));
      }, 90_000);

      child.stdout.on("data", (chunk: Buffer) => {
        stdout += chunk.toString("utf-8");
        if (stdout.length > 64_000_000) {
          child.kill("SIGKILL");
          finishErr(new InputError("Analysis output exceeded 64 MB safety limit.", 413));
        }
      });

      child.stderr.on("data", (chunk: Buffer) => {
        stderr += chunk.toString("utf-8");
      });

      child.on("error", (err) => {
        finishErr(new Error(`Failed to start Python forensic engine: ${err.message}`));
      });

      child.on("close", (code) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);

        if (code === 0) {
          try {
            resolve(JSON.parse(stdout));
          } catch {
            reject(new Error("Forensic engine returned invalid JSON."));
          }
          return;
        }

        let errMessage = stderr.trim() || `Forensic engine exited with code ${code}`;
        try {
          const parsed = JSON.parse(stderr.trim());
          if (parsed?.error) {
            errMessage = parsed.error;
            if (parsed.kind === "input") {
              reject(new InputError(errMessage, 400));
              return;
            }
          }
        } catch {
          // keep raw message
        }
        reject(code === 2 ? new InputError(errMessage, 400) : new Error(errMessage));
      });

      child.stdin.on("error", () => {});
      child.stdin.end(JSON.stringify(payload));
    });
  } finally {
    activeAnalyses--;
  }
}
