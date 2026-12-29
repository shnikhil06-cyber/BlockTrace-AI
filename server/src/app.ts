import fs from "node:fs";
import path from "node:path";
import cors from "cors";
import express, { type Express, type NextFunction, type Request, type Response } from "express";
import { ZodError } from "zod";
import { InputError } from "./analysis.js";
import { PROJECT_ROOT } from "./db.js";
import casesRouter from "./routes/cases.js";

export function createApp(): Express {
  const app = express();

  app.use(cors());
  app.use(express.json({ limit: "50mb" }));
  app.use(express.urlencoded({ extended: true, limit: "50mb" }));

  app.use("/api", casesRouter);

  // Serve built client in production if present
  const clientDist = path.join(PROJECT_ROOT, "client", "dist");
  if (fs.existsSync(clientDist)) {
    app.use(express.static(clientDist));
    app.get("*", (req, res, next) => {
      if (req.path.startsWith("/api")) {
        next();
        return;
      }
      res.sendFile(path.join(clientDist, "index.html"));
    });
  }

  app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    if (err instanceof InputError) {
      res.status(err.statusCode).json({ error: err.message });
      return;
    }
    if (err instanceof ZodError) {
      const msg = err.errors.map((e) => `${e.path.join(".") || "input"}: ${e.message}`).join("; ");
      res.status(400).json({ error: msg });
      return;
    }
    const message = err instanceof Error ? err.message : "Unexpected server error";
    console.error("[BlockTrace API Error]", err);
    res.status(500).json({ error: message });
  });

  return app;
}
