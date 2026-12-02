import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.dirname(fileURLToPath(import.meta.url));
const cfgPath = path.resolve(root, "../electron/api-config.json");
const raw = (process.env.VITE_API_BASE_URL || process.env.SAFEBROWSE_API || "").trim();

if (raw) {
  const apiBaseUrl = raw.replace(/\/+$/, "");
  fs.writeFileSync(cfgPath, JSON.stringify({ apiBaseUrl }, null, 2) + "\n", "utf8");
  console.log("DesktopApp api-config.json ->", apiBaseUrl);
}
