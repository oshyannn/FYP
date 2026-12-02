import type { ApiResult } from "./types";

// Configurable at build time via VITE_API_BASE_URL (default: local dev backend).
export const API_BASE_URL = (import.meta.env.VITE_API_BASE_URL || "http://127.0.0.1:5000").replace(/\/+$/, "");

// All requests go through the Electron main process: it adds the login token and talks to the backend.
export const api = {
  get: (path: string) => window.sb.api("GET", path),
  post: (path: string, body?: unknown) => window.sb.api("POST", path, body),
  put: (path: string, body?: unknown) => window.sb.api("PUT", path, body),
  patch: (path: string, body?: unknown) => window.sb.api("PATCH", path, body),
  del: (path: string, body?: unknown) => window.sb.api("DELETE", path, body),
};

export function problem(res: ApiResult): { message: string; fields: Record<string, string> } {
  const e = res.data?.error;
  return {
    message: e?.message ?? "Something went wrong. Please try again.",
    fields: e?.fields ?? {},
  };
}
