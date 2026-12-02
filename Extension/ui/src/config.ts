// Injected at build time by build.mjs from VITE_API_BASE_URL (default: http://127.0.0.1:5000).
declare const __SAFEBROWSE_API_BASE__: string | undefined;
export const API_BASE: string =
  (typeof __SAFEBROWSE_API_BASE__ === "string" && __SAFEBROWSE_API_BASE__) || "http://127.0.0.1:5000";
