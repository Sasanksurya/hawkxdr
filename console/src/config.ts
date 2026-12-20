const DEFAULT_MINUTES = 15;
const MAX_MINUTES = 60;

/** The idle timeout set at build time: 1 to 60 minutes, 15 if unset or not a number. */
export function idleMinutes(raw: unknown): number {
  const minutes = typeof raw === "string" && /^[0-9]+$/.test(raw) ? Number(raw) : 0;
  return minutes >= 1 ? Math.min(minutes, MAX_MINUTES) : DEFAULT_MINUTES;
}

export const IDLE_MS = idleMinutes(import.meta.env["VITE_IDLE_TIMEOUT_MINUTES"]) * 60_000;
