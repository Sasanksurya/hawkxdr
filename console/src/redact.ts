const TOKEN_SHAPED = /hx[a-z]_[A-Za-z0-9_-]{6,}/gi;

/** Remove anything shaped like one of the platform's tokens or keys from a name or an ID. */
export function redact(text: string): string {
  return text.replace(TOKEN_SHAPED, "[token removed]");
}
