/**
 * Untrusted text, as text. React escapes it, so markup stays markup on screen. What escaping does
 * not stop is text that misleads by being invisible or by changing direction, so those characters
 * are written out as their code points.
 */

const MAX_CHARS = 4000;
const HIDDEN = /[\p{Cc}\p{Cf}\p{Co}\p{Cs}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}]/gu;

export function visible(text: string, keepLines = false): string {
  const cut = text.length > MAX_CHARS ? `${text.slice(0, MAX_CHARS)}… [cut]` : text;
  return cut.replace(HIDDEN, (char) => {
    if (keepLines && (char === "\n" || char === "\t")) return char;
    const code = char.codePointAt(0) ?? 0;
    return `⟨U+${code.toString(16).toUpperCase().padStart(4, "0")}⟩`;
  });
}

function asText(value: unknown): string {
  if (typeof value === "string") return value;
  if (value === null || value === undefined) return "—";
  return JSON.stringify(value);
}

/** One untrusted value inline, isolated so it cannot reorder the text around it. */
export function T({ value }: { value: unknown }) {
  return <bdi>{visible(asText(value))}</bdi>;
}

/** An object of untrusted values as a list of names and values. */
export function Fields({ value }: { value: Record<string, unknown> }) {
  return (
    <dl>
      {Object.entries(value).map(([name, item]) => (
        <div className="field" key={name}>
          <dt>
            <T value={name} />
          </dt>
          <dd>
            <pre>
              <bdi>{visible(asText(item), true)}</bdi>
            </pre>
          </dd>
        </div>
      ))}
    </dl>
  );
}
