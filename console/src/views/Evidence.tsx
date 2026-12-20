/** An incident's evidence in time order: masked text from events, which an attacker may write. */

import type { IncidentDetail } from "../api";
import { Fields, T } from "../safeText";

export function EvidenceItems({ incident }: { incident: IncidentDetail }) {
  const evidence = new Map(incident.evidence.map((row) => [row.item_id, row]));
  return (
    <>
      {incident.items_truncated && <p className="note">Only the first 100 items are shown.</p>}
      {incident.items.map((item) => {
        const row = evidence.get(item.item_id);
        return (
          <article className="untrusted" key={item.item_id}>
            <h4>
              <T value={item.label} /> — <T value={item.seen_at} />
            </h4>
            {row === undefined ? (
              <p>No evidence was built for this item.</p>
            ) : row.status === "masked" ? (
              <Fields value={row.untrusted_fields} />
            ) : (
              <p>Evidence unavailable.</p>
            )}
          </article>
        );
      })}
    </>
  );
}
