import { useState } from "react";

import type { Incident, IncidentDetail } from "../api";
import { Heading, LoadMore, Open, Status, type View } from "../parts";
import { Fields, T } from "../safeText";
import type { Session } from "../session";
import { useLoad, usePages } from "../useLoad";

const SEVERITIES = ["low", "medium", "high", "critical"];
const STATUSES = ["open", "acknowledged", "resolved"];

function Filter(props: {
  label: string;
  value: string;
  options: string[];
  onChange: (value: string) => void;
}) {
  return (
    <label>
      {props.label}{" "}
      <select
        value={props.value}
        onChange={(event) => {
          props.onChange(event.target.value);
        }}
      >
        <option value="">any</option>
        {props.options.map((option) => (
          <option key={option} value={option}>
            {option}
          </option>
        ))}
      </select>
    </label>
  );
}

export function Incidents({ session, go }: { session: Session; go: (view: View) => void }) {
  const [severity, setSeverity] = useState("");
  const [status, setStatus] = useState("");
  const filters =
    (severity === "" ? "" : `&severity=${severity}`) + (status === "" ? "" : `&status=${status}`);
  const list = usePages<Incident>(session, "incidents", filters);
  return (
    <section>
      <Heading title="Incidents" onReload={list.reload} />
      <div className="filters">
        <Filter label="Severity" value={severity} options={SEVERITIES} onChange={setSeverity} />
        <Filter label="Status" value={status} options={STATUSES} onChange={setStatus} />
      </div>
      <table>
        <thead>
          <tr>
            <th>Severity</th>
            <th>Title</th>
            <th>Subject (masked)</th>
            <th>Status</th>
            <th>Items</th>
            <th>Last seen</th>
          </tr>
        </thead>
        <tbody>
          {list.rows.map((row) => (
            <tr key={row.id}>
              <td>
                <T value={row.severity} />
              </td>
              <td>
                <Open
                  label={row.title}
                  onClick={() => {
                    go({ name: "incident", id: row.id });
                  }}
                />
              </td>
              <td>
                <T value={row.correlation_key} />
              </td>
              <td>
                <T value={row.status} />
              </td>
              <td>{row.item_count}</td>
              <td>
                <T value={row.last_seen} />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      <Status error={list.error} loading={list.loading} />
      {!list.loading && list.error === null && list.rows.length === 0 && <p>No incidents.</p>}
      <LoadMore more={list.more} />
    </section>
  );
}

function Detail({ incident, go }: { incident: IncidentDetail; go: (view: View) => void }) {
  const evidence = new Map(incident.evidence.map((row) => [row.item_id, row]));
  return (
    <>
      <h3>
        <T value={incident.title} />
      </h3>
      <Fields
        value={{
          severity: incident.severity,
          status: incident.status,
          rule: incident.rule_id,
          "subject (masked)": incident.correlation_key,
          "first seen": incident.first_seen,
          "last seen": incident.last_seen,
          tags: incident.tags.join(", "),
          "acknowledged by (self-declared)": incident.acknowledged_by,
          "resolved by (self-declared)": incident.resolved_by,
        }}
      />
      <h3>Actions that fit now</h3>
      <p className="note">
        Computed at this moment by the investigator&apos;s rules. It may differ from what the model
        was offered when it investigated.
      </p>
      <p>
        <T value={incident.actions_available_now.join(", ")} />
      </p>
      <h3>Investigations</h3>
      {incident.investigations.length === 0 && <p>None.</p>}
      <ul>
        {incident.investigations.map((row) => (
          <li key={row.investigation_id}>
            <Open
              label={row.recommended_action}
              onClick={() => {
                go({ name: "investigation", id: row.investigation_id });
              }}
            />{" "}
            — <T value={row.status} /> (<T value={row.result_code} />) at severity{" "}
            <T value={row.incident_severity} />, <T value={row.created_at} />
          </li>
        ))}
      </ul>
      <h3>Evidence</h3>
      <p className="note">
        <T value={incident.evidence_notice} />
      </p>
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

export function IncidentPage(props: { session: Session; id: string; go: (view: View) => void }) {
  const { data, error, loading, reload } = useLoad<IncidentDetail>(
    props.session,
    `incidents/${encodeURIComponent(props.id)}`,
  );
  return (
    <section>
      <Heading title="Incident" onReload={reload} />
      <Status error={error} loading={loading} />
      {data !== null && <Detail incident={data} go={props.go} />}
    </section>
  );
}
