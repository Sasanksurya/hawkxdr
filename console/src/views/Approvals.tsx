import type { Decision, InvestigationView } from "../api";
import { Heading, LoadMore, Open, Status, type View } from "../parts";
import { T } from "../safeText";
import type { Session } from "../session";
import { useLoad, usePages } from "../useLoad";

export function Approvals({ session, go }: { session: Session; go: (view: View) => void }) {
  const pending = useLoad<{ pending: InvestigationView[] }>(session, "approvals/pending");
  const history = usePages<Decision>(session, "approvals", "");
  const open = (id: string) => () => {
    go({ name: "investigation", id });
  };
  return (
    <section>
      <Heading
        title="Approvals"
        onReload={() => {
          pending.reload();
          history.reload();
        }}
      />
      <h3>Awaiting a decision</h3>
      <Status error={pending.error} loading={pending.loading} />
      {pending.data !== null && pending.data.pending.length === 0 && <p>Nothing is waiting.</p>}
      <ul>
        {pending.data?.pending.map((row) => (
          <li key={row.investigation_id}>
            <Open label={row.recommended_action} onClick={open(row.investigation_id)} /> —{" "}
            <T value={row.reason_code} />, severity <T value={row.incident_severity} />,{" "}
            <T value={row.created_at} />
          </li>
        ))}
      </ul>
      <h3>History</h3>
      <table>
        <thead>
          <tr>
            <th>When</th>
            <th>Decision</th>
            <th>Action</th>
            <th>Operator</th>
            <th>Approval</th>
            <th>Reason</th>
          </tr>
        </thead>
        <tbody>
          {history.rows.map((row) => (
            <tr key={row.record_id}>
              <td>
                <T value={row.at} />
              </td>
              <td>
                <T value={row.decision} />
              </td>
              <td>
                <Open label={row.action} onClick={open(row.investigation_id)} />
              </td>
              <td>
                <T value={row.operator} /> (<T value={row.operator_role} />)
              </td>
              <td>
                <T value={row.approval_state} />
              </td>
              <td>
                <T value={row.reason} />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      <Status error={history.error} loading={history.loading} />
      <LoadMore more={history.more} />
    </section>
  );
}
