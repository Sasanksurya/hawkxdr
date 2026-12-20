import type { ExecutionDetail, ExecutionRow } from "../api";
import { Heading, LoadMore, Open, Status, type View } from "../parts";
import { Fields, T } from "../safeText";
import type { Session } from "../session";
import { useLoad, usePages } from "../useLoad";

export function Executions({ session, go }: { session: Session; go: (view: View) => void }) {
  const list = usePages<ExecutionRow>(session, "executions", "");
  return (
    <section>
      <Heading title="Executions" onReload={list.reload} />
      <table>
        <thead>
          <tr>
            <th>When</th>
            <th>Action</th>
            <th>Outcome</th>
            <th>Verify</th>
            <th>Alert</th>
          </tr>
        </thead>
        <tbody>
          {list.rows.map((row) => (
            <tr key={row.execution_id}>
              <td>
                <T value={row.executed_at} />
              </td>
              <td>
                <Open
                  label={row.action}
                  onClick={() => {
                    go({ name: "execution", approvalId: row.approval_id });
                  }}
                />
              </td>
              <td>
                <T value={row.outcome} />
              </td>
              <td className={row.verify_state === "verify_failed" ? "error" : ""}>
                <T value={row.verify_state} />
              </td>
              <td>
                <T value={row.alert_state} />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      <Status error={list.error} loading={list.loading} />
      {!list.loading && list.error === null && list.rows.length === 0 && <p>No executions.</p>}
      <LoadMore more={list.more} />
    </section>
  );
}

export function ExecutionPage({ session, approvalId }: { session: Session; approvalId: string }) {
  const { data, error, loading, reload } = useLoad<ExecutionDetail>(
    session,
    `approvals/${encodeURIComponent(approvalId)}/execution`,
  );
  return (
    <section>
      <Heading title="Execution" onReload={reload} />
      <Status error={error} loading={loading} />
      {data !== null && (
        <>
          <Fields
            value={{
              action: data.action,
              target: data.target,
              outcome: data.outcome,
              result: data.result,
              "would change": data.will_change,
              "executed by": data.executed_by,
              "executed at": data.executed_at,
            }}
          />
          <h3>Verification</h3>
          <Fields value={{ ...data.verify }} />
          <h3>Alert</h3>
          <Fields value={{ ...data.alert }} />
        </>
      )}
    </section>
  );
}
