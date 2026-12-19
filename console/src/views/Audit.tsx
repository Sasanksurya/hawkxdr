import type { AuditStatus } from "../api";
import { Heading, Status } from "../parts";
import { Fields, T } from "../safeText";
import type { Session } from "../session";
import { useLoad } from "../useLoad";

export function Audit({ session }: { session: Session }) {
  const { data, error, loading, reload } = useLoad<AuditStatus>(session, "audit/status");
  return (
    <section>
      <Heading title="Audit chain" onReload={reload} />
      <Status error={error} loading={loading} />
      {data !== null && (
        <>
          <p className="warning">
            <strong>
              <T value={data.notice} />
            </strong>
          </p>
          <p className="note">
            A rewritten chain or a cut tail passes this check. Run{" "}
            <code>hawkxdr-admin audit-verify --anchors</code> for an audit.
          </p>
          {!data.checked ? (
            <p className="error">
              Not checked: the chain has more than {data.max_records} records.
            </p>
          ) : (
            <>
              <p className={data.ok === true ? "" : "error"}>
                {data.ok === true ? "No break found." : "The chain is broken."}
              </p>
              <Fields
                value={{
                  records: data.records,
                  "chain length": data.chain_length,
                  "head position": data.head_seq,
                  "head hash": data.head_hash,
                  "first break": data.first_break,
                  findings: data.findings,
                  "more findings": data.more_findings,
                  "checked at": data.checked_at,
                }}
              />
            </>
          )}
        </>
      )}
    </section>
  );
}
