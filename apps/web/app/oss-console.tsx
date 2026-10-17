'use client';

import { useCallback, useEffect, useState } from 'react';

type Session = { tenant_id: string; principal_id: string; roles: string[] };
type Action = { actionId: string; version?: number; decision?: string; execution?: string; reconciliation?: string; receiptStatus?: string; observedAt?: string };
type Policy = { id: string; version?: number; stage: string; bundle_digest?: string };
type Evidence = { receiptId: string; actionId: string; status: string; appendedAt?: string };

async function getJson<T>(path: string): Promise<T> {
  const response = await fetch(path, { credentials: 'include', cache: 'no-store', headers: { accept: 'application/json' } });
  if (!response.ok) throw new Error(response.status === 401 ? 'SIGN_IN_REQUIRED' : `REQUEST_FAILED_${response.status}`);
  return await response.json() as T;
}

export function OpenSourceConsole() {
  const [session, setSession] = useState<Session | null>(null);
  const [actions, setActions] = useState<Action[]>([]);
  const [policies, setPolicies] = useState<Policy[]>([]);
  const [approvals, setApprovals] = useState<unknown[]>([]);
  const [evidence, setEvidence] = useState<Evidence[]>([]);
  const [message, setMessage] = useState('Loading local authority records…');
  const [busy, setBusy] = useState(false);

  const refresh = useCallback(async () => {
    setBusy(true);
    try {
      const current = await getJson<Session>('/v1/session');
      const [actionRows, policyRows, approvalRows, evidenceRows] = await Promise.all([
        getJson<Action[]>('/v1/actions'), getJson<Policy[]>('/v1/policies'),
        getJson<unknown[]>('/v1/approvals'), getJson<{ records?: Evidence[] }>('/v1/evidence/history'),
      ]);
      setSession(current);
      setActions(actionRows);
      setPolicies(policyRows);
      setApprovals(approvalRows);
      setEvidence(evidenceRows.records ?? []);
      setMessage('Records are current as of this refresh.');
    } catch (error) {
      setSession(null);
      setActions([]); setPolicies([]); setApprovals([]); setEvidence([]);
      setMessage(error instanceof Error && error.message === 'SIGN_IN_REQUIRED' ? 'Sign in with the local identity provider to view this installation.' : 'The local control API is unavailable. Start the Compose services and refresh.');
    } finally { setBusy(false); }
  }, []);

  useEffect(() => { void refresh(); }, [refresh]);

  return <main className="oss-console-page"><header className="oss-console-top"><a className="oss-brand" href="/" aria-label="Veraxiv home"><svg viewBox="0 0 32 32" className="oss-mark" aria-hidden="true"><path d="M3 5h8l5 15 5-15h8L16 29Z" fill="currentColor"/><path d="m13 5 3 9 3-9Z" fill="#e64c38"/></svg><span>veraxiv</span></a><nav><a href="/">Overview</a><a href="/docs">Documentation</a></nav></header>
    <section className="oss-console-heading"><div><p className="oss-kicker"><span/>SELF-HOSTED INSTALLATION</p><h1>Authority<br/><em>in view.</em></h1><p>Inspect current policies, agent actions, approvals, and evidence from your local Veraxiv installation.</p></div><div className="oss-console-actions">{!session&&<a className="oss-button" href="/auth/oidc/start">Sign in <span aria-hidden="true">↗</span></a>}<button className="oss-button subtle" type="button" disabled={busy} onClick={()=>void refresh()}>{busy?'Refreshing…':'Refresh records'}</button></div></section>
    <div className="oss-console-status" role="status">{message}{session&&<span className="oss-session">{session.principal_id} · {session.roles.join(', ')}</span>}</div>
    {session&&<>
      <section className="oss-metrics" aria-label="Local records summary"><article><span>POLICIES</span><b>{policies.length}</b></article><article><span>ACTIONS</span><b>{actions.length}</b></article><article><span>APPROVALS</span><b>{approvals.length}</b></article><article><span>EVIDENCE</span><b>{evidence.length}</b></article></section>
      <section className="oss-records"><div className="oss-record-heading"><div><p className="oss-kicker">RECENT PROPOSALS</p><h2>Action records</h2></div><span>Source state · local API</span></div><div className="oss-table-wrap"><table><thead><tr><th>Action</th><th>Decision</th><th>Execution</th><th>Reconciliation</th><th>Receipt</th></tr></thead><tbody>{actions.slice(0,20).map((action)=><tr key={action.actionId}><td><code>{action.actionId}</code></td><td>{action.decision??'—'}</td><td>{action.execution??'—'}</td><td>{action.reconciliation??'—'}</td><td>{action.receiptStatus??'—'}</td></tr>)}{actions.length===0&&<tr><td colSpan={5}>No action records are available yet.</td></tr>}</tbody></table></div></section>
      <section className="oss-console-lower"><div><p className="oss-kicker">POLICY BUNDLES</p><h2>Current lifecycle</h2>{policies.map(policy=><p className="oss-row" key={policy.id}><code>{policy.id}</code><span>{policy.stage}{policy.version?` · v${policy.version}`:''}</span></p>)}{policies.length===0&&<p>No policy bundles are recorded.</p>}</div><div><p className="oss-kicker">SIGNED EVIDENCE</p><h2>Receipt history</h2>{evidence.slice(0,10).map(item=><p className="oss-row" key={item.receiptId}><code>{item.receiptId}</code><span>{item.status}</span></p>)}{evidence.length===0&&<p>No evidence records are available yet.</p>}</div></section>
    </>}
    <footer className="oss-console-footer"><span>Tenant and roles are derived by the authenticated server session.</span><a href="/docs#security">Security model</a></footer>
  </main>;
}
