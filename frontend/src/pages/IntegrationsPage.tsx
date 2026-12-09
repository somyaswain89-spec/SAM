import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useAuth } from '../auth/AuthContext';
import { api } from '../api/client';
import { ApiTable, LoadError, Loading, PageHeader, Panel } from '../components/Panel';

type Connector = { id: 'qualys' | 'servicenow' | 'threat_intel'; name: string; status: string; configured: boolean; tables?: string[]; capabilities: string[] };
type SyncRun = { id: string; source: string; status: string; started_at: string; finished_at?: string | null; records_read: number; records_written: number; error?: string | null };
type StatusResponse = { connectors: Connector[]; recentRuns: SyncRun[]; note: string; ticketWriteConfigured: boolean; aiAnalystConfigured: boolean };
type CMDBEvent = { id: string; direction: string; event_type: string; asset_id: string | null; status: string; attempt_count: number; max_attempts: number; last_error: string | null; created_at: string; next_attempt_at: string | null };
type CMDBReconciliation = { id: string; asset_id: string; status: string; conflicts: Record<string, unknown>; created_at: string };
type CMDBStatus = { provider: string; mode: 'live' | 'sandbox' | 'unconfigured'; inbound_enabled: boolean; outbound_enabled: boolean; counts: Record<string, number>; last_success_at: string | null; note: string };

export function IntegrationsPage() {
  const { user } = useAuth();
  const queryClient = useQueryClient();
  const status = useQuery({
    queryKey: ['integration-status'],
    queryFn: () => api.get<StatusResponse>('/integrations/status'),
    refetchInterval: (query) => query.state.data?.recentRuns.some((run) => ['queued', 'running'].includes(run.status)) ? 3000 : false,
  });
  const test = useMutation({
    mutationFn: (source: string) => api.post<{ ok: boolean; provider: string }>(`/integrations/${source}/test`),
  });
  const sync = useMutation({
    mutationFn: (source: string) => api.post<SyncRun>(`/integrations/${source}/sync`),
    onSuccess: async () => { await queryClient.invalidateQueries({ queryKey: ['integration-status'] }); },
  });
  const canManage = user?.role === 'admin' || user?.role === 'security_admin';
  const cmdbStatus = useQuery({ queryKey: ['cmdb-status'], queryFn: () => api.get<CMDBStatus>('/integrations/cmdb/status'), enabled: canManage, refetchInterval: 10000 });
  const cmdbEvents = useQuery({ queryKey: ['cmdb-events'], queryFn: () => api.get<{ items: CMDBEvent[]; total: number }>('/integrations/cmdb/events?limit=50'), enabled: canManage, refetchInterval: 10000 });
  const cmdbConflicts = useQuery({ queryKey: ['cmdb-conflicts'], queryFn: () => api.get<{ items: CMDBReconciliation[]; total: number }>('/integrations/cmdb/reconciliations?status=pending&limit=50'), enabled: canManage, refetchInterval: 10000 });
  const cmdbTest = useMutation({ mutationFn: () => api.post<{ ok: boolean; provider: string; sandbox: boolean }>('/integrations/cmdb/test') });
  const retryCMDB = useMutation({ mutationFn: (id: string) => api.post(`/integrations/cmdb/events/${encodeURIComponent(id)}/retry`), onSuccess: async () => { await Promise.all([queryClient.invalidateQueries({ queryKey: ['cmdb-events'] }), queryClient.invalidateQueries({ queryKey: ['cmdb-status'] })]); } });
  const resolveCMDB = useMutation({ mutationFn: ({ id, resolution }: { id: string; resolution: 'use_sam' | 'use_cmdb' }) => api.post(`/integrations/cmdb/reconciliations/${encodeURIComponent(id)}/resolve`, { resolution, note: `Resolved by ${user?.email ?? 'administrator'} in the CMDB console` }), onSuccess: async () => { await Promise.all([queryClient.invalidateQueries({ queryKey: ['cmdb-conflicts'] }), queryClient.invalidateQueries({ queryKey: ['cmdb-events'] })]); } });
  return <>
    <PageHeader title="Integrations" description="Validate provider access and synchronize scanner and CMDB records into SAM." actions={<button className="secondary" onClick={() => void status.refetch()} disabled={status.isFetching}>{status.isFetching ? 'Refreshing…' : 'Refresh status'}</button>} />
    {status.isPending ? <Loading /> : status.error ? <LoadError message={status.error.message} retry={() => void status.refetch()} /> : <>
      <div className="notice">{status.data.note}</div>
      {canManage && <Panel title="Bidirectional CMDB operations">
        {cmdbStatus.isPending ? <Loading /> : cmdbStatus.error ? <LoadError message={cmdbStatus.error.message} retry={() => void cmdbStatus.refetch()} /> : <>
          <div className="metric-grid"><div className="metric"><span>Provider mode</span><strong>{cmdbStatus.data.mode}</strong></div><div className="metric"><span>Provider</span><strong>{cmdbStatus.data.provider}</strong></div><div className="metric"><span>Inbound</span><strong>{cmdbStatus.data.inbound_enabled ? 'enabled' : 'disabled'}</strong></div><div className="metric"><span>Outbound</span><strong>{cmdbStatus.data.outbound_enabled ? 'enabled' : 'disabled'}</strong></div><div className="metric"><span>Last successful sync</span><strong>{cmdbStatus.data.last_success_at ?? 'none'}</strong></div></div>
          <p className="muted">{cmdbStatus.data.note}</p>
          <div className="actions"><button className="secondary" disabled={cmdbTest.isPending} onClick={() => cmdbTest.mutate()}>{cmdbTest.isPending ? 'Testing…' : 'Test CMDB connection'}</button><button className="secondary" onClick={() => void Promise.all([cmdbEvents.refetch(), cmdbConflicts.refetch(), cmdbStatus.refetch()])}>Refresh CMDB queue</button></div>
          {cmdbTest.data && <div className="notice success" role="status">Connection confirmed by {cmdbTest.data.provider}{cmdbTest.data.sandbox ? ' (sandbox)' : ''}.</div>}{cmdbTest.error && <div className="notice error" role="alert">{cmdbTest.error.message}</div>}
          {cmdbEvents.isPending ? <Loading /> : cmdbEvents.error ? <LoadError message={cmdbEvents.error.message} retry={() => void cmdbEvents.refetch()} /> : <><h3>Durable sync events · {cmdbEvents.data.total}</h3><div className="table-wrap"><table><thead><tr><th>Direction</th><th>Event</th><th>Asset</th><th>Status</th><th>Attempts</th><th>Next retry</th><th>Details</th><th>Action</th></tr></thead><tbody>{cmdbEvents.data.items.map((event) => <tr key={event.id}><td>{event.direction}</td><td>{event.event_type}</td><td>{event.asset_id ?? 'deleted asset'}</td><td>{event.status}</td><td>{event.attempt_count}/{event.max_attempts}</td><td>{event.next_attempt_at ?? '—'}</td><td>{event.last_error ?? '—'}</td><td>{['failed', 'dead_letter', 'awaiting_configuration'].includes(event.status) && <button className="secondary" disabled={retryCMDB.isPending} onClick={() => retryCMDB.mutate(event.id)}>Retry</button>}</td></tr>)}</tbody></table></div></>}
          {retryCMDB.error && <div className="notice error" role="alert">{retryCMDB.error.message}</div>}
          {cmdbConflicts.isPending ? <Loading /> : cmdbConflicts.error ? <LoadError message={cmdbConflicts.error.message} retry={() => void cmdbConflicts.refetch()} /> : <><h3>Inbound conflicts awaiting review · {cmdbConflicts.data.total}</h3>{cmdbConflicts.data.items.map((conflict) => <div className="panel" key={conflict.id}><strong>Asset {conflict.asset_id}</strong><pre>{JSON.stringify(conflict.conflicts, null, 2)}</pre><div className="actions"><button className="secondary" disabled={resolveCMDB.isPending} onClick={() => resolveCMDB.mutate({ id: conflict.id, resolution: 'use_sam' })}>Keep SAM values</button><button className="primary" disabled={resolveCMDB.isPending} onClick={() => resolveCMDB.mutate({ id: conflict.id, resolution: 'use_cmdb' })}>Apply CMDB values</button></div></div>)}</>}
          {resolveCMDB.error && <div className="notice error" role="alert">{resolveCMDB.error.message}</div>}
        </>}
      </Panel>}
      <Panel title="ServiceNow ticketing">
        <div className="metric-grid"><div className="metric"><span>Incident write access</span><strong>{status.data.ticketWriteConfigured ? 'enabled' : 'not configured'}</strong></div></div>
        <p className="muted">Ticket creation uses a separate, explicitly enabled ServiceNow writer account. SAM stores the external reference and idempotency state; it never claims success until ServiceNow confirms the incident.</p>
      </Panel>
      <Panel title="AI security analyst">
        <div className="metric-grid"><div className="metric"><span>Provider status</span><strong>{status.data.aiAnalystConfigured ? 'enabled' : 'not configured'}</strong></div></div>
        <p className="muted">AI answers require an API key, model, explicit enablement, and approval to send bounded SAM asset and vulnerability data to the configured provider. The provider key stays on the API server.</p>
      </Panel>
      <div className="stack">
        {status.data.connectors.map((connector) => <Panel key={connector.id} title={connector.name}>
          <div className="metric-grid">
            <div className="metric"><span>Configuration</span><strong>{connector.status}</strong></div>
            <div className="metric"><span>Available operations</span><strong>{connector.capabilities.filter((item) => item !== 'connection_test').join(', ')}</strong></div>
            {connector.tables && <div className="metric"><span>CMDB tables</span><strong>{connector.tables.join(', ')}</strong></div>}
          </div>
          {canManage && <div className="actions">
            <button className="secondary" disabled={!connector.configured || test.isPending} onClick={() => test.mutate(connector.id)}>{test.isPending && test.variables === connector.id ? 'Checking…' : 'Test connection'}</button>
            <button className="primary" disabled={!connector.configured || sync.isPending} onClick={() => sync.mutate(connector.id)}>{sync.isPending && sync.variables === connector.id ? 'Queueing…' : 'Start sync'}</button>
          </div>}
        </Panel>)}
      </div>
      {test.data && <div className="notice success" role="status">Connection confirmed by {test.data.provider}.</div>}
      {test.error && <div className="notice error" role="alert">{test.error.message}</div>}
      {sync.data && <div className="notice success" role="status">Sync request queued: {sync.data.id}.</div>}
      {sync.error && <div className="notice error" role="alert">{sync.error.message}</div>}
      <Panel title="Recent synchronization runs">
        <ApiTable rows={status.data.recentRuns} columns={[
          { key: 'source', label: 'Source' }, { key: 'status', label: 'Status' },
          { key: 'started_at', label: 'Started' }, { key: 'finished_at', label: 'Finished' },
          { key: 'records_read', label: 'Records read' }, { key: 'records_written', label: 'Records written' },
          { key: 'error', label: 'Error' },
        ]} />
      </Panel>
    </>}
  </>;
}
