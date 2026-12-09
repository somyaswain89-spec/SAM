import { Fragment, useMemo, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api, type Page } from '../api/client';
import { LoadError, Loading, Metric, PageHeader, Panel } from '../components/Panel';
import { useAuth } from '../auth/AuthContext';

type Attempt = {
  id: string;
  attempt_number: number;
  status: string;
  attempted_at: string;
  completed_at: string | null;
  error: string | null;
  provider_reference: string | null;
};

type Notification = {
  id: string;
  event_id: string;
  asset_id: string;
  asset_name: string;
  asset_kind: string;
  asset_owner: string;
  business_service: string | null;
  event_action: string;
  actor_id: number | null;
  actor_email: string | null;
  previous_status: string;
  new_status: string;
  reason: string;
  idempotency_key: string;
  source_system: string;
  correlation_id: string | null;
  recipient: string | null;
  status: string;
  attempt_count: number;
  last_attempt_at: string | null;
  next_retry_at: string | null;
  last_error: string | null;
  provider_reference: string | null;
  cmdb_sync_event_id: string | null;
  cmdb_provider: string | null;
  cmdb_sync_status: string | null;
  cmdb_external_reference: string | null;
  cmdb_last_error: string | null;
  sent_at: string | null;
  acknowledged_by: number | null;
  acknowledged_at: string | null;
  created_at: string;
  attempts: Attempt[];
};

const canManage = (role?: string) => role === 'admin' || role === 'security_admin';
const dateLabel = (value: string | null) => value ? new Date(value).toLocaleString() : '—';
const deliveryLabel: Record<string, string> = {
  queued: 'Delivery pending', running: 'Delivery in progress', sent: 'Delivered',
  retry_scheduled: 'Retry scheduled', awaiting_configuration: 'Awaiting configuration',
  failed: 'Failed', dead_letter: 'Permanent failure', no_recipient: 'No recipient',
};
const cmdbLabel: Record<string, string> = {
  queued: 'Pending synchronization', running: 'Synchronization in progress',
  succeeded: 'Synchronized', awaiting_configuration: 'Awaiting configuration',
  retry_scheduled: 'Retrying synchronization', failed: 'Synchronization failed',
  dead_letter: 'Synchronization stopped', conflict: 'Reconciliation required',
};

export function LifecycleNotificationsPage() {
  const { user } = useAuth();
  const queryClient = useQueryClient();
  const [q, setQ] = useState('');
  const [status, setStatus] = useState('');
  const [cmdbStatus, setCmdbStatus] = useState('');
  const [action, setAction] = useState('');
  const [source, setSource] = useState('');
  const [since, setSince] = useState('');
  const [until, setUntil] = useState('');
  const [offset, setOffset] = useState(0);
  const [expanded, setExpanded] = useState('');
  const params = useMemo(() => {
    const search = new URLSearchParams({ limit: '25', offset: String(offset) });
    if (q.trim()) search.set('q', q.trim());
    if (status) search.set('status', status);
    if (cmdbStatus) search.set('cmdb_status', cmdbStatus);
    if (action) search.set('action', action);
    if (source) search.set('source_system', source);
    if (since) search.set('since', new Date(since).toISOString());
    if (until) search.set('until', new Date(until).toISOString());
    return search.toString();
  }, [q, status, cmdbStatus, action, source, since, until, offset]);
  const notifications = useQuery({
    queryKey: ['lifecycle-notifications', params],
    queryFn: () => api.get<Page<Notification>>(`/lifecycle-notifications?${params}`),
    refetchInterval: 10_000,
    enabled: !since || !until || new Date(since) <= new Date(until),
  });
  const acknowledge = useMutation({
    mutationFn: (id: string) => api.post(`/lifecycle-notifications/${encodeURIComponent(id)}/acknowledge`),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['lifecycle-notifications'] }),
  });
  const retry = useMutation({
    mutationFn: (id: string) => api.post(`/lifecycle-notifications/${encodeURIComponent(id)}/retry`),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['lifecycle-notifications'] }),
  });
  const rows = notifications.data?.items ?? [];
  const counts = rows.reduce<Record<string, number>>((result, item) => {
    result[item.status] = (result[item.status] ?? 0) + 1;
    return result;
  }, {});

  return <>
    <PageHeader
      title="Lifecycle notifications"
      description="Track SAM and CMDB asset lifecycle events, delivery state, provider attempts and acknowledgements. Updates refresh every 10 seconds."
      actions={<button className="secondary" disabled={notifications.isFetching} onClick={() => void notifications.refetch()}>{notifications.isFetching ? 'Refreshing…' : 'Refresh'}</button>}
    />
    <div className="metric-grid">
      <Metric label="Visible records" value={notifications.data?.total ?? '—'} />
      <Metric label="New, unacknowledged" value={rows.filter((item) => !item.acknowledged_at).length} />
      <Metric label="Delivered" value={counts.sent ?? 0} />
      <Metric label="Needs attention" value={(counts.failed ?? 0) + (counts.dead_letter ?? 0) + (counts.awaiting_configuration ?? 0)} />
      <Metric label="Queued or retrying" value={(counts.queued ?? 0) + (counts.retry_scheduled ?? 0) + (counts.running ?? 0)} />
    </div>
    <Panel title="Search and filters">
      <div className="filters">
        <input aria-label="Search lifecycle notifications" placeholder="Asset, recipient, source, reason" value={q} onChange={(event) => { setQ(event.target.value); setOffset(0); }} />
        <select aria-label="Delivery status" value={status} onChange={(event) => { setStatus(event.target.value); setOffset(0); }}><option value="">All delivery states</option><option value="queued">Queued</option><option value="running">Running</option><option value="sent">Delivered</option><option value="retry_scheduled">Retry scheduled</option><option value="awaiting_configuration">Awaiting configuration</option><option value="failed">Failed</option><option value="dead_letter">Dead letter</option><option value="no_recipient">No recipient</option></select>
        <select aria-label="CMDB synchronization status" value={cmdbStatus} onChange={(event) => { setCmdbStatus(event.target.value); setOffset(0); }}><option value="">All CMDB states</option><option value="none">No correlated CMDB event</option><option value="awaiting_configuration">Awaiting configuration</option><option value="queued">Pending synchronization</option><option value="running">Synchronizing</option><option value="succeeded">Synchronized</option><option value="retry_scheduled">Retry scheduled</option><option value="failed">Failed</option><option value="dead_letter">Stopped</option><option value="conflict">Reconciliation required</option></select>
        <select aria-label="Lifecycle action" value={action} onChange={(event) => { setAction(event.target.value); setOffset(0); }}><option value="">All lifecycle actions</option><option value="create">Created in SAM</option><option value="created">Created in CMDB</option><option value="onboard">Onboarded</option><option value="decommission">Decommissioned</option></select>
        <select aria-label="Event source" value={source} onChange={(event) => { setSource(event.target.value); setOffset(0); }}><option value="">All event sources</option><option value="SAM">SAM</option><option value="CMDB">CMDB</option></select>
        <label>From<input type="datetime-local" value={since} onChange={(event) => { setSince(event.target.value); setOffset(0); }} /></label>
        <label>To<input type="datetime-local" value={until} onChange={(event) => { setUntil(event.target.value); setOffset(0); }} /></label>
      </div>
      {since && until && new Date(since) > new Date(until) && <div className="notice error" role="alert">The start date must be before the end date.</div>}
      {notifications.isPending ? <Loading /> : notifications.error ? <LoadError message={notifications.error.message} retry={() => void notifications.refetch()} /> : rows.length === 0 ? <div className="empty">No lifecycle notifications match these filters.</div> : <div className="table-scroll"><table><thead><tr><th>Asset and event</th><th>Source</th><th>Recipient</th><th>Delivery state</th><th>CMDB synchronization</th><th>Attempts</th><th>Last attempt / retry</th><th>Acknowledged</th><th>Actions</th></tr></thead><tbody>{rows.map((item) => <Fragment key={item.id}>
        <tr key={item.id}>
          <td><button className="link-button" aria-expanded={expanded === item.id} onClick={() => setExpanded(expanded === item.id ? '' : item.id)}>{item.asset_name} ({item.asset_id}) · {item.event_action}</button><small>{item.asset_kind} · {item.asset_owner}{item.business_service ? ` · ${item.business_service}` : ''}</small><small>{item.previous_status} → {item.new_status}</small></td>
          <td>{item.source_system}</td><td>{item.recipient ?? 'No recipient'}</td>
          <td><span className={`pill ${item.status === 'sent' ? 'success' : ['failed', 'dead_letter'].includes(item.status) ? 'danger' : ''}`}>{deliveryLabel[item.status] ?? item.status.replaceAll('_', ' ')}</span>{item.last_error && <small>{item.last_error}</small>}</td>
          <td>{item.cmdb_sync_status ? <><span className={`pill ${item.cmdb_sync_status === 'succeeded' ? 'success' : ['failed', 'dead_letter', 'conflict'].includes(item.cmdb_sync_status) ? 'danger' : ''}`}>{cmdbLabel[item.cmdb_sync_status] ?? item.cmdb_sync_status.replaceAll('_', ' ')}</span><small>{item.cmdb_provider}</small>{item.cmdb_last_error && <small>{item.cmdb_last_error}</small>}</> : 'No correlated CMDB event'}</td>
          <td>{item.attempt_count}</td><td>{dateLabel(item.last_attempt_at)}{item.next_retry_at && <small>Next retry: {dateLabel(item.next_retry_at)}</small>}{item.sent_at && <small>Delivered: {dateLabel(item.sent_at)}</small>}</td>
          <td>{item.acknowledged_at ? `By user ${item.acknowledged_by} · ${dateLabel(item.acknowledged_at)}` : 'Not acknowledged'}</td>
          <td>{canManage(user?.role) && <div className="actions">{!item.acknowledged_at && <button className="secondary" disabled={acknowledge.isPending} onClick={() => acknowledge.mutate(item.id)}>Acknowledge</button>}{['awaiting_configuration', 'retry_scheduled', 'failed', 'dead_letter'].includes(item.status) && <button className="secondary" disabled={retry.isPending} onClick={() => retry.mutate(item.id)}>Retry delivery</button>}</div>}</td>
        </tr>
        {expanded === item.id && <tr><td colSpan={9}><div className="stack"><p><strong>Reason:</strong> {item.reason}</p><p><strong>Initiator:</strong> {item.actor_email ?? (item.source_system === 'CMDB' ? 'CMDB provider' : 'System')} · <strong>Actor ID:</strong> {item.actor_id ?? '—'}</p><p><strong>Correlation ID:</strong> {item.correlation_id ?? '—'} · <strong>Idempotency key:</strong> {item.idempotency_key}</p><p><strong>Created:</strong> {dateLabel(item.created_at)} · <strong>Provider reference:</strong> {item.provider_reference ?? 'Not supplied by SMTP'}</p><p><strong>CMDB sync event:</strong> {item.cmdb_sync_event_id ?? '—'} · <strong>External record:</strong> {item.cmdb_external_reference ?? '—'}</p><strong>Delivery attempt history</strong>{item.attempts.length ? <div className="table-scroll"><table><thead><tr><th>Attempt</th><th>State</th><th>Started</th><th>Finished</th><th>Error</th><th>Provider reference</th></tr></thead><tbody>{item.attempts.map((attempt) => <tr key={attempt.id}><td>{attempt.attempt_number}</td><td>{attempt.status}</td><td>{dateLabel(attempt.attempted_at)}</td><td>{dateLabel(attempt.completed_at)}</td><td>{attempt.error ?? '—'}</td><td>{attempt.provider_reference ?? '—'}</td></tr>)}</tbody></table></div> : <span>No provider delivery attempt has been recorded.</span>}</div></td></tr>}
      </Fragment>)}</tbody></table></div>}
      {(acknowledge.error || retry.error) && <div className="notice error" role="alert">{acknowledge.error?.message ?? retry.error?.message}</div>}
      <div className="pagination"><button className="secondary" disabled={!offset} onClick={() => setOffset(Math.max(0, offset - 25))}>Previous</button><span>{notifications.data?.total ? offset + 1 : 0}–{Math.min(offset + 25, notifications.data?.total ?? 0)} of {notifications.data?.total ?? 0}</span><button className="secondary" disabled={!notifications.data || offset + 25 >= notifications.data.total} onClick={() => setOffset(offset + 25)}>Next</button></div>
    </Panel>
  </>;
}
