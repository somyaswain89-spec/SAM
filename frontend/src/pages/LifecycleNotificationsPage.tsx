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
      {notifications.isPending ? <Loading /> : notifications.error ? <LoadError message={noti