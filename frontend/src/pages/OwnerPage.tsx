import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { api } from '../api/client';
import { ApiTable, LoadError, Loading, Metric, PageHeader, Panel } from '../components/Panel';

type OwnerAsset = { id: string; name: string; kind: string; classification: string; criticality: string; compliance: number | null; status: string };
type OwnerDashboard = { assignedAssetCount: number; openFindingCount: number; criticalFindingCount: number; assets: OwnerAsset[]; readOnly: boolean };
type OwnerNotifications = { items: Array<{ id: string; asset_id: string; recipient: string | null; status: string; attempt_count: number; last_error: string | null; sent_at: string | null; created_at: string }> };

export function OwnerPage() {
  const [selected, setSelected] = useState('');
  const dashboard = useQuery({ queryKey: ['owner-dashboard'], queryFn: () => api.get<OwnerDashboard>('/owner/dashboard') });
  const history = useQuery({ queryKey: ['owner-lifecycle', selected], queryFn: () => api.get<{ items: Array<Record<string, unknown>> }>(`/owner/assets/${encodeURIComponent(selected)}/lifecycle`), enabled: !!selected });
  const findings = useQuery({ queryKey: ['owner-findings', selected], queryFn: () => api.get<{ items: Array<Record<string, unknown>> }>(`/owner/assets/${encodeURIComponent(selected)}/findings`), enabled: !!selected });
  const notifications = useQuery({ queryKey: ['owner-notifications'], queryFn: () => api.get<OwnerNotifications>('/owner/notifications') });
  return <>
    <PageHeader title="My application assets" description="Assigned assets, findings and lifecycle history. This portal is read-only." />
    {dashboard.isPending ? <Loading /> : dashboard.error ? <LoadError message={dashboard.error.message} retry={() => void dashboard.refetch()} /> : <>
      <div className="metric-grid"><Metric label="Assigned assets" value={dashboard.data.assignedAssetCount} /><Metric label="Open findings" value={dashboard.data.openFindingCount} /><Metric label="Critical findings" value={dashboard.data.criticalFindingCount} /></div>
      <Panel title="Assigned inventory"><ApiTable rows={dashboard.data.assets} columns={[{ key: 'name', label: 'Asset' }, { key: 'kind', label: 'Type' }, { key: 'classification', label: 'Exposure' }, { key: 'criticality', label: 'Criticality' }, { key: 'compliance', label: 'Compliance %' }, { key: 'status', label: 'Status' }]} />
        <div className="filters"><label>View asset history<select aria-label="Select assigned asset" value={selected} onChange={(e) => setSelected(e.target.value)}><option value="">Select asset</option>{dashboard.data.assets.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}</select></label></div>
      </Panel>
      <Panel title="Lifecycle notification delivery">{notifications.isPending ? <Loading /> : notifications.error ? <LoadError message={notifications.error.message} retry={() => void notifications.refetch()} /> : <ApiTable rows={notifications.data.items} columns={[{ key: 'asset_id', label: 'Asset' }, { key: 'status', label: 'Delivery status' }, { key: 'attempt_count', label: 'Attempts' }, { key: 'last_error', label: 'Last error' }, { key: 'sent_at', label: 'Delivered at' }, { key: 'created_at', label: 'Created at' }]} />}</Panel>
      {selected && <div className="stack"><Panel title="Finding details">{findings.isPending ? <Loading /> : findings.error ? <LoadError message={findings.error.message} retry={() => void findings.refetch()} /> : <ApiTable rows={findings.data.items} columns={[{ key: 'title', label: 'Finding' }, { key: 'severity', label: 'Severity' }, { key: 'state', label: 'State' }, { key: 'due_at', label: 'Due date' }, { key: 'cve', label: 'CVE' }]} />}</Panel><Panel title="Lifecycle history">{history.isPending ? <Loading /> : history.error ? <LoadError message={history.error.message} retry={() => void history.refetch()} /> : <ApiTable rows={history.data.items} columns={[{ key: 'action', label: 'Action' }, { key: 'previous_status', label: 'Previous status' }, { key: 'new_status', label: 'New status' }, { key: 'reason', label: 'Reason' }, { key: 'created_at', label: 'Recorded at' }]} />}</Panel></div>}
    </>}
  </>;
}
