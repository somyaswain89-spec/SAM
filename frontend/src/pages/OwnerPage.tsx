import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { api } from '../api/client';
import { ApiTable, LoadError, Loading, Metric, PageHeader, Panel } from '../components/Panel';

type OwnerAsset = { id: string; name: string; kind: string; classification: string; criticality: string; compliance: number | null; status: string };
type OwnerDashboard = { assignedAssetCount: number; openFindingCount: number; criticalFindingCount: number; findingsBySeverity: Record<string, number>; overdueFindingCount: number; upcomingSlaCount: number; internetFacingAssetCount: number; averageRecordedCompliance: number | null; assets: OwnerAsset[]; assetPreviewLimit: number; readOnly: boolean };
type OwnerAssetPage = { items: OwnerAsset[]; total: number; limit: number; offset: number; readOnly: boolean };
type OwnerNotifications = { items: Array<{ id: string; asset_id: string; asset_name: string; event_action: string; source_system: string; reason: string; status: string; attempt_count: number; last_error: string | null; sent_at: string | null; created_at: string }> };

export function OwnerPage() {
  const [selected, setSelected] = useState('');
  const [offset, setOffset] = useState(0);
  const [search, setSearch] = useState('');
  const [entity, setEntity] = useState('');
  const dashboard = useQuery({ queryKey: ['owner-dashboard'], queryFn: () => api.get<OwnerDashboard>('/owner/dashboard') });
  const assets = useQuery({ queryKey: ['owner-assets', search, entity, offset], queryFn: () => api.get<OwnerAssetPage>(`/owner/assets?limit=25&offset=${offset}&q=${encodeURIComponent(search)}${entity ? `&entity=${entity}` : ''}`) });
  const history = useQuery({ queryKey: ['owner-lifecycle', selected], queryFn: () => api.get<{ items: Array<Record<string, unknown>> }>(`/owner/assets/${encodeURIComponent(selected)}/lifecycle`), enabled: !!selected });
  const findings = useQuery({ queryKey: ['owner-findings', selected], queryFn: () => api.get<{ items: Array<Record<string, unknown>> }>(`/owner/assets/${encodeURIComponent(selected)}/findings`), enabled: !!selected });
  const notifications = useQuery({ queryKey: ['owner-notifications'], queryFn: () => api.get<OwnerNotifications>('/owner/notifications') });
  return <>
    <PageHeader title="My application assets" description="Assigned assets, findings and lifecycle history. This portal is read-only." />
    {dashboard.isPending ? <Loading /> : dashboard.error ? <LoadError message={dashboard.error.message} retry={() => void dashboard.refetch()} /> : <>
      <div className="metric-grid"><Metric label="Assigned assets" value={dashboard.data.assignedAssetCount} /><Metric label="Open findings" value={dashboard.data.openFindingCount} /><Metric label="Critical findings" value={dashboard.data.criticalFindingCount} /><Metric label="Overdue findings" value={dashboard.data.overdueFindingCount} /><Metric label="SLA due in 7 days" value={dashboard.data.upcomingSlaCount} /><Metric label="Internet facing" value={dashboard.data.internetFacingAssetCount} /><Metric label="Recorded compliance" value={dashboard.data.averageRecordedCompliance === null ? 'Unknown' : `${dashboard.data.averageRecordedCompliance}%`} /></div>
      <Panel title={`Assigned inventory · ${dashboard.data.assignedAssetCount} assets`}>
        <div className="filters"><input aria-label="Search assigned assets" placeholder="Search name, ID, or owner" value={search} onChange={(e) => { setSearch(e.target.value); setOffset(0); }} /><select aria-label="Filter asset type" value={entity} onChange={(e) => { setEntity(e.target.value); setOffset(0); }}><option value="">All types</option><option value="Website">Websites</option><option value="Server">Servers</option></select></div>
        {assets.isPending ? <Loading /> : assets.error ? <LoadError message={assets.error.message} retry={() => void assets.refetch()} /> : <><ApiTable rows={assets.data.items} columns={[{ key: 'name', label: 'Asset' }, { key: 'kind', label: 'Type' }, { key: 'classification', label: 'Exposure' }, { key: 'criticality', label: 'Criticality' }, { key: 'compliance', label: 'Compliance %' }, { key: 'status', label: 'Status' }]} /><div className="actions"><button className="secondary" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - assets.data.limit))}>Previous</button><span>Showing {assets.data.total ? offset + 1 : 0}–{Math.min(offset + assets.data.limit, assets.data.total)} of {assets.data.total}</span><button className="secondary" disabled={offset + assets.data.limit >= assets.data.total} onClick={() => setOffset(offset + assets.data.limit)}>Next</button></div>
        <label>View asset history<select aria-label="Select assigned asset" value={selected} onChange={(e) => setSelected(e.target.value)}><option value="">Select asset</option>{assets.data.items.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}</select></label></>}
      </Panel>
      <Panel title="Lifecycle notification delivery">{notifications.isPending ? <Loading /> : notifications.error ? <LoadError message={notifications.error.message} retry={() => void notifications.refetch()} /> : <ApiTable rows={notifications.data.items} columns={[{ key: 'asset_name', label: 'Assigned asset' }, { key: 'event_action', label: 'Lifecycle event' }, { key: 'source_system', label: 'Source' }, { key: 'reason', label: 'Reason' }, { key: 'status', label: 'Delivery status' }, { key: 'attempt_count', label: 'Attempts' }, { key: 'last_error', label: 'Last error' }, { key: 'sent_at', label: 'Delivered at' }, { key: 'created_at', label: 'Created at' }]} />}</Panel>
      {selected && <div className="stack"><Panel title="Finding details">{findings.isPending ? <Loading /> : findings.error ? <LoadError message={findings.error.message} retry={() => void findings.refetch()} /> : <ApiTable rows={findings.data.items} columns={[{ key: 'priority', label: 'Priority' }, { key: 'title', label: 'Finding' }, { key: 'severity', label: 'Severity' }, { key: 'riskScore', label: 'Risk score' }, { key: 'riskExplanation', label: 'Risk explanation' }, { key: 'state', label: 'State' }, { key: 'due_at', label: 'SLA due' }, { key: 'cves', label: 'CVEs' }, { key: 'epss', label: 'EPSS' }, { key: 'kev', label: 'CISA KEV' }]} />}</Panel><Panel title="Lifecycle history">{history.isPending ? <Loading /> : history.error ? <LoadError message={history.error.message} retry={() => void history.refetch()} /> : <ApiTable rows={history.data.items} columns={[{ key: 'action', label: 'Action' }, { key: 'previous_status', label: 'Previous status' }, { key: 'new_status', label: 'New status' }, { key: 'reason', label: 'Reason' }, { key: 'created_at', label: 'Recorded at' }]} />}</Panel></div>}
    </>}
  </>;
}
