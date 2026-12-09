import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';
import { api } from '../api/client';
import { ApiTable, LoadError, Loading, PageHeader, Panel } from '../components/Panel';
import { useAuth } from '../auth/AuthContext';

export function RiskPage() {
  const { user } = useAuth();
  const queryClient = useQueryClient();
  const [severity, setSeverity] = useState('Critical');
  const [days, setDays] = useState(7);
  const query = useQuery({ queryKey: ['risk-page'], queryFn: async () => {
    const [priorities, forecast, policies] = await Promise.all([api.get<{ items: Array<Record<string, unknown>>; scoreModel: string }>('/risk/priorities?limit=500'), api.get<{ breached: Array<Record<string, unknown>>; atRiskNext7Days: Array<Record<string, unknown>>; forecastMethod: string }>('/risk/sla-forecast'), api.get<{ items: Array<Record<string, unknown>>; method: string }>('/risk/sla-policies')]);
    return { priorities, forecast, policies };
  } });
  const savePolicy = useMutation({ mutationFn: () => api.put('/risk/sla-policies/' + severity, { remediation_days: days }), onSuccess: () => queryClient.invalidateQueries({ queryKey: ['risk-page'] }) });
  return <>
    <PageHeader title="Risk & SLA" description="Risk scores expose their known evidence factors. SLA forecasts use recorded due dates or administrator-configured calendar-day policies." />
    {query.isPending ? <Loading /> : query.error ? <LoadError message={query.error.message} retry={() => void query.refetch()} /> : <>
      <div className="metric-grid"><div className="metric"><span>Breached due dates</span><strong>{query.data.forecast.breached.length}</strong></div><div className="metric"><span>Due in seven days</span><strong>{query.data.forecast.atRiskNext7Days.length}</strong></div></div>
      <Panel title="Prioritized findings"><ApiTable rows={query.data.priorities.items} columns={[{ key: 'priority', label: 'Priority' }, { key: 'id', label: 'Finding' }, { key: 'title', label: 'Title' }, { key: 'severity', label: 'Severity' }, { key: 'riskScore', label: 'Risk score' }, { key: 'riskExplanation', label: 'Score explanation' }, { key: 'kev', label: 'CISA KEV' }, { key: 'epss', label: 'EPSS score (unknown stays blank)' }, { key: 'threatIntelSource', label: 'Threat source' }, { key: 'asset_id', label: 'Asset' }, { key: 'classification', label: 'Exposure' }, { key: 'due_at', label: 'Due date' }]} /><small>{query.data.priorities.scoreModel}</small></Panel>
      <Panel title="SLA policy"><ApiTable rows={query.data.policies.items} columns={[{ key: 'severity', label: 'Severity' }, { key: 'remediation_days', label: 'Calendar days' }, { key: 'updated_at', label: 'Updated' }]} /><small>{query.data.policies.method}</small>{(user?.role === 'admin' || user?.role === 'security_admin') && <form className="form-grid" onSubmit={(e) => { e.preventDefault(); savePolicy.mutate(); }}><label>Severity<select value={severity} onChange={(e) => setSeverity(e.target.value)}>{['Critical', 'High', 'Medium', 'Low', 'Informational'].map((s) => <option key={s}>{s}</option>)}</select></label><label>Remediation calendar days<input type="number" min="1" max="3650" value={days} onChange={(e) => setDays(Number(e.target.value))} /></label><button className="primary" disabled={savePolicy.isPending}>{savePolicy.isPending ? 'Saving…' : 'Save SLA policy'}</button>{savePolicy.error && <div className="notice error">{savePolicy.error.message}</div>}</form>}</Panel>
      <Panel title="SLA forecast"><h3>Breached</h3><ApiTable rows={query.data.forecast.breached} columns={[{ key: 'findingId', label: 'Finding' }, { key: 'title', label: 'Title' }, { key: 'assetId', label: 'Asset' }, { key: 'dueSource', label: 'Due source' }, { key: 'daysRemaining', label: 'Days overdue' }]} /><h3>Due in next seven days</h3><ApiTable rows={query.data.forecast.atRiskNext7Days} columns={[{ key: 'findingId', label: 'Finding' }, { key: 'title', label: 'Title' }, { key: 'assetId', label: 'Asset' }, { key: 'dueSource', label: 'Due source' }, { key: 'daysRemaining', label: 'Days remaining' }]} /><small>{query.data.forecast.forecastMethod}</small></Panel>
    </>}
  </>;
}
