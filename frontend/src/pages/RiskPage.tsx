import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';
import { api } from '../api/client';
import { useAuth } from '../auth/AuthContext';
import { ApiTable, LoadError, Loading, PageHeader, Panel } from '../components/Panel';

type Severity = 'Critical' | 'High' | 'Medium' | 'Low' | 'Informational';
type SlaPolicy = {
  severity: Severity;
  remediation_days: number;
  warning_days: number;
  escalation_days: number[];
  version: number;
  updated_at: string;
};
type RiskPolicy = {
  model_name: string;
  version: number;
  severity_weights: Record<Severity, number>;
  external_exposure_points: number;
  critical_asset_points: number;
  kev_points: number;
  epss_max_points: number;
  age_week_points: number;
  age_max_points: number;
  priority_p1_threshold: number;
  priority_p2_threshold: number;
  priority_p3_threshold: number;
  active: boolean;
  change_reason: string;
  created_at: string;
};
type SlaDraft = { remediationDays: number; warningDays: number; escalationDays: string; changeReason: string };
type RiskPolicyInput = Omit<RiskPolicy, 'model_name' | 'version' | 'active' | 'created_at'>;
const severities: Severity[] = ['Critical', 'High', 'Medium', 'Low', 'Informational'];
const canManage = (role?: string) => role === 'admin' || role === 'security_admin';

export function RiskPage() {
  const { user } = useAuth();
  const queryClient = useQueryClient();
  const [severity, setSeverity] = useState<Severity>('Critical');
  const [selectedFinding, setSelectedFinding] = useState('');
  const [policyDraft, setPolicyDraft] = useState<RiskPolicy | null>(null);
  const [slaDraft, setSlaDraft] = useState<SlaDraft | null>(null);

  const query = useQuery({
    queryKey: ['risk-page'],
    queryFn: async () => {
      const [priorities, forecast, policies, scorePolicy] = await Promise.all([
        api.post<{ items: Array<Record<string, unknown>>; scoreModel: string }>('/risk/assessments?limit=500', {}),
        api.get<{ breached: Array<Record<string, unknown>>; atRiskNext7Days: Array<Record<string, unknown>>; escalated: Array<Record<string, unknown>>; forecastMethod: string }>('/risk/sla-forecast'),
        api.get<{ items: SlaPolicy[]; method: string }>('/risk/sla-policies'),
        api.get<RiskPolicy>('/risk/scoring-policy'),
      ]);
      return { priorities, forecast, policies, scorePolicy };
    },
  });
  const selectedPolicy = query.data?.policies.items.find((item) => item.severity === severity);
  const draft = policyDraft ?? query.data?.scorePolicy ?? null;
  const activeSlaDraft = slaDraft ?? {
    remediationDays: selectedPolicy?.remediation_days ?? 7,
    warningDays: selectedPolicy?.warning_days ?? 7,
    escalationDays: selectedPolicy?.escalation_days.join(', ') ?? '7, 14',
    changeReason: 'Set remediation target for operational risk',
  };

  const slaHistory = useQuery({
    queryKey: ['sla-policy-history', severity],
    queryFn: () => api.get<{ items: Array<Record<string, unknown>> }>(`/risk/sla-policies/${severity}/history`),
  });
  const riskHistory = useQuery({
    queryKey: ['risk-score-history', selectedFinding],
    queryFn: () => api.get<{ items: Array<Record<string, unknown>> }>(`/risk/history/${encodeURIComponent(selectedFinding)}`),
    enabled: Boolean(selectedFinding),
  });
  const saveSla = useMutation({
    mutationFn: () => api.put(`/risk/sla-policies/${severity}`, {
      remediation_days: activeSlaDraft.remediationDays,
      warning_days: activeSlaDraft.warningDays,
      escalation_days: activeSlaDraft.escalationDays.split(',').map((value) => value.trim()).filter(Boolean).map(Number),
      change_reason: activeSlaDraft.changeReason,
    }),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['risk-page'] });
      void queryClient.invalidateQueries({ queryKey: ['sla-policy-history', severity] });
    },
  });
  const saveRiskPolicy = useMutation({
    mutationFn: () => {
      if (!draft) throw new Error('Risk scoring policy is not loaded');
      const input: RiskPolicyInput = {
        severity_weights: draft.severity_weights,
        external_exposure_points: draft.external_exposure_points,
        critical_asset_points: draft.critical_asset_points,
        kev_points: draft.kev_points,
        epss_max_points: draft.epss_max_points,
        age_week_points: draft.age_week_points,
        age_max_points: draft.age_max_points,
        priority_p1_threshold: draft.priority_p1_threshold,
        priority_p2_threshold: draft.priority_p2_threshold,
        priority_p3_threshold: draft.priority_p3_threshold,
        change_reason: draft.change_reason,
      };
      return api.put<RiskPolicy>('/risk/scoring-policy', input);
    },
    onSuccess: (saved) => {
      setPolicyDraft(saved);
      void queryClient.invalidateQueries({ queryKey: ['risk-page'] });
      void queryClient.invalidateQueries({ queryKey: ['risk-score-history'] });
    },
  });

  return <>
    <PageHeader title="Risk & SLA" description="Review evidence-based risk rankings, versioned scoring rules, fixed remediation dates, and SLA warning and escalation thresholds." />
    {query.isPending ? <Loading /> : query.error ? <LoadError message={query.error.message} retry={() => void query.refetch()} /> : <>
      <div className="metric-grid">
        <div className="metric"><span>Breached due dates</span><strong>{query.data.forecast.breached.length}</strong></div>
        <div className="metric"><span>Within warning window</span><strong>{query.data.forecast.atRiskNext7Days.length}</strong></div>
        <div className="metric"><span>Escalation thresholds reached</span><strong>{query.data.forecast.escalated.length}</strong></div>
      </div>

      <Panel title="Prioritized findings">
        <ApiTable rows={query.data.priorities.items} columns={[{ key: 'priority', label: 'Priority' }, { key: 'id', label: 'Finding' }, { key: 'title', label: 'Title' }, { key: 'severity', label: 'Severity' }, { key: 'riskScore', label: 'Risk score' }, { key: 'riskExplanation', label: 'Score explanation' }, { key: 'kev', label: 'CISA KEV' }, { key: 'epss', label: 'EPSS score (unknown stays blank)' }, { key: 'threatIntelSource', label: 'Threat source' }, { key: 'asset_id', label: 'Asset' }, { key: 'classification', label: 'Exposure' }, { key: 'due_at', label: 'Due date' }, { key: 'riskPolicyVersion', label: 'Scoring policy version' }]} />
        <small>{query.data.priorities.scoreModel}</small>
        <label>Finding assessment history<select value={selectedFinding} onChange={(event) => setSelectedFinding(event.target.value)}><option value="">Choose a finding</option>{query.data.priorities.items.map((item) => <option key={String(item.id)} value={String(item.id)}>{String(item.id)} · {String(item.title)}</option>)}</select></label>
        {selectedFinding && (riskHistory.isPending ? <Loading /> : riskHistory.error ? <LoadError message={riskHistory.error.message} retry={() => void riskHistory.refetch()} /> : <ApiTable rows={riskHistory.data.items} columns={[{ key: 'observed_at', label: 'Assessed at' }, { key: 'score', label: 'Score' }, { key: 'priority', label: 'Priority' }, { key: 'model_name', label: 'Model' }, { key: 'policy_version', label: 'Policy version' }, { key: 'factors', label: 'Recorded factors' }]} />)}
      </Panel>

      <Panel title="Versioned risk scoring policy">
        <p>Current version: <strong>{query.data.scorePolicy.model_name} v{query.data.scorePolicy.version}</strong>. Saving publishes a new version and records the change in the audit trail.</p>
        {draft && <form className="form-grid" onSubmit={(event) => { event.preventDefault(); saveRiskPolicy.mutate(); }}>
          <fieldset disabled={!canManage(user?.role)} className="form-grid">
          {severities.map((item) => <label key={item}>{item} severity weight<input type="number" min="0" max="100" value={draft.severity_weights[item]} onChange={(event) => setPolicyDraft({ ...draft, severity_weights: { ...draft.severity_weights, [item]: Number(event.target.value) } })} /></label>)}
          <label>External exposure points<input type="number" min="0" max="100" value={draft.external_exposure_points} onChange={(event) => setPolicyDraft({ ...draft, external_exposure_points: Number(event.target.value) })} /></label>
          <label>Critical asset points<input type="number" min="0" max="100" value={draft.critical_asset_points} onChange={(event) => setPolicyDraft({ ...draft, critical_asset_points: Number(event.target.value) })} /></label>
          <label>KEV points<input type="number" min="0" max="100" value={draft.kev_points} onChange={(event) => setPolicyDraft({ ...draft, kev_points: Number(event.target.value) })} /></label>
          <label>Maximum EPSS points<input type="number" min="0" max="100" value={draft.epss_max_points} onChange={(event) => setPolicyDraft({ ...draft, epss_max_points: Number(event.target.value) })} /></label>
          <label>Age points per week<input type="number" min="0" max="100" value={draft.age_week_points} onChange={(event) => setPolicyDraft({ ...draft, age_week_points: Number(event.target.value) })} /></label>
          <label>Maximum age points<input type="number" min="0" max="100" value={draft.age_max_points} onChange={(event) => setPolicyDraft({ ...draft, age_max_points: Number(event.target.value) })} /></label>
          <label>P1 threshold<input type="number" min="1" max="100" value={draft.priority_p1_threshold} onChange={(event) => setPolicyDraft({ ...draft, priority_p1_threshold: Number(event.target.value) })} /></label>
          <label>P2 threshold<input type="number" min="1" max="100" value={draft.priority_p2_threshold} onChange={(event) => setPolicyDraft({ ...draft, priority_p2_threshold: Number(event.target.value) })} /></label>
          <label>P3 threshold<input type="number" min="1" max="100" value={draft.priority_p3_threshold} onChange={(event) => setPolicyDraft({ ...draft, priority_p3_threshold: Number(event.target.value) })} /></label>
          <label>Change reason<input required minLength={5} maxLength={500} value={draft.change_reason} onChange={(event) => setPolicyDraft({ ...draft, change_reason: event.target.value })} /></label>
          </fieldset>
          {canManage(user?.role) && <button className="primary" disabled={saveRiskPolicy.isPending}>{saveRiskPolicy.isPending ? 'Publishing…' : 'Publish scoring policy version'}</button>}
          {saveRiskPolicy.error && <div className="notice error">{saveRiskPolicy.error.message}</div>}
        </form>}
      </Panel>

      <Panel title="Severity SLA policy">
        <ApiTable rows={query.data.policies.items} columns={[{ key: 'severity', label: 'Severity' }, { key: 'remediation_days', label: 'Remediation days' }, { key: 'warning_days', label: 'Warn before due (days)' }, { key: 'escalation_days', label: 'Escalate after overdue days' }, { key: 'version', label: 'Version' }, { key: 'updated_at', label: 'Updated' }]} />
        <small>{query.data.policies.method}</small>
        {canManage(user?.role) && <form className="form-grid" onSubmit={(event) => { event.preventDefault(); saveSla.mutate(); }}>
          <label>Severity<select value={severity} onChange={(event) => { setSeverity(event.target.value as Severity); setSlaDraft(null); }}>{severities.map((item) => <option key={item}>{item}</option>)}</select></label>
          <label>Remediation calendar days<input type="number" min="1" max="3650" value={activeSlaDraft.remediationDays} onChange={(event) => setSlaDraft({ ...activeSlaDraft, remediationDays: Number(event.target.value) })} /></label>
          <label>Warning days before due<input type="number" min="0" max="3650" value={activeSlaDraft.warningDays} onChange={(event) => setSlaDraft({ ...activeSlaDraft, warningDays: Number(event.target.value) })} /></label>
          <label>Escalation days after due<input value={activeSlaDraft.escalationDays} onChange={(event) => setSlaDraft({ ...activeSlaDraft, escalationDays: event.target.value })} /><small>Comma-separated ascending values, such as 7, 14.</small></label>
          <label>Change reason<input required minLength={5} maxLength={500} value={activeSlaDraft.changeReason} onChange={(event) => setSlaDraft({ ...activeSlaDraft, changeReason: event.target.value })} /></label>
          <button className="primary" disabled={saveSla.isPending}>{saveSla.isPending ? 'Saving…' : 'Publish SLA version'}</button>
          {saveSla.error && <div className="notice error">{saveSla.error.message}</div>}
        </form>}
      </Panel>

      <Panel title={`${severity} SLA policy history`}>
        {slaHistory.isPending ? <Loading /> : slaHistory.error ? <LoadError message={slaHistory.error.message} retry={() => void slaHistory.refetch()} /> : <ApiTable rows={slaHistory.data.items} columns={[{ key: 'version', label: 'Version' }, { key: 'remediation_days', label: 'Remediation days' }, { key: 'warning_days', label: 'Warning days' }, { key: 'escalation_days', label: 'Escalation days' }, { key: 'change_reason', label: 'Reason' }, { key: 'created_at', label: 'Changed at' }]} />}
      </Panel>

      <Panel title="SLA forecast">
        <h3>Breached</h3><ApiTable rows={query.data.forecast.breached} columns={[{ key: 'findingId', label: 'Finding' }, { key: 'title', label: 'Title' }, { key: 'assetId', label: 'Asset' }, { key: 'dueSource', label: 'Due source' }, { key: 'daysRemaining', label: 'Days overdue' }, { key: 'escalationTier', label: 'Escalation tier' }]} />
        <h3>Within warning window</h3><ApiTable rows={query.data.forecast.atRiskNext7Days} columns={[{ key: 'findingId', label: 'Finding' }, { key: 'title', label: 'Title' }, { key: 'assetId', label: 'Asset' }, { key: 'dueSource', label: 'Due source' }, { key: 'daysRemaining', label: 'Days remaining' }, { key: 'warningDays', label: 'Warning window' }]} />
        <small>{query.data.forecast.forecastMethod}</small>
      </Panel>
    </>}
  </>;
}
