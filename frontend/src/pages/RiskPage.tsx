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
          {severities.map((item) => <label key={item}>{item} severity weight<input type="number" min="0" max="100" value={draft.severity_weights[item]} onChange={(event) => setPolicyDraft({ ...draft, severity_weight