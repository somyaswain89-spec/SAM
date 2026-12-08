import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api, type Asset, type Page } from '../api/client';
import { ApiTable, LoadError, Loading, PageHeader, Panel } from '../components/Panel';
import { useAuth } from '../auth/AuthContext';

type Edge = { from: { id: string; name: string }; to: { id: string; name: string }; relationship: string; source: string; verified: boolean; provenance: string; confidence: number; evidence: string; riskScore: number };

export function AttackPathsPage() {
  const user = useAuth().user;
  const queryClient = useQueryClient();
  const [from, setFrom] = useState('');
  const [to, setTo] = useState('');
  const [relationship, setRelationship] = useState('depends_on');
  const [provenance, setProvenance] = useState('imported');
  const [evidence, setEvidence] = useState('');
  const [selected, setSelected] = useState<Edge | null>(null);
  const graph = useQuery({ queryKey: ['attack-paths'], queryFn: () => api.get<{ items: Edge[]; total: number; note: string }>('/attack-paths') });
  const assets = useQuery({ queryKey: ['assets', 'relationship-options'], queryFn: () => api.get<Page<Asset>>('/assets?limit=500') });
  const create = useMutation({ mutationFn: () => api.post('/attack-paths/relationships', { from_asset_id: from, to_asset_id: to, relationship, provenance, confidence: provenance === 'verified' ? 1 : 0.5, evidence }), onSuccess: async () => { setEvidence(''); await queryClient.invalidateQueries({ queryKey: ['attack-paths'] }); } });
  return <>
    <PageHeader title="Attack path analysis" description="Asset dependencies with recorded provenance, evidence and confidence. SAM does not invent missing topology." />
    {graph.isPending ? <Loading /> : graph.error ? <LoadError message={graph.error.message} retry={() => void graph.refetch()} /> : <>
      <Panel title={`Recorded relationship graph · ${graph.data.total} edges`}><div className="stack">{graph.data.items.map((edge, i) => <button className="panel relationship-edge" key={`${edge.from.id}:${edge.to.id}:${i}`} onClick={() => setSelected(edge)}><strong>{edge.from.name}</strong><span aria-hidden="true"> → </span><strong>{edge.to.name}</strong><small>{edge.relationship} · {edge.provenance} · confidence {Math.round(edge.confidence * 100)}% · risk {edge.riskScore}</small></button>)}</div><p className="muted">{graph.data.note}</p></Panel>
      {selected && <Panel title="Relationship evidence"><p>{selected.evidence}</p><p>Provenance: {selected.provenance} · {selected.verified ? 'verified' : 'not verified'} · confidence {Math.round(selected.confidence * 100)}%</p></Panel>}
      {user && ['admin', 'security_admin', 'analyst'].includes(user.role) && <Panel title="Record an asset relationship"><form className="form-grid" onSubmit={(e) => { e.preventDefault(); create.mutate(); }}><label>From asset<select required value={from} onChange={(e) => setFrom(e.target.value)}><option value="">Choose source</option>{assets.data?.items.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}</select></label><label>To asset<select required value={to} onChange={(e) => setTo(e.target.value)}><option value="">Choose target</option>{assets.data?.items.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}</select></label><label>Relationship<input value={relationship} onChange={(e) => setRelationship(e.target.value)} minLength={2} maxLength={80} required /></label><label>Provenance<select value={provenance} onChange={(e) => setProvenance(e.target.value)}><option value="imported">Imported</option><option value="inferred">Inferred</option><option value="unknown">Unknown</option><option value="verified">Verified</option></select></label><label className="wide">Evidence<textarea value={evidence} onChange={(e) => setEvidence(e.target.value)} minLength={3} maxLength={2000} required placeholder="Source record, operator observation, or relationship evidence" /></label><button className="primary" disabled={create.isPending || !from || !to}>{create.isPending ? 'Saving…' : 'Save relationship'}</button>{create.error && <div className="notice error">{create.error.message}</div>}</form></Panel>}
      <Panel title="Path scoring"><ApiTable rows={graph.data.items} columns={[{ key: 'from', label: 'Entry asset' }, { key: 'to', label: 'Target asset' }, { key: 'provenance', label: 'Provenance' }, { key: 'confidence', label: 'Confidence' }, { key: 'riskScore', label: 'Risk score' }]} /></Panel>
    </>}
  </>;
}
