import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api, type Asset, type Page } from '../api/client';
import { ApiTable, LoadError, Loading, PageHeader, Panel } from '../components/Panel';
import { useAuth } from '../auth/AuthContext';

type Edge = { id?: string; from: { id: string; name: string }; to: { id: string; name: string }; relationship: string; source: string; verified: boolean; provenance: string; confidence: number; evidence: string; riskScore: number };
type GraphNode = { id: string; name: string; kind: string; classification: string; criticality: string; openCriticalFindings: number };
type AttackPath = { assetIds: string[]; assetNames: string[]; entryAssetId: string; targetAssetId: string; riskScore: number; confidence: number; provenance: string[]; explanation: string };

export function AttackPathsPage() {
  const user = useAuth().user;
  const queryClient = useQueryClient();
  const [from, setFrom] = useState('');
  const [to, setTo] = useState('');
  const [relationship, setRelationship] = useState('depends_on');
  const [provenance, setProvenance] = useState('imported');
  const [evidence, setEvidence] = useState('');
  const [selected, setSelected] = useState<Edge | null>(null);
  const [selectedPath, setSelectedPath] = useState<AttackPath | null>(null);
  const [search, setSearch] = useState('');
  const [provenanceFilter, setProvenanceFilter] = useState('');
  const graph = useQuery({ queryKey: ['attack-paths'], queryFn: () => api.get<{ items: Edge[]; total: number; nodes: GraphNode[]; attackPaths: AttackPath[]; note: string }>('/attack-paths') });
  const assets = useQuery({ queryKey: ['assets', 'relationship-options'], queryFn: () => api.get<Page<Asset>>('/assets?limit=500') });
  const create = useMutation({ mutationFn: () => api.post('/attack-paths/relationships', { from_asset_id: from, to_asset_id: to, relationship, provenance, confidence: 0.5, evidence }), onSuccess: async () => { setEvidence(''); await queryClient.invalidateQueries({ queryKey: ['attack-paths'] }); } });
  const verify = useMutation({ mutationFn: ({ id, evidence: verificationEvidence }: { id: string; evidence: string }) => api.post(`/attack-paths/relationships/${id}/verify`, { evidence: verificationEvidence }), onSuccess: async (_result, variables) => { await queryClient.invalidateQueries({ queryKey: ['attack-paths'] }); const updated = queryClient.getQueryData<{ items: Edge[] }>(['attack-paths'])?.items.find((edge) => edge.id === variables.id); if (updated) setSelected(updated); } });
  return <>
    <PageHeader title="Attack path analysis" description="Asset dependencies with recorded provenance, evidence and confidence. SAM does not invent missing topology." />
    {graph.isPending ? <Loading /> : graph.error ? <LoadError message={graph.error.message} retry={() => void graph.refetch()} /> : <>
      <Panel title={`Interactive attack surface graph · ${graph.data.nodes.length} nodes · ${graph.data.total} edges`}>
        <div className="filters"><input aria-label="Search graph assets" placeholder="Search graph assets" value={search} onChange={(event) => setSearch(event.target.value)} /><select aria-label="Filter relationship provenance" value={provenanceFilter} onChange={(event) => setProvenanceFilter(event.target.value)}><option value="">All provenance</option>{['verified', 'imported', 'inferred', 'unknown'].map((item) => <option key={item}>{item}</option>)}</select></div>
        {(() => {
          const visibleNodes = graph.data.nodes.filter((node) => `${node.name} ${node.id}`.toLowerCase().includes(search.toLowerCase()));
          const visibleIds = new Set(visibleNodes.map((node) => node.id));
          const visibleEdges = graph.data.items.filter((edge) => visibleIds.has(edge.from.id) && visibleIds.has(edge.to.id) && (!provenanceFilter || edge.provenance === provenanceFilter));
          const width = 980;
          const rows = Math.max(1, Math.ceil(visibleNodes.length / 4));
          const height = Math.max(210, rows * 145);
          const position = (id: string) => { const index = visibleNodes.findIndex((node) => node.id === id); return { x: 115 + (index % 4) * 245, y: 75 + Math.floor(index / 4) * 145 }; };
          return <div className="table-wrap"><svg role="img" aria-label="Interactive graph of recorded asset relationships" viewBox={`0 0 ${width} ${height}`} style={{ width: '100%', minWidth: 720, background: 'var(--surface-muted, #f7f9fc)', borderRadius: 12 }}>
            <defs><marker id="sam-path-arrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M 0 0 L 10 5 L 0 10 z" fill="#64748b" /></marker></defs>
            {visibleEdges.map((edge, index) => { const start = position(edge.from.id); const end = position(edge.to.id); const inSelectedPath = selectedPath && selectedPath.assetIds.some((id, i) => i < selectedPath.assetIds.length - 1 && id === edge.from.id && selectedPath.assetIds[i + 1] === edge.to.id); return <g key={`${edge.from.id}:${edge.to.id}:${index}`} role="button" tabIndex={0} aria-label={`${edge.from.name} to ${edge.to.name}, ${edge.provenance} relationship`} onClick={() => setSelected(edge)} onKeyDown={(event) => { if (event.key === 'Enter' || event.key === ' ') setSelected(edge); }} style={{ cursor: 'pointer' }}><line x1={start.x} y1={start.y} x2={end.x} y2={end.y} stroke={inSelectedPath ? '#c2410c' : edge.verified ? '#168457' : '#64748b'} strokeWidth={inSelectedPath ? 4 : 2} strokeDasharray={edge.verified ? undefined : '7 5'} markerEnd="url(#sam-path-arrow)" /><title>{`${edge.from.name} → ${edge.to.name} · ${edge.relationship} · ${edge.provenance} · ${Math.round(edge.confidence * 100)}% confidence`}</title></g>; })}
            {visibleNodes.map((node) => { const point = position(node.id); return <g key={node.id} onClick={() => setSearch(node.name)} style={{ cursor: 'pointer' }}><circle cx={point.x} cy={point.y} r={node.criticality === 'Critical' ? 25 : 21} fill={node.classification === 'External facing' ? '#ffedd5' : '#dbeafe'} stroke={node.criticality === 'Critical' ? '#dc2626' : '#2563eb'} strokeWidth="2" /><text x={point.x} y={point.y + 4} textAnchor="middle" fontSize="11">{node.kind === 'Website' ? 'WEB' : 'SRV'}</text><text x={point.x} y={point.y + 43} textAnchor="middle" fontSize="12">{node.name.slice(0, 24)}</text><title>{`${node.name} · ${node.criticality} · ${node.classification} · ${node.openCriticalFindings} open critical findings`}</title></g>; })}
          </svg></div>;
        })()}
        <p className="muted">{graph.data.note} Solid green edges are verified; dashed edges remain imported, inferred, or unknown.</p>
      </Panel>
      <Panel title="Reachable paths to critical services"><ApiTable rows={graph.data.attackPaths} columns={[{ key: 'assetNames', label: 'Entry → target path' }, { key: 'riskScore', label: 'Risk score' }, { key: 'confidence', label: 'Path confidence' }, { key: 'provenance', label: 'Evidence provenance' }, { key: 'explanation', label: 'Reasoning' }]} />{graph.data.attackPaths.map((path, index) => <button className="secondary" key={`${path.entryAssetId}:${path.targetAssetId}:${index}`} onClick={() => setSelectedPath(path)}>Highlight {path.assetNames.join(' → ')}</button>)}</Panel>
      {selected && <Panel title="Relationship evidence"><p>{selected.evidence}</p><p>Provenance: {selected.provenance} · {selected.verified ? 'verified' : 'not verified'} · confidence {Math.round(selected.confidence * 100)}%</p>{user && ['admin', 'security_admin'].includes(user.role) && selected.id && !selected.verified && <button className="secondary" disabled={verify.isPending} onClick={() => { const verificationEvidence = window.prompt('Record the evidence reviewed to verify this relationship (minimum 10 characters).'); if (verificationEvidence?.trim()) verify.mutate({ id: selected.id!, evidence: verificationEvidence.trim() }); }}>Verify relationship</button>}{verify.error && <div className="notice error">{verify.error.message}</div>}</Panel>}
      {user && ['admin', 'security_admin', 'analyst'].includes(user.role) && <Panel title="Record an asset relationship"><form className="form-grid" onSubmit={(e) => { e.preventDefault(); create.mutate(); }}><label>From asset<select required value={from} onChange={(e) => setFrom(e.target.value)}><option value="">Choose source</option>{assets.data?.items.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}</select></label><label>To asset<select required value={to} onChange={(e) => setTo(e.target.value)}><option value="">Choose target</option>{assets.data?.items.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}</select></label><label>Relationship<input value={relationship} onChange={(e) => setRelationship(e.target.value)} minLength={2} maxLength={80} required /></label><label>Provenance<select value={provenance} onChange={(e) => setProvenance(e.target.value)}><option value="imported">Imported</option><option value="inferred">Inferred</option><option value="unknown">Unknown</option></select></label><label className="wide">Evidence<textarea value={evidence} onChange={(e) => setEvidence(e.target.value)} minLength={3} maxLength={2000} required placeholder="Source record, operator observation, or relationship evidence" /></label><button className="primary" disabled={create.isPending || !from || !to}>{create.isPending ? 'Saving…' : 'Save relationship'}</button>{create.error && <div className="notice error">{create.error.message}</div>}</form></Panel>}
      <Panel title="Recorded relationships"><div className="table-scroll"><table><thead><tr><th>Source asset</th><th>Target asset</th><th>Provenance</th><th>Confidence</th><th>Evidence</th><th>Risk score</th><th>Details</th></tr></thead><tbody>{graph.data.items.map((edge, index) => <tr key={edge.id ?? `${edge.from.id}:${edge.to.id}:${index}`}><td>{edge.from.name}</td><td>{edge.to.name}</td><td>{edge.provenance}</td><td>{Math.round(edge.confidence * 100)}%</td><td>{edge.evidence}</td><td>{edge.riskScore}</td><td><button className="secondary" onClick={() => setSelected(edge)} aria-label={`Inspect ${edge.from.name} to ${edge.to.name}`}>Inspect</button></td></tr>)}</tbody></table></div></Panel>
    </>}
  </>;
}
