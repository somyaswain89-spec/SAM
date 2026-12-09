import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useForm } from 'react-hook-form';
import { z } from 'zod';
import { zodResolver } from '@hookform/resolvers/zod';
import { api, type Asset, type Page } from '../api/client';
import { ApiTable, LoadError, Loading, PageHeader, Panel } from '../components/Panel';
import { useAuth } from '../auth/AuthContext';

const assetSchema = z.object({ id: z.string().min(2), name: z.string().min(1), kind: z.enum(['Website', 'Server']), classification: z.enum(['Internal facing', 'External facing', 'Unknown']), owner: z.string().max(255), environment: z.string().max(80), criticality: z.enum(['Critical', 'High', 'Medium', 'Low']), assigned_owner_user_id: z.string().optional().transform((value) => value ? Number(value) : null).refine((value) => value === null || (Number.isInteger(value) && value > 0), 'Use a positive user ID') });
type AssetFormInput = z.input<typeof assetSchema>;
type AssetInput = z.output<typeof assetSchema>;

export function AssetsPage() {
  const { user } = useAuth();
  const [entity, setEntity] = useState('');
  const [classification, setClassification] = useState('');
  const [search, setSearch] = useState('');
  const [offset, setOffset] = useState(0);
  const [showForm, setShowForm] = useState(false);
  const [lifecycleAssetId, setLifecycleAssetId] = useState('');
  const [lifecycleReason, setLifecycleReason] = useState('');
  const [uploadFile, setUploadFile] = useState<File | null>(null);
  const [columnMapping, setColumnMapping] = useState('{"id":"id","name":"name","kind":"kind","classification":"classification","owner":"owner","environment":"environment","criticality":"criticality","compliance":"compliance","waf":"waf"}');
  const [importJobId, setImportJobId] = useState('');
  const [exportJobId, setExportJobId] = useState('');
  const [downloadError, setDownloadError] = useState('');
  const queryClient = useQueryClient();
  const params = new URLSearchParams({ limit: '50', offset: String(offset) });
  if (entity) params.set('entity', entity);
  if (classification) params.set('classification', classification);
  if (search) params.set('q', search);
  const query = useQuery({ queryKey: ['assets', entity, classification, search, offset], queryFn: () => api.get<Page<Asset>>(`/assets?${params.toString()}`) });
  const { register, handleSubmit, reset, formState: { errors } } = useForm<AssetFormInput, unknown, AssetInput>({ resolver: zodResolver(assetSchema), defaultValues: { classification: 'Unknown', kind: 'Website', criticality: 'Medium', owner: '', environment: 'Production', assigned_owner_user_id: '' } });
  const create = useMutation({ mutationFn: (values: AssetInput) => api.post<Asset>('/assets', values), onSuccess: async () => { await queryClient.invalidateQueries({ queryKey: ['assets'] }); reset(); setShowForm(false); } });
  const upload = useMutation({ mutationFn: async () => {
    if (!uploadFile) throw new Error('Choose a CSV or XLSX file first');
    const form = new FormData(); form.set('file', uploadFile); form.set('column_mapping', columnMapping);
    return api.upload<{ job: { id: string } }>('/imports/assets', form);
  }, onSuccess: async (result) => { setImportJobId(result.job.id); await queryClient.invalidateQueries({ queryKey: ['import-jobs'] }); } });
  const exportAssets = useMutation({ mutationFn: () => api.post<{ job: { id: string } }>('/exports/assets'), onSuccess: (result) => setExportJobId(result.job.id) });
  const selectedLifecycleAsset = query.data?.items.find((asset) => asset.id === lifecycleAssetId);
  const lifecycleHistory = useQuery({ queryKey: ['asset-lifecycle', lifecycleAssetId], queryFn: () => api.get<Array<Record<string, unknown>>>(`/assets/${encodeURIComponent(lifecycleAssetId)}/lifecycle`), enabled: !!lifecycleAssetId });
  const transition = useMutation({ mutationFn: (action: 'onboard' | 'decommission') => api.post(`/assets/${encodeURIComponent(lifecycleAssetId)}/lifecycle`, { action, reason: lifecycleReason }, { 'Idempotency-Key': crypto.randomUUID() }), onSuccess: async () => { setLifecycleReason(''); await Promise.all([queryClient.invalidateQueries({ queryKey: ['assets'] }), queryClient.invalidateQueries({ queryKey: ['asset-lifecycle', lifecycleAssetId] }), queryClient.invalidateQueries({ queryKey: ['lifecycle-notifications'] })]); } });
  const importStatus = useQuery({ queryKey: ['import-job', importJobId], queryFn: () => api.get<{ status: string; processedRows: number; rejectedRows: number; totalRows: number; downloadAvailable: boolean; errors: Array<{ row?: number; error: string }> }>(`/imports/jobs/${importJobId}`), enabled: !!importJobId, refetchInterval: (current) => ['queued', 'running'].includes(current.state.data?.status ?? '') ? 1500 : false });
  const exportStatus = useQuery({ queryKey: ['export-job', exportJobId], queryFn: () => api.get<{ status: string; processedRows: number; totalRows: number; downloadAvailable: boolean }>(`/imports/jobs/${exportJobId}`), enabled: !!exportJobId, refetchInterval: (current) => ['queued', 'running'].includes(current.state.data?.status ?? '') ? 1500 : false });
  async function downloadFile(path: string, name: string) { setDownloadError(''); try { await api.download(path, name); } catch (error) { setDownloadError(error instanceof Error ? error.message : 'Download could not be completed'); } }
  return <>
    <PageHeader title="Asset inventory" description="Search and classify websites and servers using records stored by SAM." actions={<button className="primary" onClick={() => { setShowForm((value) => !value); create.reset(); }}>{showForm ? 'Close form' : 'Add asset'}</button>} />
    {showForm && <Panel title="Register an asset"><form className="form-grid" onSubmit={handleSubmit((values) => create.mutate(values))}>
      <label>Asset ID<input {...register('id')} placeholder="WEB-1200" />{errors.id && <small className="field-error">{errors.id.message}</small>}</label>
      <label>Name or hostname<input {...register('name')} placeholder="portal.example.com" />{errors.name && <small className="field-error">{errors.name.message}</small>}</label>
      <label>Type<select {...register('kind')}><option>Website</option><option>Server</option></select></label>
      <label>Classification<select {...register('classification')}><option>Unknown</option><option>Internal facing</option><option>External facing</option></select></label>
      <label>Owner<input {...register('owner')} /></label><label>Environment<input {...register('environment')} /></label>
      <label>Criticality<select {...register('criticality')}><option>Critical</option><option>High</option><option>Medium</option><option>Low</option></select></label>
      {(user?.role === 'admin' || user?.role === 'security_admin') && <label>Assigned Application Owner user ID<input type="number" min="1" {...register('assigned_owner_user_id')} placeholder="Optional user ID" />{errors.assigned_owner_user_id && <small className="field-error">Enter an active Application Owner user ID.</small>}</label>}
      <div className="form-actions"><button className="primary" disabled={create.isPending}>{create.isPending ? 'Saving…' : 'Save asset'}</button></div>
      {create.error && <div className="notice error" role="alert">{create.error.message}</div>}
    </form></Panel>}
    <Panel>
      <div className="filters"><input aria-label="Search inventory" placeholder="Search name, ID, or owner" value={search} onChange={(event) => { setSearch(event.target.value); setOffset(0); }} /><select aria-label="Asset type" value={entity} onChange={(event) => { setEntity(event.target.value); setOffset(0); }}><option value="">All types</option><option value="Website">Websites</option><option value="Server">Servers</option></select><select aria-label="Asset classification" value={classification} onChange={(event) => { setClassification(event.target.value); setOffset(0); }}><option value="">All classifications</opt