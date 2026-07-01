/**
 * PhishShield AI – Campaign Management Page
 */
import { useState } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { useForm } from 'react-hook-form'
import { Megaphone, Plus, Play, Trash2, FileText, Users, BarChart2 } from 'lucide-react'
import { campaignAPI } from '../lib/api'
import toast from 'react-hot-toast'
import clsx from 'clsx'

interface CampaignForm {
  name: string
  description: string
  campaign_type: string
  landing_page_url: string
}

const STATUS_COLORS: Record<string, string> = {
  draft: 'bg-gray-800 text-gray-400 border-gray-700',
  scheduled: 'bg-blue-900/50 text-blue-400 border-blue-800',
  active: 'bg-green-900/50 text-green-400 border-green-800',
  completed: 'bg-purple-900/50 text-purple-400 border-purple-800',
  cancelled: 'bg-red-900/50 text-red-400 border-red-800',
}

export default function CampaignsPage() {
  const [showCreate, setShowCreate] = useState(false)
  const qc = useQueryClient()

  const { data: campaigns = [], isLoading } = useQuery({
    queryKey: ['campaigns'],
    queryFn: () => campaignAPI.list().then((r) => r.data),
  })

  const { register, handleSubmit, reset, formState: { errors } } = useForm<CampaignForm>()

  const createMutation = useMutation({
    mutationFn: (data: CampaignForm) => campaignAPI.create(data),
    onSuccess: () => {
      toast.success('Campaign created')
      qc.invalidateQueries({ queryKey: ['campaigns'] })
      setShowCreate(false)
      reset()
    },
    onError: () => toast.error('Failed to create campaign'),
  })

  const launchMutation = useMutation({
    mutationFn: (id: string) => campaignAPI.launch(id),
    onSuccess: () => {
      toast.success('Campaign launched')
      qc.invalidateQueries({ queryKey: ['campaigns'] })
    },
    onError: () => toast.error('Failed to launch campaign'),
  })

  const deleteMutation = useMutation({
    mutationFn: (id: string) => campaignAPI.delete(id),
    onSuccess: () => {
      toast.success('Campaign deleted')
      qc.invalidateQueries({ queryKey: ['campaigns'] })
    },
    onError: () => toast.error('Cannot delete active campaigns'),
  })

  const downloadReport = async (id: string, type: 'pdf' | 'excel' | 'csv') => {
    try {
      const fn = type === 'pdf' ? campaignAPI.exportPDF : type === 'excel' ? campaignAPI.exportExcel : campaignAPI.exportCSV
      const { data } = await fn(id)
      const ext = type === 'pdf' ? 'pdf' : type === 'excel' ? 'xlsx' : 'csv'
      const url = URL.createObjectURL(new Blob([data]))
      const a = document.createElement('a')
      a.href = url; a.download = `campaign_${id}.${ext}`; a.click()
      URL.revokeObjectURL(url)
    } catch { toast.error('Export failed') }
  }

  return (
    <div className="space-y-6 max-w-6xl">
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-3">
          <div className="p-2 bg-green-600/20 rounded-lg"><Megaphone className="h-5 w-5 text-green-400" /></div>
          <div>
            <h1 className="text-xl font-bold text-white">Phishing Awareness Campaigns</h1>
            <p className="text-sm text-gray-500">Authorized security awareness training only</p>
          </div>
        </div>
        <button onClick={() => setShowCreate(true)} className="btn-primary flex items-center gap-2">
          <Plus className="h-4 w-4" /> New Campaign
        </button>
      </div>

      {/* Warning */}
      <div className="bg-yellow-900/20 border border-yellow-800/50 rounded-lg px-4 py-2.5 flex items-center gap-2.5">
        <span className="text-yellow-500 text-sm">⚠️</span>
        <p className="text-xs text-yellow-400">
          Phishing simulations must only target employees who have given informed consent or are covered by an active security awareness program.
        </p>
      </div>

      {/* Create form */}
      {showCreate && (
        <div className="card border-blue-800">
          <h2 className="text-sm font-semibold text-white mb-4">Create New Campaign</h2>
          <form onSubmit={handleSubmit((d) => createMutation.mutate(d))} className="space-y-3">
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="label">Campaign Name *</label>
                <input
                  {...register('name', { required: true })}
                  className="input"
                  placeholder="Q1 Phishing Awareness"
                />
              </div>
              <div>
                <label className="label">Type</label>
                <select {...register('campaign_type')} className="input">
                  <option value="email">Email</option>
                  <option value="sms">SMS (Smishing)</option>
                  <option value="voice">Voice (Vishing)</option>
                  <option value="mixed">Mixed</option>
                </select>
              </div>
            </div>
            <div>
              <label className="label">Description</label>
              <textarea {...register('description')} className="input h-20 resize-none" placeholder="Campaign objectives and scope..." />
            </div>
            <div>
              <label className="label">Landing Page URL</label>
              <input {...register('landing_page_url')} className="input font-mono text-xs" placeholder="https://training.company.com/phishing-awareness" />
            </div>
            <div className="flex gap-2">
              <button type="submit" disabled={createMutation.isPending} className="btn-primary">
                {createMutation.isPending ? 'Creating...' : 'Create Campaign'}
              </button>
              <button type="button" onClick={() => { setShowCreate(false); reset() }} className="btn-secondary">
                Cancel
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Campaign list */}
      {isLoading ? (
        <div className="text-center text-gray-600 py-12">Loading campaigns...</div>
      ) : campaigns.length === 0 ? (
        <div className="card flex flex-col items-center py-16 text-center">
          <Megaphone className="h-12 w-12 text-gray-700 mb-3" />
          <p className="text-sm text-gray-500">No campaigns yet. Create your first awareness campaign.</p>
        </div>
      ) : (
        <div className="space-y-3">
          {campaigns.map((c: {
            id: string
            name: string
            status: string
            campaign_type: string
            created_at: string
            target_count?: number
            opened_count?: number
            clicked_count?: number
          }) => (
            <div key={c.id} className="card hover:border-gray-700 transition-colors">
              <div className="flex items-start justify-between">
                <div className="flex-1">
                  <div className="flex items-center gap-2.5 mb-1">
                    <h3 className="text-sm font-semibold text-white">{c.name}</h3>
                    <span className={clsx('px-2 py-0.5 rounded-full text-xs border', STATUS_COLORS[c.status] || STATUS_COLORS.draft)}>
                      {c.status}
                    </span>
                    <span className="text-xs text-gray-600 capitalize">{c.campaign_type}</span>
                  </div>
                  <p className="text-xs text-gray-500">{new Date(c.created_at).toLocaleDateString()}</p>
                  <div className="flex items-center gap-4 mt-2 text-xs text-gray-500">
                    <span className="flex items-center gap-1"><Users className="h-3 w-3" />{c.target_count || 0} targets</span>
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  {c.status === 'draft' && (
                    <button
                      onClick={() => launchMutation.mutate(c.id)}
                      className="btn-primary flex items-center gap-1.5 py-1.5 text-xs"
                    >
                      <Play className="h-3.5 w-3.5" /> Launch
                    </button>
                  )}
                  <button
                    onClick={() => downloadReport(c.id, 'pdf')}
                    className="btn-secondary flex items-center gap-1.5 py-1.5 text-xs"
                  >
                    <FileText className="h-3.5 w-3.5" /> PDF
                  </button>
                  <button
                    onClick={() => { if (confirm('Delete this campaign?')) deleteMutation.mutate(c.id) }}
                    className="p-1.5 text-gray-600 hover:text-red-400 transition-colors"
                  >
                    <Trash2 className="h-4 w-4" />
                  </button>
                </div>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  )
}
