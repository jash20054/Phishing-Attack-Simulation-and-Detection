/**
 * PhishShield AI – Reports Page
 */
import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { FileText, Download, BarChart2 } from 'lucide-react'
import { campaignAPI, api } from '../lib/api'
import toast from 'react-hot-toast'

async function downloadFile(url: string, filename: string) {
  const { data } = await api.get(url, { responseType: 'blob' })
  const blobUrl = URL.createObjectURL(new Blob([data]))
  const a = document.createElement('a')
  a.href = blobUrl; a.download = filename; a.click()
  URL.revokeObjectURL(blobUrl)
}

export default function ReportsPage() {
  const [days, setDays] = useState(30)

  const { data: campaigns = [] } = useQuery({
    queryKey: ['campaigns'],
    queryFn: () => campaignAPI.list().then((r) => r.data),
  })

  const exportThreatSummary = async (format: string) => {
    try {
      await downloadFile(`/reports/threat-summary/pdf?days=${days}`, `threat_summary_${days}d.${format}`)
      toast.success('Report downloaded')
    } catch { toast.error('Export failed') }
  }

  const exportCampaign = async (id: string, format: 'pdf' | 'excel' | 'csv', name: string) => {
    try {
      const fns: Record<string, () => Promise<{ data: Blob }>> = {
        pdf: () => campaignAPI.exportPDF(id),
        excel: () => campaignAPI.exportExcel(id),
        csv: () => campaignAPI.exportCSV(id),
      }
      const { data } = await fns[format]()
      const ext = format === 'excel' ? 'xlsx' : format
      const url = URL.createObjectURL(new Blob([data]))
      const a = document.createElement('a')
      a.href = url; a.download = `${name}.${ext}`; a.click()
      URL.revokeObjectURL(url)
      toast.success(`${format.toUpperCase()} downloaded`)
    } catch { toast.error('Export failed') }
  }

  return (
    <div className="space-y-6 max-w-5xl">
      <div className="flex items-center gap-3">
        <div className="p-2 bg-emerald-600/20 rounded-lg"><FileText className="h-5 w-5 text-emerald-400" /></div>
        <div>
          <h1 className="text-xl font-bold text-white">Reports</h1>
          <p className="text-sm text-gray-500">Export PDF, Excel, and CSV reports</p>
        </div>
      </div>

      {/* Threat Summary */}
      <div className="card">
        <div className="card-header">
          <div className="flex items-center gap-2">
            <BarChart2 className="h-4 w-4 text-emerald-400" />
            <h2 className="text-sm font-semibold text-white">Threat Intelligence Summary</h2>
          </div>
          <div className="flex items-center gap-2">
            <select
              value={days}
              onChange={(e) => setDays(Number(e.target.value))}
              className="input w-auto py-1 text-xs"
            >
              {[7, 14, 30, 60, 90, 180, 365].map((d) => (
                <option key={d} value={d}>{d} days</option>
              ))}
            </select>
          </div>
        </div>
        <div className="flex flex-wrap gap-2">
          <button
            onClick={() => exportThreatSummary('pdf')}
            className="btn-primary flex items-center gap-1.5 text-xs"
          >
            <Download className="h-3.5 w-3.5" /> PDF Report
          </button>
        </div>
      </div>

      {/* Campaign reports */}
      <div className="card">
        <div className="card-header">
          <div className="flex items-center gap-2">
            <FileText className="h-4 w-4 text-blue-400" />
            <h2 className="text-sm font-semibold text-white">Campaign Reports</h2>
          </div>
        </div>
        {campaigns.length === 0 ? (
          <p className="text-sm text-gray-600 text-center py-8">No campaigns available</p>
        ) : (
          <div className="space-y-2">
            {(campaigns as Array<{ id: string; name: string; status: string; created_at: string }>).map((c) => (
              <div key={c.id} className="flex items-center justify-between bg-gray-800/50 rounded-lg px-4 py-3">
                <div>
                  <p className="text-sm font-medium text-white">{c.name}</p>
                  <p className="text-xs text-gray-500 capitalize">{c.status} • {new Date(c.created_at).toLocaleDateString()}</p>
                </div>
                <div className="flex gap-2">
                  {(['pdf', 'excel', 'csv'] as const).map((fmt) => (
                    <button
                      key={fmt}
                      onClick={() => exportCampaign(c.id, fmt, c.name)}
                      className="btn-secondary text-xs py-1 flex items-center gap-1"
                    >
                      <Download className="h-3 w-3" /> {fmt.toUpperCase()}
                    </button>
                  ))}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  )
}
