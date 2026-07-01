/**
 * PhishShield AI – Threat Intelligence Page
 */
import { useState } from 'react'
import { Globe, Search, AlertTriangle, CheckCircle, Shield } from 'lucide-react'
import { threatIntelAPI } from '../lib/api'
import { RiskGauge } from '../components/RiskBadge'
import toast from 'react-hot-toast'
import clsx from 'clsx'

type LookupType = 'url' | 'domain' | 'ip' | 'hash'

interface ThreatResult {
  indicator: string
  indicator_type: string
  risk_score: number
  verdict: string
  sources: Record<string, unknown>
  tags: string[]
}

const VERDICT_STYLES: Record<string, string> = {
  malicious: 'bg-red-900/50 text-red-400 border-red-800',
  suspicious: 'bg-orange-900/50 text-orange-400 border-orange-800',
  low_risk: 'bg-yellow-900/50 text-yellow-400 border-yellow-800',
  benign: 'bg-green-900/50 text-green-400 border-green-800',
  unknown: 'bg-gray-800 text-gray-400 border-gray-700',
}

export default function ThreatIntelPage() {
  const [type, setType] = useState<LookupType>('url')
  const [indicator, setIndicator] = useState('')
  const [result, setResult] = useState<ThreatResult | null>(null)
  const [loading, setLoading] = useState(false)

  const lookup = async () => {
    if (!indicator.trim()) { toast.error('Enter an indicator to look up'); return }
    setLoading(true)
    try {
      const fns: Record<LookupType, (v: string) => ReturnType<typeof threatIntelAPI.lookupURL>> = {
        url: threatIntelAPI.lookupURL,
        domain: threatIntelAPI.lookupDomain,
        ip: threatIntelAPI.lookupIP,
        hash: threatIntelAPI.lookupHash,
      }
      const { data } = await fns[type](indicator.trim())
      setResult(data)
    } catch {
      toast.error('Lookup failed. Check API keys or try again.')
    } finally {
      setLoading(false)
    }
  }

  const placeholders: Record<LookupType, string> = {
    url: 'https://suspicious-site.tk/login',
    domain: 'suspicious-domain.xyz',
    ip: '192.168.1.1',
    hash: 'sha256 or md5 hash',
  }

  return (
    <div className="space-y-6 max-w-5xl">
      <div className="flex items-center gap-3">
        <div className="p-2 bg-cyan-600/20 rounded-lg"><Globe className="h-5 w-5 text-cyan-400" /></div>
        <div>
          <h1 className="text-xl font-bold text-white">Threat Intelligence</h1>
          <p className="text-sm text-gray-500">VirusTotal, PhishTank, AbuseIPDB, AlienVault OTX</p>
        </div>
      </div>

      {/* Lookup form */}
      <div className="card">
        <div className="flex gap-2 mb-4 flex-wrap">
          {(['url', 'domain', 'ip', 'hash'] as LookupType[]).map((t) => (
            <button
              key={t}
              onClick={() => setType(t)}
              className={clsx(
                'px-4 py-1.5 rounded-lg text-xs font-medium uppercase transition-colors',
                type === t ? 'bg-cyan-600 text-white' : 'bg-gray-800 text-gray-400 hover:text-gray-200'
              )}
            >
              {t}
            </button>
          ))}
        </div>
        <div className="flex gap-3">
          <input
            value={indicator}
            onChange={(e) => setIndicator(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && lookup()}
            className="input font-mono text-xs flex-1"
            placeholder={placeholders[type]}
          />
          <button onClick={lookup} disabled={loading} className="btn-primary flex items-center gap-2 whitespace-nowrap">
            <Search className="h-4 w-4" />
            {loading ? 'Looking up...' : 'Lookup'}
          </button>
        </div>
      </div>

      {/* Result */}
      {result ? (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div className="card">
            <div className="flex items-start justify-between mb-4">
              <div>
                <p className="text-xs text-gray-500 font-mono break-all max-w-[250px]">{result.indicator}</p>
                <p className="text-xs text-gray-400 capitalize mt-0.5">{result.indicator_type}</p>
              </div>
              <span className={clsx('px-2.5 py-1 rounded-full text-xs font-bold border', VERDICT_STYLES[result.verdict])}>
                {result.verdict.toUpperCase().replace('_', ' ')}
              </span>
            </div>
            <div className="flex justify-center">
              <RiskGauge score={result.risk_score} />
            </div>
            {result.tags.length > 0 && (
              <div className="mt-3 flex flex-wrap gap-1.5">
                {result.tags.map((tag) => (
                  <span key={tag} className="text-xs bg-gray-800 text-gray-400 px-2 py-0.5 rounded">{tag}</span>
                ))}
              </div>
            )}
          </div>

          <div className="card">
            <h3 className="text-sm font-semibold text-white mb-3">Source Results</h3>
            {Object.keys(result.sources).length === 0 ? (
              <p className="text-xs text-gray-500">No external feed data available (check API keys)</p>
            ) : (
              <div className="space-y-3">
                {Object.entries(result.sources).map(([source, data]) => (
                  <div key={source} className="bg-gray-800/50 rounded-lg p-3">
                    <p className="text-xs font-semibold text-gray-300 capitalize mb-1.5">
                      {source.replace('_', ' ')}
                    </p>
                    <pre className="text-xs text-gray-500 overflow-auto max-h-24">
                      {JSON.stringify(data, null, 2)}
                    </pre>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      ) : (
        <div className="card flex flex-col items-center py-16 text-center">
          <Globe className="h-12 w-12 text-gray-700 mb-3" />
          <p className="text-sm text-gray-600">Enter an indicator (URL, domain, IP, or hash) to look up</p>
        </div>
      )}
    </div>
  )
}
