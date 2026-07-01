/**
 * PhishShield AI – URL Analysis Page
 */
import { useState } from 'react'
import { useForm } from 'react-hook-form'
import { Link, AlertTriangle, CheckCircle, Shield, Globe } from 'lucide-react'
import { urlAPI } from '../lib/api'
import { RiskGauge } from '../components/RiskBadge'
import toast from 'react-hot-toast'
import clsx from 'clsx'

interface URLFormData { url: string }

interface URLResult {
  scan_id: string
  url: string
  domain: string
  risk_score: number
  verdict: string
  is_phishing: boolean
  is_malware: boolean
  is_typosquat: boolean
  is_homograph: boolean
  has_redirect: boolean
  redirect_chain: string[] | null
  ssl_valid: boolean | null
  ssl_issuer: string | null
  virustotal_positives: number | null
  recommendations: string[]
}

function Indicator({ active, label, color = 'red' }: { active: boolean; label: string; color?: string }) {
  const colors: Record<string, string> = {
    red: active ? 'text-red-400 bg-red-900/30 border-red-800' : 'text-green-400 bg-green-900/30 border-green-800',
    yellow: active ? 'text-yellow-400 bg-yellow-900/30 border-yellow-800' : 'text-green-400 bg-green-900/30 border-green-800',
  }
  return (
    <span className={clsx('px-2 py-1 rounded text-xs border', colors[color])}>
      {active ? '✗' : '✓'} {label}
    </span>
  )
}

export default function URLAnalysisPage() {
  const [result, setResult] = useState<URLResult | null>(null)
  const [loading, setLoading] = useState(false)
  const [bulkMode, setBulkMode] = useState(false)
  const [bulkText, setBulkText] = useState('')
  const [bulkResults, setBulkResults] = useState<Array<{url: string; risk_score: number; is_phishing: boolean}> | null>(null)

  const { register, handleSubmit, formState: { errors } } = useForm<URLFormData>()

  const onSubmit = async (data: URLFormData) => {
    setLoading(true)
    try {
      const { data: res } = await urlAPI.analyze({ url: data.url })
      setResult(res)
    } catch {
      toast.error('URL analysis failed.')
    } finally {
      setLoading(false)
    }
  }

  const onBulkSubmit = async () => {
    const urls = bulkText.split('\n').map(u => u.trim()).filter(Boolean)
    if (urls.length === 0) { toast.error('Enter at least one URL'); return }
    if (urls.length > 50) { toast.error('Max 50 URLs'); return }
    setLoading(true)
    try {
      const { data: res } = await urlAPI.bulk(urls)
      setBulkResults(res.results)
    } catch {
      toast.error('Bulk analysis failed.')
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="space-y-6 max-w-5xl">
      <div className="flex items-center gap-3">
        <div className="p-2 bg-purple-600/20 rounded-lg"><Link className="h-5 w-5 text-purple-400" /></div>
        <div>
          <h1 className="text-xl font-bold text-white">URL Analysis</h1>
          <p className="text-sm text-gray-500">Multi-vector phishing & malware URL detection</p>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Input */}
        <div className="card">
          <div className="flex gap-2 mb-4">
            {[false, true].map((isBulk) => (
              <button
                key={String(isBulk)}
                onClick={() => setBulkMode(isBulk)}
                className={clsx(
                  'px-4 py-1.5 rounded-lg text-xs font-medium transition-colors',
                  bulkMode === isBulk ? 'bg-purple-600 text-white' : 'bg-gray-800 text-gray-400 hover:text-gray-200'
                )}
              >
                {isBulk ? 'Bulk (up to 50)' : 'Single URL'}
              </button>
            ))}
          </div>

          {!bulkMode ? (
            <form onSubmit={handleSubmit(onSubmit)} className="space-y-3">
              <div>
                <label className="label">URL to analyze</label>
                <input
                  {...register('url', { required: 'URL is required' })}
                  className="input font-mono text-xs"
                  placeholder="https://suspicious-site.tk/login"
                />
                {errors.url && <p className="text-red-400 text-xs mt-1">{errors.url.message}</p>}
              </div>
              <button type="submit" disabled={loading} className="btn-primary w-full">
                {loading ? 'Analyzing...' : 'Analyze URL'}
              </button>
            </form>
          ) : (
            <div className="space-y-3">
              <div>
                <label className="label">URLs (one per line)</label>
                <textarea
                  value={bulkText}
                  onChange={(e) => setBulkText(e.target.value)}
                  className="input h-40 resize-none font-mono text-xs"
                  placeholder={"https://site1.com\nhttps://site2.org\nhttps://suspicious.tk"}
                />
              </div>
              <button onClick={onBulkSubmit} disabled={loading} className="btn-primary w-full">
                {loading ? 'Analyzing...' : 'Analyze All URLs'}
              </button>
            </div>
          )}
        </div>

        {/* Single result */}
        {!bulkMode && (
          <div className="space-y-4">
            {result ? (
              <>
                <div className="card">
                  <div className="flex items-center justify-between mb-3">
                    <div>
                      <p className="text-xs text-gray-500 font-mono truncate max-w-[200px]">{result.url}</p>
                      <p className="text-xs text-gray-400 mt-0.5">{result.domain}</p>
                    </div>
                    <span className={clsx(
                      'px-2 py-1 rounded text-xs font-bold border',
                      result.is_phishing ? 'bg-red-900/50 text-red-400 border-red-800' : 'bg-green-900/50 text-green-400 border-green-800'
                    )}>
                      {result.verdict.toUpperCase()}
                    </span>
                  </div>
                  <div className="flex justify-center mb-4">
                    <RiskGauge score={result.risk_score} />
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    <Indicator active={result.is_phishing} label="Phishing" />
                    <Indicator active={result.is_malware} label="Malware" />
                    <Indicator active={result.is_typosquat} label="Typosquat" />
                    <Indicator active={result.is_homograph} label="Homograph" />
                    <Indicator active={result.has_redirect} label="Redirects" color="yellow" />
                    <Indicator active={result.ssl_valid === false} label="SSL Issue" />
                  </div>
                </div>

                {result.ssl_issuer && (
                  <div className="card">
                    <p className="text-xs text-gray-500">SSL Issuer</p>
                    <p className="text-xs text-gray-300 mt-1">{result.ssl_issuer}</p>
                  </div>
                )}

                {result.redirect_chain && result.redirect_chain.length > 1 && (
                  <div className="card">
                    <h3 className="text-xs font-semibold text-gray-400 mb-2">Redirect Chain</h3>
                    {result.redirect_chain.map((url, i) => (
                      <div key={i} className="flex items-start gap-2 text-xs text-gray-400 mb-1">
                        <span className="text-gray-600">{i + 1}.</span>
                        <span className="font-mono break-all">{url}</span>
                      </div>
                    ))}
                  </div>
                )}

                {result.recommendations.length > 0 && (
                  <div className="card">
                    <h3 className="text-xs font-semibold text-gray-400 mb-2">Findings</h3>
                    {result.recommendations.map((r, i) => (
                      <div key={i} className="flex items-start gap-2 text-xs text-yellow-400 mb-1">
                        <AlertTriangle className="h-3.5 w-3.5 flex-shrink-0 mt-0.5" />
                        {r}
                      </div>
                    ))}
                  </div>
                )}
              </>
            ) : (
              <div className="card flex flex-col items-center justify-center py-16 text-center">
                <Globe className="h-12 w-12 text-gray-700 mb-3" />
                <p className="text-sm text-gray-600">Enter a URL to analyze</p>
              </div>
            )}
          </div>
        )}

        {/* Bulk results */}
        {bulkMode && bulkResults && (
          <div className="card overflow-auto max-h-96">
            <h3 className="text-sm font-semibold text-white mb-3">Bulk Results ({bulkResults.length} URLs)</h3>
            <div className="space-y-1.5">
              {bulkResults.map((r, i) => (
                <div key={i} className="flex items-center justify-between bg-gray-800 rounded px-3 py-2">
                  <span className="text-xs font-mono text-gray-300 truncate max-w-[200px]">{r.url}</span>
                  <div className="flex items-center gap-2">
                    <span className="text-xs text-gray-400">{(r.risk_score * 100).toFixed(0)}%</span>
                    {r.is_phishing
                      ? <AlertTriangle className="h-3.5 w-3.5 text-red-400" />
                      : <CheckCircle className="h-3.5 w-3.5 text-green-400" />
                    }
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}
      </div>
    </div>
  )
}
