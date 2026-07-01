/**
 * PhishShield AI – Email Analysis Page
 * Submit email content or upload .eml files for phishing detection.
 */
import { useState } from 'react'
import { useForm } from 'react-hook-form'
import { useDropzone } from 'react-dropzone'
import { Mail, Upload, Shield, AlertTriangle, CheckCircle, Info } from 'lucide-react'
import { emailAPI } from '../lib/api'
import { RiskGauge } from '../components/RiskBadge'
import toast from 'react-hot-toast'
import clsx from 'clsx'

interface EmailFormData {
  subject: string
  sender: string
  recipient: string
  body_text: string
}

interface AnalysisResult {
  scan_id: string
  risk_score: number
  verdict: string
  is_phishing: boolean
  is_bec: boolean
  spf_pass: boolean | null
  dkim_pass: boolean | null
  dmarc_pass: boolean | null
  has_suspicious_links: boolean
  urgency_score: number | null
  impersonation_target: string | null
  recommendations: string[]
  entities: Record<string, string[]>
}

function AuthCheck({ pass, label }: { pass: boolean | null; label: string }) {
  if (pass === null) return <div className="text-gray-600 text-xs">{label}: Unknown</div>
  return (
    <div className={clsx('flex items-center gap-1.5 text-xs', pass ? 'text-green-400' : 'text-red-400')}>
      {pass ? <CheckCircle className="h-3.5 w-3.5" /> : <AlertTriangle className="h-3.5 w-3.5" />}
      {label}: {pass ? 'Pass' : 'Fail'}
    </div>
  )
}

export default function EmailAnalysisPage() {
  const [result, setResult] = useState<AnalysisResult | null>(null)
  const [loading, setLoading] = useState(false)
  const [tab, setTab] = useState<'form' | 'upload'>('form')

  const { register, handleSubmit, formState: { errors } } = useForm<EmailFormData>()

  const onSubmit = async (data: EmailFormData) => {
    setLoading(true)
    try {
      const { data: res } = await emailAPI.analyze(data)
      setResult(res)
    } catch {
      toast.error('Analysis failed. Check your input and try again.')
    } finally {
      setLoading(false)
    }
  }

  const { getRootProps, getInputProps, isDragActive } = useDropzone({
    accept: { 'message/rfc822': ['.eml'] },
    maxFiles: 1,
    onDrop: async (files) => {
      if (!files[0]) return
      setLoading(true)
      try {
        const { data: res } = await emailAPI.uploadEml(files[0])
        setResult(res)
        toast.success('Email analyzed successfully')
      } catch {
        toast.error('Upload failed. Only .eml files are supported.')
      } finally {
        setLoading(false)
      }
    },
  })

  return (
    <div className="space-y-6 max-w-5xl">
      <div className="flex items-center gap-3">
        <div className="p-2 bg-blue-600/20 rounded-lg"><Mail className="h-5 w-5 text-blue-400" /></div>
        <div>
          <h1 className="text-xl font-bold text-white">Email Analysis</h1>
          <p className="text-sm text-gray-500">AI-powered phishing detection</p>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Input */}
        <div className="card">
          {/* Tabs */}
          <div className="flex gap-2 mb-4">
            {(['form', 'upload'] as const).map((t) => (
              <button
                key={t}
                onClick={() => setTab(t)}
                className={clsx(
                  'px-4 py-1.5 rounded-lg text-xs font-medium transition-colors',
                  tab === t ? 'bg-blue-600 text-white' : 'bg-gray-800 text-gray-400 hover:text-gray-200'
                )}
              >
                {t === 'form' ? 'Manual Input' : 'Upload .eml'}
              </button>
            ))}
          </div>

          {tab === 'form' ? (
            <form onSubmit={handleSubmit(onSubmit)} className="space-y-3">
              <div>
                <label className="label">Sender</label>
                <input {...register('sender')} className="input" placeholder="attacker@evil.com" />
              </div>
              <div>
                <label className="label">Recipient</label>
                <input {...register('recipient')} className="input" placeholder="user@company.com" />
              </div>
              <div>
                <label className="label">Subject</label>
                <input
                  {...register('subject', { required: 'Subject is required' })}
                  className="input"
                  placeholder="Urgent: Your account has been suspended"
                />
                {errors.subject && <p className="text-red-400 text-xs mt-1">{errors.subject.message}</p>}
              </div>
              <div>
                <label className="label">Email Body</label>
                <textarea
                  {...register('body_text', { required: 'Body is required' })}
                  className="input h-40 resize-none"
                  placeholder="Paste the email body here..."
                />
                {errors.body_text && <p className="text-red-400 text-xs mt-1">{errors.body_text.message}</p>}
              </div>
              <button type="submit" disabled={loading} className="btn-primary w-full">
                {loading ? 'Analyzing...' : 'Analyze Email'}
              </button>
            </form>
          ) : (
            <div
              {...getRootProps()}
              className={clsx(
                'border-2 border-dashed rounded-xl p-12 text-center cursor-pointer transition-colors',
                isDragActive ? 'border-blue-500 bg-blue-900/10' : 'border-gray-700 hover:border-gray-600'
              )}
            >
              <input {...getInputProps()} />
              <Upload className="h-10 w-10 text-gray-600 mx-auto mb-3" />
              <p className="text-sm text-gray-400">Drop .eml file here or click to browse</p>
              <p className="text-xs text-gray-600 mt-1">Max 10MB • RFC 2822 format</p>
              {loading && <p className="text-xs text-blue-400 mt-3">Analyzing...</p>}
            </div>
          )}
        </div>

        {/* Results */}
        <div className="space-y-4">
          {result ? (
            <>
              <div className="card">
                <div className="flex items-center justify-between mb-4">
                  <h2 className="text-sm font-semibold text-white">Analysis Result</h2>
                  <div className={clsx(
                    'px-2.5 py-1 rounded-full text-xs font-bold border',
                    result.is_phishing
                      ? 'bg-red-900/50 text-red-400 border-red-800'
                      : 'bg-green-900/50 text-green-400 border-green-800'
                  )}>
                    {result.is_phishing ? '⚠️ PHISHING' : '✅ CLEAN'}
                  </div>
                </div>
                <div className="flex justify-center mb-4">
                  <RiskGauge score={result.risk_score} />
                </div>
                <div className="grid grid-cols-3 gap-2">
                  <AuthCheck pass={result.spf_pass} label="SPF" />
                  <AuthCheck pass={result.dkim_pass} label="DKIM" />
                  <AuthCheck pass={result.dmarc_pass} label="DMARC" />
                </div>
              </div>

              {result.recommendations.length > 0 && (
                <div className="card">
                  <h3 className="text-xs font-semibold text-gray-400 mb-2 flex items-center gap-1.5">
                    <Info className="h-3.5 w-3.5" /> Recommendations
                  </h3>
                  <ul className="space-y-1.5">
                    {result.recommendations.map((r, i) => (
                      <li key={i} className="text-xs text-gray-300 flex items-start gap-2">
                        <AlertTriangle className="h-3.5 w-3.5 text-yellow-500 flex-shrink-0 mt-0.5" />
                        {r}
                      </li>
                    ))}
                  </ul>
                </div>
              )}

              {result.entities && Object.keys(result.entities).length > 0 && (
                <div className="card">
                  <h3 className="text-xs font-semibold text-gray-400 mb-2">Extracted Entities</h3>
                  {Object.entries(result.entities)
                    .filter(([, v]) => v.length > 0)
                    .map(([key, values]) => (
                      <div key={key} className="mb-2">
                        <span className="text-xs text-gray-500 font-medium">{key}: </span>
                        <span className="text-xs text-gray-300">{(values as string[]).join(', ')}</span>
                      </div>
                    ))}
                </div>
              )}
            </>
          ) : (
            <div className="card flex flex-col items-center justify-center py-16 text-center">
              <Shield className="h-12 w-12 text-gray-700 mb-3" />
              <p className="text-sm text-gray-600">Submit an email to see analysis results</p>
            </div>
          )}
        </div>
      </div>
    </div>
  )
}
