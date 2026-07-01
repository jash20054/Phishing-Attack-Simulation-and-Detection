/**
 * PhishShield AI – Attachment Scanner Page
 */
import { useState } from 'react'
import { useDropzone } from 'react-dropzone'
import { Paperclip, AlertTriangle, CheckCircle, Shield } from 'lucide-react'
import { attachmentAPI } from '../lib/api'
import { RiskGauge } from '../components/RiskBadge'
import toast from 'react-hot-toast'
import clsx from 'clsx'

interface ScanResult {
  scan_id: string
  filename: string
  risk_score: number
  is_malicious: boolean
  has_macros: boolean
  has_obfuscation: boolean
  has_embedded_url: boolean
  yara_matches: string[]
  virustotal_positives: number | null
  extracted_urls: string[]
  recommendations: string[]
}

const ACCEPTED_TYPES: Record<string, string[]> = {
  'application/pdf': ['.pdf'],
  'application/vnd.openxmlformats-officedocument.wordprocessingml.document': ['.docx'],
  'application/vnd.ms-excel': ['.xls'],
  'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet': ['.xlsx'],
  'application/zip': ['.zip'],
  'application/x-rar-compressed': ['.rar'],
  'application/javascript': ['.js'],
  'application/octet-stream': ['.exe', '.bat', '.ps1'],
}

export default function AttachmentScanPage() {
  const [result, setResult] = useState<ScanResult | null>(null)
  const [loading, setLoading] = useState(false)
  const [filename, setFilename] = useState<string | null>(null)

  const { getRootProps, getInputProps, isDragActive } = useDropzone({
    accept: ACCEPTED_TYPES,
    maxFiles: 1,
    maxSize: 52428800,
    onDrop: async (files, rejected) => {
      if (rejected.length > 0) {
        toast.error('File type not supported or too large (max 50MB)')
        return
      }
      if (!files[0]) return
      setFilename(files[0].name)
      setLoading(true)
      try {
        const { data: res } = await attachmentAPI.scan(files[0])
        setResult(res)
        toast.success(`Scan complete: ${files[0].name}`)
      } catch {
        toast.error('Scan failed. Please try again.')
      } finally {
        setLoading(false)
      }
    },
  })

  return (
    <div className="space-y-6 max-w-5xl">
      <div className="flex items-center gap-3">
        <div className="p-2 bg-orange-600/20 rounded-lg"><Paperclip className="h-5 w-5 text-orange-400" /></div>
        <div>
          <h1 className="text-xl font-bold text-white">Attachment Scanner</h1>
          <p className="text-sm text-gray-500">YARA, macro, and hash-based malware detection</p>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Dropzone */}
        <div className="card">
          <div
            {...getRootProps()}
            className={clsx(
              'border-2 border-dashed rounded-xl p-12 text-center cursor-pointer transition-colors',
              isDragActive ? 'border-orange-500 bg-orange-900/10' : 'border-gray-700 hover:border-gray-600'
            )}
          >
            <input {...getInputProps()} />
            <Paperclip className="h-10 w-10 text-gray-600 mx-auto mb-3" />
            <p className="text-sm text-gray-400 mb-2">Drop file here or click to browse</p>
            <div className="flex flex-wrap gap-1.5 justify-center">
              {['.pdf', '.docx', '.xlsx', '.zip', '.rar', '.js', '.exe'].map((ext) => (
                <span key={ext} className="text-xs text-gray-600 bg-gray-800 px-2 py-0.5 rounded">{ext}</span>
              ))}
            </div>
            {loading && (
              <div className="mt-4">
                <p className="text-xs text-orange-400 mb-2">Scanning {filename}...</p>
                <div className="h-1 bg-gray-800 rounded-full overflow-hidden">
                  <div className="h-full bg-orange-500 rounded-full animate-pulse w-3/4" />
                </div>
              </div>
            )}
          </div>

          {/* YARA info */}
          <div className="mt-4 bg-gray-800/50 rounded-lg p-3">
            <p className="text-xs text-gray-500 font-medium mb-1.5">Detection Methods</p>
            <ul className="text-xs text-gray-400 space-y-1">
              {[
                'YARA rule matching (phishing, macro, obfuscation)',
                'VirusTotal hash lookup',
                'VBA macro detection in Office files',
                'Embedded URL extraction',
                'Code obfuscation analysis',
              ].map((m) => (
                <li key={m} className="flex items-start gap-1.5">
                  <CheckCircle className="h-3 w-3 text-green-500 flex-shrink-0 mt-0.5" />
                  {m}
                </li>
              ))}
            </ul>
          </div>
        </div>

        {/* Results */}
        <div className="space-y-4">
          {result ? (
            <>
              <div className="card">
                <div className="flex items-center justify-between mb-3">
                  <div>
                    <p className="text-xs text-gray-500">File</p>
                    <p className="text-sm text-white font-medium">{result.filename || filename}</p>
                  </div>
                  <span className={clsx(
                    'px-2.5 py-1 rounded-full text-xs font-bold border',
                    result.is_malicious
                      ? 'bg-red-900/50 text-red-400 border-red-800'
                      : 'bg-green-900/50 text-green-400 border-green-800'
                  )}>
                    {result.is_malicious ? '🚨 MALICIOUS' : '✅ CLEAN'}
                  </span>
                </div>
                <div className="flex justify-center mb-4">
                  <RiskGauge score={result.risk_score} />
                </div>

                <div className="grid grid-cols-2 gap-2">
                  {[
                    { label: 'Macros', value: result.has_macros },
                    { label: 'Obfuscation', value: result.has_obfuscation },
                    { label: 'Embedded URLs', value: result.has_embedded_url },
                    { label: 'YARA Match', value: result.yara_matches.length > 0 },
                  ].map(({ label, value }) => (
                    <div key={label} className="flex items-center gap-1.5 text-xs">
                      {value
                        ? <AlertTriangle className="h-3.5 w-3.5 text-red-400" />
                        : <CheckCircle className="h-3.5 w-3.5 text-green-400" />
                      }
                      <span className={value ? 'text-red-400' : 'text-green-400'}>{label}: {value ? 'Yes' : 'No'}</span>
                    </div>
                  ))}
                </div>

                {result.virustotal_positives !== null && (
                  <div className="mt-3 flex items-center gap-2 text-xs">
                    <span className="text-gray-500">VirusTotal:</span>
                    <span className={result.virustotal_positives > 0 ? 'text-red-400' : 'text-green-400'}>
                      {result.virustotal_positives} detections
                    </span>
                  </div>
                )}
              </div>

              {result.yara_matches.length > 0 && (
                <div className="card">
                  <h3 className="text-xs font-semibold text-gray-400 mb-2">YARA Rule Matches</h3>
                  {result.yara_matches.map((rule) => (
                    <span key={rule} className="inline-block mr-1.5 mb-1.5 badge-critical">{rule}</span>
                  ))}
                </div>
              )}

              {result.extracted_urls.length > 0 && (
                <div className="card">
                  <h3 className="text-xs font-semibold text-gray-400 mb-2">
                    Embedded URLs ({result.extracted_urls.length})
                  </h3>
                  <div className="space-y-1 max-h-32 overflow-y-auto">
                    {result.extracted_urls.map((url, i) => (
                      <p key={i} className="text-xs font-mono text-gray-400 break-all">{url}</p>
                    ))}
                  </div>
                </div>
              )}

              {result.recommendations.length > 0 && (
                <div className="card">
                  <h3 className="text-xs font-semibold text-gray-400 mb-2">Recommendations</h3>
                  {result.recommendations.map((r, i) => (
                    <div key={i} className="flex items-start gap-2 text-xs text-yellow-400 mb-1.5">
                      <AlertTriangle className="h-3.5 w-3.5 flex-shrink-0 mt-0.5" />
                      {r}
                    </div>
                  ))}
                </div>
              )}
            </>
          ) : (
            <div className="card flex flex-col items-center justify-center py-16 text-center">
              <Shield className="h-12 w-12 text-gray-700 mb-3" />
              <p className="text-sm text-gray-600">Upload a file to scan for malware</p>
            </div>
          )}
        </div>
      </div>
    </div>
  )
}
