/**
 * PhishShield AI – Risk Score Badge Component
 */
import clsx from 'clsx'

interface RiskBadgeProps {
  score: number
  showScore?: boolean
  size?: 'sm' | 'md' | 'lg'
}

function getRiskLevel(score: number) {
  if (score >= 0.8) return { label: 'Critical', color: 'badge-critical' }
  if (score >= 0.6) return { label: 'High', color: 'badge-high' }
  if (score >= 0.4) return { label: 'Medium', color: 'badge-medium' }
  if (score >= 0.2) return { label: 'Low', color: 'badge-low' }
  return { label: 'Clean', color: 'bg-green-900/50 text-green-400 border border-green-800 px-2 py-0.5 rounded-full text-xs font-medium' }
}

export default function RiskBadge({ score, showScore = true, size = 'md' }: RiskBadgeProps) {
  const { label, color } = getRiskLevel(score)
  return (
    <span className={clsx(color, size === 'lg' ? 'px-3 py-1 text-sm' : '')}>
      {label}{showScore && ` (${(score * 100).toFixed(0)}%)`}
    </span>
  )
}

export function RiskGauge({ score }: { score: number }) {
  const { label } = getRiskLevel(score)
  const pct = Math.round(score * 100)
  const color = score >= 0.8 ? '#ef4444' : score >= 0.6 ? '#f97316' : score >= 0.4 ? '#eab308' : '#22c55e'

  return (
    <div className="flex flex-col items-center">
      <div className="relative h-24 w-24">
        <svg viewBox="0 0 36 36" className="h-full w-full -rotate-90">
          <circle cx="18" cy="18" r="15.9" fill="none" stroke="#1f2937" strokeWidth="3" />
          <circle
            cx="18" cy="18" r="15.9" fill="none"
            stroke={color} strokeWidth="3"
            strokeDasharray={`${pct} ${100 - pct}`}
            strokeLinecap="round"
          />
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center rotate-90">
          <span className="text-xl font-bold text-white">{pct}%</span>
        </div>
      </div>
      <span className="mt-1 text-xs text-gray-400">{label}</span>
    </div>
  )
}
