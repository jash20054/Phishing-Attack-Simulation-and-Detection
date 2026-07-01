/**
 * PhishShield AI – SOC Dashboard Page
 * Real-time metrics, trend charts, and risk distribution.
 */
import { useQuery } from '@tanstack/react-query'
import {
  Chart as ChartJS,
  CategoryScale, LinearScale, BarElement,
  LineElement, PointElement, ArcElement,
  Title, Tooltip, Legend, Filler
} from 'chart.js'
import { Line, Bar, Doughnut } from 'react-chartjs-2'
import { dashboardAPI } from '../lib/api'
import {
  Shield, Mail, Link, Paperclip,
  TrendingUp, AlertTriangle, Activity, Target
} from 'lucide-react'

ChartJS.register(
  CategoryScale, LinearScale, BarElement,
  LineElement, PointElement, ArcElement,
  Title, Tooltip, Legend, Filler
)

const chartDefaults = {
  responsive: true,
  maintainAspectRatio: false,
  plugins: {
    legend: { labels: { color: '#9ca3af', font: { size: 11 } } },
  },
  scales: {
    x: { ticks: { color: '#6b7280' }, grid: { color: '#1f2937' } },
    y: { ticks: { color: '#6b7280' }, grid: { color: '#1f2937' } },
  },
}

function StatCard({
  icon: Icon,
  label,
  value,
  sub,
  color = 'blue',
}: {
  icon: React.ElementType
  label: string
  value: string | number
  sub?: string
  color?: string
}) {
  const colors: Record<string, string> = {
    blue: 'bg-blue-600/20 text-blue-400',
    red: 'bg-red-600/20 text-red-400',
    green: 'bg-green-600/20 text-green-400',
    orange: 'bg-orange-600/20 text-orange-400',
  }
  return (
    <div className="card">
      <div className="flex items-start justify-between">
        <div>
          <p className="text-xs text-gray-500 mb-1">{label}</p>
          <p className="text-2xl font-bold text-white">{value}</p>
          {sub && <p className="text-xs text-gray-500 mt-1">{sub}</p>}
        </div>
        <div className={`p-2.5 rounded-lg ${colors[color] || colors.blue}`}>
          <Icon className="h-5 w-5" />
        </div>
      </div>
    </div>
  )
}

export default function DashboardPage() {
  const { data: overview, isLoading: loadingOverview } = useQuery({
    queryKey: ['dashboard-overview'],
    queryFn: () => dashboardAPI.overview(30).then((r) => r.data),
    refetchInterval: 60_000,
  })

  const { data: trends, isLoading: loadingTrends } = useQuery({
    queryKey: ['dashboard-trends'],
    queryFn: () => dashboardAPI.trends(30).then((r) => r.data),
    refetchInterval: 120_000,
  })

  const { data: riskDist } = useQuery({
    queryKey: ['risk-distribution'],
    queryFn: () => dashboardAPI.riskDistribution().then((r) => r.data),
  })

  const emailTrends = trends?.email_trends || []

  const lineData = {
    labels: emailTrends.map((t: { date: string }) => t.date),
    datasets: [
      {
        label: 'Total Scans',
        data: emailTrends.map((t: { total: number }) => t.total),
        borderColor: '#3b82f6',
        backgroundColor: 'rgba(59,130,246,0.1)',
        fill: true,
        tension: 0.4,
      },
      {
        label: 'Phishing Detected',
        data: emailTrends.map((t: { phishing: number }) => t.phishing),
        borderColor: '#ef4444',
        backgroundColor: 'rgba(239,68,68,0.1)',
        fill: true,
        tension: 0.4,
      },
    ],
  }

  const distLabels = riskDist?.distribution?.map((d: { label: string }) => d.label) || []
  const barData = {
    labels: distLabels,
    datasets: [
      {
        label: 'Email',
        data: riskDist?.distribution?.map((d: { email: number }) => d.email) || [],
        backgroundColor: 'rgba(59,130,246,0.7)',
      },
      {
        label: 'URL',
        data: riskDist?.distribution?.map((d: { url: number }) => d.url) || [],
        backgroundColor: 'rgba(168,85,247,0.7)',
      },
      {
        label: 'Attachment',
        data: riskDist?.distribution?.map((d: { attachment: number }) => d.attachment) || [],
        backgroundColor: 'rgba(239,68,68,0.7)',
      },
    ],
  }

  const doughnutData = {
    labels: ['Benign', 'Suspicious', 'Malicious'],
    datasets: [
      {
        data: [
          (overview?.email_analysis?.total || 0) - (overview?.email_analysis?.phishing_detected || 0),
          Math.floor((overview?.email_analysis?.phishing_detected || 0) * 0.3),
          Math.ceil((overview?.email_analysis?.phishing_detected || 0) * 0.7),
        ],
        backgroundColor: ['#22c55e', '#eab308', '#ef4444'],
        borderColor: ['#15803d', '#a16207', '#b91c1c'],
        borderWidth: 1,
      },
    ],
  }

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-xl font-bold text-white">SOC Dashboard</h1>
          <p className="text-sm text-gray-500">Last 30 days • Auto-refreshes every 60s</p>
        </div>
        <div className="flex items-center gap-2 text-xs text-green-400 bg-green-900/20 px-3 py-1.5 rounded-full border border-green-800/50">
          <Activity className="h-3.5 w-3.5 animate-pulse" />
          Live Monitoring
        </div>
      </div>

      {/* Stat cards */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
        <StatCard
          icon={Mail}
          label="Email Scans (30d)"
          value={overview?.email_analysis?.total || 0}
          sub={`${overview?.email_analysis?.phishing_detected || 0} phishing detected`}
          color="blue"
        />
        <StatCard
          icon={AlertTriangle}
          label="Detection Rate"
          value={`${overview?.email_analysis?.detection_rate || 0}%`}
          sub="email phishing rate"
          color="red"
        />
        <StatCard
          icon={Link}
          label="URL Scans (30d)"
          value={overview?.url_analysis?.total || 0}
          sub={`${overview?.url_analysis?.malicious_detected || 0} malicious`}
          color="orange"
        />
        <StatCard
          icon={Target}
          label="Active Campaigns"
          value={overview?.campaigns?.active || 0}
          sub={`${overview?.campaigns?.total || 0} total campaigns`}
          color="green"
        />
      </div>

      {/* Charts row */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        {/* Trend chart */}
        <div className="lg:col-span-2 card">
          <div className="card-header">
            <div className="flex items-center gap-2">
              <TrendingUp className="h-4 w-4 text-blue-400" />
              <h2 className="text-sm font-semibold text-white">Detection Trends</h2>
            </div>
          </div>
          <div className="h-56">
            {loadingTrends ? (
              <div className="h-full flex items-center justify-center text-gray-600 text-sm">
                Loading...
              </div>
            ) : (
              <Line data={lineData} options={chartDefaults as Parameters<typeof Line>[0]['options']} />
            )}
          </div>
        </div>

        {/* Doughnut */}
        <div className="card">
          <div className="card-header">
            <div className="flex items-center gap-2">
              <Shield className="h-4 w-4 text-blue-400" />
              <h2 className="text-sm font-semibold text-white">Email Verdicts</h2>
            </div>
          </div>
          <div className="h-56">
            <Doughnut
              data={doughnutData}
              options={{ ...chartDefaults, scales: undefined } as Parameters<typeof Doughnut>[0]['options']}
            />
          </div>
        </div>
      </div>

      {/* Risk distribution */}
      <div className="card">
        <div className="card-header">
          <div className="flex items-center gap-2">
            <Paperclip className="h-4 w-4 text-purple-400" />
            <h2 className="text-sm font-semibold text-white">Risk Score Distribution</h2>
          </div>
        </div>
        <div className="h-48">
          <Bar data={barData} options={chartDefaults as Parameters<typeof Bar>[0]['options']} />
        </div>
      </div>

      {/* Campaign summary table */}
      <div className="card">
        <div className="card-header">
          <h2 className="text-sm font-semibold text-white">Platform Summary</h2>
        </div>
        <div className="grid grid-cols-2 md:grid-cols-4 gap-4 text-center">
          {[
            { label: 'Campaigns', value: overview?.campaigns?.total || 0, icon: '🎯' },
            { label: 'Email Threats', value: overview?.email_analysis?.phishing_detected || 0, icon: '📧' },
            { label: 'Malicious URLs', value: overview?.url_analysis?.malicious_detected || 0, icon: '🔗' },
            { label: 'Malicious Files', value: overview?.attachment_analysis?.malicious_detected || 0, icon: '📎' },
          ].map(({ label, value, icon }) => (
            <div key={label} className="bg-gray-800/50 rounded-lg p-4">
              <div className="text-2xl mb-1">{icon}</div>
              <div className="text-xl font-bold text-white">{value}</div>
              <div className="text-xs text-gray-500">{label}</div>
            </div>
          ))}
        </div>
      </div>
    </div>
  )
}
