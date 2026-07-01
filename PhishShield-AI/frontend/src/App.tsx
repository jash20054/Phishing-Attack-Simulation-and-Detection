/**
 * PhishShield AI – Root Application Component
 * Handles routing and authentication guard.
 */
import { Routes, Route, Navigate } from 'react-router-dom'
import { useAuthStore } from './store/authStore'
import Layout from './components/Layout'
import LoginPage from './pages/LoginPage'
import DashboardPage from './pages/DashboardPage'
import CampaignsPage from './pages/CampaignsPage'
import EmailAnalysisPage from './pages/EmailAnalysisPage'
import URLAnalysisPage from './pages/URLAnalysisPage'
import AttachmentScanPage from './pages/AttachmentScanPage'
import ThreatIntelPage from './pages/ThreatIntelPage'
import AssistantPage from './pages/AssistantPage'
import ReportsPage from './pages/ReportsPage'
import SettingsPage from './pages/SettingsPage'

function RequireAuth({ children }: { children: React.ReactNode }) {
  const isAuthenticated = useAuthStore((s) => s.isAuthenticated)
  return isAuthenticated ? <>{children}</> : <Navigate to="/login" replace />
}

export default function App() {
  return (
    <Routes>
      <Route path="/login" element={<LoginPage />} />
      <Route
        path="/"
        element={
          <RequireAuth>
            <Layout />
          </RequireAuth>
        }
      >
        <Route index element={<Navigate to="/dashboard" replace />} />
        <Route path="dashboard" element={<DashboardPage />} />
        <Route path="campaigns" element={<CampaignsPage />} />
        <Route path="email-analysis" element={<EmailAnalysisPage />} />
        <Route path="url-analysis" element={<URLAnalysisPage />} />
        <Route path="attachment-scan" element={<AttachmentScanPage />} />
        <Route path="threat-intel" element={<ThreatIntelPage />} />
        <Route path="assistant" element={<AssistantPage />} />
        <Route path="reports" element={<ReportsPage />} />
        <Route path="settings" element={<SettingsPage />} />
      </Route>
      <Route path="*" element={<Navigate to="/dashboard" replace />} />
    </Routes>
  )
}
