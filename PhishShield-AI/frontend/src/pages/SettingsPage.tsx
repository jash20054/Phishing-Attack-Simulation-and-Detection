/**
 * PhishShield AI – Settings Page
 */
import { useState } from 'react'
import { Settings, Bell, Shield, Key, User } from 'lucide-react'
import { authAPI, notificationsAPI } from '../lib/api'
import { useAuthStore } from '../store/authStore'
import toast from 'react-hot-toast'

export default function SettingsPage() {
  const { user } = useAuthStore()
  const [oldPw, setOldPw] = useState('')
  const [newPw, setNewPw] = useState('')
  const [testChannel, setTestChannel] = useState('slack')
  const [testLoading, setTestLoading] = useState(false)

  const handleChangePassword = async (e: React.FormEvent) => {
    e.preventDefault()
    try {
      await authAPI.changePassword(oldPw, newPw)
      toast.success('Password changed successfully')
      setOldPw(''); setNewPw('')
    } catch {
      toast.error('Failed to change password. Check current password.')
    }
  }

  const handleTestNotification = async () => {
    setTestLoading(true)
    try {
      await notificationsAPI.test(testChannel, undefined, 'PhishShield AI test notification')
      toast.success(`Test notification sent to ${testChannel}`)
    } catch {
      toast.error('Notification test failed. Check configuration.')
    } finally {
      setTestLoading(false)
    }
  }

  return (
    <div className="space-y-6 max-w-2xl">
      <div className="flex items-center gap-3">
        <div className="p-2 bg-gray-700/50 rounded-lg"><Settings className="h-5 w-5 text-gray-400" /></div>
        <h1 className="text-xl font-bold text-white">Settings</h1>
      </div>

      {/* Profile */}
      <div className="card">
        <div className="flex items-center gap-2 mb-4">
          <User className="h-4 w-4 text-blue-400" />
          <h2 className="text-sm font-semibold text-white">Profile</h2>
        </div>
        <div className="space-y-2">
          <div className="flex justify-between text-sm">
            <span className="text-gray-500">Username</span>
            <span className="text-gray-200">{user?.username || '—'}</span>
          </div>
          <div className="flex justify-between text-sm">
            <span className="text-gray-500">Email</span>
            <span className="text-gray-200">{user?.email || '—'}</span>
          </div>
          <div className="flex justify-between text-sm">
            <span className="text-gray-500">Role</span>
            <span className="text-gray-200">{user?.role?.name || 'User'}</span>
          </div>
        </div>
      </div>

      {/* Change password */}
      <div className="card">
        <div className="flex items-center gap-2 mb-4">
          <Key className="h-4 w-4 text-yellow-400" />
          <h2 className="text-sm font-semibold text-white">Change Password</h2>
        </div>
        <form onSubmit={handleChangePassword} className="space-y-3">
          <div>
            <label className="label">Current Password</label>
            <input
              type="password"
              value={oldPw}
              onChange={(e) => setOldPw(e.target.value)}
              className="input"
              placeholder="••••••••"
            />
          </div>
          <div>
            <label className="label">New Password</label>
            <input
              type="password"
              value={newPw}
              onChange={(e) => setNewPw(e.target.value)}
              className="input"
              placeholder="••••••••"
              minLength={8}
            />
          </div>
          <button type="submit" className="btn-primary">Update Password</button>
        </form>
      </div>

      {/* MFA */}
      <div className="card">
        <div className="flex items-center gap-2 mb-4">
          <Shield className="h-4 w-4 text-green-400" />
          <h2 className="text-sm font-semibold text-white">Multi-Factor Authentication</h2>
        </div>
        <p className="text-sm text-gray-500 mb-3">
          Enable TOTP-based MFA with any authenticator app (Google Authenticator, Authy, etc.)
        </p>
        <button
          onClick={async () => {
            try {
              const { data } = await authAPI.setupMFA()
              toast.success('Scan the QR code with your authenticator app')
              console.log('MFA Setup URI:', data.provisioning_uri)
            } catch {
              toast.error('MFA setup failed')
            }
          }}
          className="btn-secondary"
        >
          Setup MFA
        </button>
      </div>

      {/* Notifications */}
      <div className="card">
        <div className="flex items-center gap-2 mb-4">
          <Bell className="h-4 w-4 text-indigo-400" />
          <h2 className="text-sm font-semibold text-white">Notification Channels</h2>
        </div>
        <p className="text-sm text-gray-500 mb-3">Test configured notification channels. Configure API keys in .env file.</p>
        <div className="flex gap-3">
          <select
            value={testChannel}
            onChange={(e) => setTestChannel(e.target.value)}
            className="input w-auto"
          >
            {['slack', 'teams', 'telegram', 'discord', 'email'].map((c) => (
              <option key={c} value={c}>{c.charAt(0).toUpperCase() + c.slice(1)}</option>
            ))}
          </select>
          <button onClick={handleTestNotification} disabled={testLoading} className="btn-primary">
            {testLoading ? 'Sending...' : 'Send Test'}
          </button>
        </div>
      </div>
    </div>
  )
}
