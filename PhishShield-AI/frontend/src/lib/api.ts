/**
 * PhishShield AI – Axios API Client
 * Centralized HTTP client with JWT auth and error handling.
 */
import axios, { AxiosError, InternalAxiosRequestConfig } from 'axios'

export const API_BASE = import.meta.env.VITE_API_URL || 'http://localhost:8000/api/v1'

export const api = axios.create({
  baseURL: API_BASE,
  timeout: 30_000,
  headers: { 'Content-Type': 'application/json' },
})

// ── Request interceptor: attach JWT ────────────────────────────────────────
api.interceptors.request.use((config: InternalAxiosRequestConfig) => {
  const token = localStorage.getItem('access_token')
  if (token && config.headers) {
    config.headers.Authorization = `Bearer ${token}`
  }
  return config
})

// ── Response interceptor: handle 401 ──────────────────────────────────────
api.interceptors.response.use(
  (response) => response,
  async (error: AxiosError) => {
    if (error.response?.status === 401) {
      // Try refresh token
      const refreshToken = localStorage.getItem('refresh_token')
      if (refreshToken && error.config && !error.config.url?.includes('/auth/refresh')) {
        try {
          const { data } = await axios.post(`${API_BASE}/auth/refresh`, {
            refresh_token: refreshToken,
          })
          localStorage.setItem('access_token', data.access_token)
          localStorage.setItem('refresh_token', data.refresh_token)
          if (error.config.headers) {
            error.config.headers.Authorization = `Bearer ${data.access_token}`
          }
          return api.request(error.config)
        } catch {
          localStorage.clear()
          window.location.href = '/login'
        }
      } else {
        localStorage.clear()
        window.location.href = '/login'
      }
    }
    return Promise.reject(error)
  }
)

// ── Typed API helpers ──────────────────────────────────────────────────────
export const authAPI = {
  login: (username: string, password: string) =>
    api.post('/auth/login', new URLSearchParams({ username, password }), {
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    }),
  register: (data: { email: string; username: string; password: string; full_name?: string }) =>
    api.post('/auth/register', data),
  logout: () => api.post('/auth/logout'),
  refresh: (refreshToken: string) => api.post('/auth/refresh', { refresh_token: refreshToken }),
  setupMFA: () => api.post('/auth/mfa/setup'),
  verifyMFA: (token: string) => api.post('/auth/mfa/verify', { token }),
  changePassword: (currentPassword: string, newPassword: string) =>
    api.post('/auth/change-password', {
      current_password: currentPassword,
      new_password: newPassword,
    }),
}

export const dashboardAPI = {
  overview: (days = 30) => api.get('/dashboard/overview', { params: { days } }),
  trends: (days = 30) => api.get('/dashboard/trends', { params: { days } }),
  heatmap: (campaignId?: string) =>
    api.get('/dashboard/campaign-heatmap', { params: campaignId ? { campaign_id: campaignId } : {} }),
  riskDistribution: () => api.get('/dashboard/risk-distribution'),
}

export const campaignAPI = {
  list: (params?: { skip?: number; limit?: number; status_filter?: string }) =>
    api.get('/campaigns', { params }),
  get: (id: string) => api.get(`/campaigns/${id}`),
  create: (data: Record<string, unknown>) => api.post('/campaigns', data),
  addTargets: (id: string, targets: unknown[]) =>
    api.post(`/campaigns/${id}/targets`, targets),
  launch: (id: string) => api.post(`/campaigns/${id}/launch`),
  stats: (id: string) => api.get(`/campaigns/${id}/stats`),
  delete: (id: string) => api.delete(`/campaigns/${id}`),
  exportPDF: (id: string) =>
    api.get(`/reports/campaign/${id}/pdf`, { responseType: 'blob' }),
  exportExcel: (id: string) =>
    api.get(`/reports/campaign/${id}/excel`, { responseType: 'blob' }),
  exportCSV: (id: string) =>
    api.get(`/reports/campaign/${id}/csv`, { responseType: 'blob' }),
}

export const emailAPI = {
  analyze: (data: Record<string, unknown>) => api.post('/analyze/email', data),
  uploadEml: (file: File) => {
    const form = new FormData()
    form.append('file', file)
    return api.post('/analyze/email/upload', form, {
      headers: { 'Content-Type': 'multipart/form-data' },
    })
  },
  getScan: (id: string) => api.get(`/analyze/email/${id}`),
}

export const urlAPI = {
  analyze: (data: Record<string, unknown>) => api.post('/analyze/url', data),
  bulk: (urls: string[]) => api.post('/analyze/url/bulk', { urls }),
  getScan: (id: string) => api.get(`/analyze/url/${id}`),
}

export const attachmentAPI = {
  scan: (file: File) => {
    const form = new FormData()
    form.append('file', file)
    return api.post('/analyze/attachment', form, {
      headers: { 'Content-Type': 'multipart/form-data' },
    })
  },
  getScan: (id: string) => api.get(`/analyze/attachment/${id}`),
}

export const threatIntelAPI = {
  lookupURL: (url: string) => api.get('/threat-intel/lookup/url', { params: { url } }),
  lookupDomain: (domain: string) => api.get('/threat-intel/lookup/domain', { params: { domain } }),
  lookupIP: (ip: string) => api.get('/threat-intel/lookup/ip', { params: { ip } }),
  lookupHash: (hash: string) => api.get('/threat-intel/lookup/hash', { params: { hash_value: hash } }),
  summary: () => api.get('/threat-intel/summary'),
}

export const assistantAPI = {
  chat: (data: { message: string; history?: unknown[]; context_type?: string }) =>
    api.post('/assistant/chat', data),
  suggestions: (topic?: string) =>
    api.get('/assistant/suggestions', { params: topic ? { topic } : {} }),
  analyzeText: (text: string) =>
    api.post('/assistant/analyze-text', null, { params: { text } }),
}

export const usersAPI = {
  me: () => api.get('/users/me'),
  list: (params?: Record<string, unknown>) => api.get('/users', { params }),
  update: (id: string, data: Record<string, unknown>) => api.put(`/users/${id}`, data),
  delete: (id: string) => api.delete(`/users/${id}`),
}

export const notificationsAPI = {
  test: (channel: string, recipient?: string, message?: string) =>
    api.post('/notifications/test', { channel, recipient, message }),
  history: (params?: Record<string, unknown>) => api.get('/notifications/history', { params }),
}
