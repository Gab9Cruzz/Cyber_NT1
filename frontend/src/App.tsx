import { lazy } from 'react'
import { BrowserRouter, Navigate, Route, Routes } from 'react-router'
import AuthProvider from './auth/AuthProvider.tsx'
import { useAuth } from './auth/context.ts'
import ChangePasswordForm from './components/ChangePasswordForm.tsx'
import Layout from './components/Layout.tsx'
import { Loading } from './components/StateViews.tsx'
import LoginPage from './pages/LoginPage.tsx'

// Cada sección se descarga al visitarla por primera vez (los gráficos pesan).
const AlertsPage = lazy(() => import('./pages/AlertsPage.tsx'))
const ConnectionsPage = lazy(() => import('./pages/ConnectionsPage.tsx'))
const DashboardPage = lazy(() => import('./pages/DashboardPage.tsx'))
const DetectionPage = lazy(() => import('./pages/DetectionPage.tsx'))
const DevicesPage = lazy(() => import('./pages/DevicesPage.tsx'))
const MonitorPage = lazy(() => import('./pages/MonitorPage.tsx'))
const ReportsPage = lazy(() => import('./pages/ReportsPage.tsx'))
const SettingsPage = lazy(() => import('./pages/SettingsPage.tsx'))
const TrafficPage = lazy(() => import('./pages/TrafficPage.tsx'))

function ForcedPasswordChange() {
  const { logout } = useAuth()
  return (
    <main className="flex min-h-screen items-center justify-center p-6">
      <section className="w-full max-w-sm rounded-lg border border-soc-border bg-soc-panel p-6 shadow-lg">
        <h1 className="text-lg font-semibold text-soc-text">Cambia la contraseña inicial</h1>
        <p className="mb-4 mt-1 text-sm text-soc-muted">
          Por seguridad, la contraseña generada al instalar debe sustituirse antes de usar el panel.
        </p>
        <ChangePasswordForm />
        <button type="button" onClick={() => logout()} className="mt-4 text-xs text-soc-muted hover:text-soc-text">
          Cerrar sesión
        </button>
      </section>
    </main>
  )
}

export function AppRoutes() {
  const { status, user } = useAuth()
  if (status === 'checking') return <Loading label="Comprobando sesión…" />
  if (status === 'anonymous' || !user) return <LoginPage />
  if (user.must_change_password) return <ForcedPasswordChange />
  return (
    <Routes>
      <Route element={<Layout />}>
        <Route index element={<DashboardPage />} />
        <Route path="monitor" element={<MonitorPage />} />
        <Route path="traffic" element={<TrafficPage />} />
        <Route path="devices" element={<DevicesPage />} />
        <Route path="detection" element={<DetectionPage />} />
        <Route path="alerts" element={<AlertsPage />} />
        <Route path="connections" element={<ConnectionsPage />} />
        <Route path="reports" element={<ReportsPage />} />
        <Route path="settings" element={<SettingsPage />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Route>
    </Routes>
  )
}

export default function App() {
  return (
    <BrowserRouter>
      <AuthProvider>
        <AppRoutes />
      </AuthProvider>
    </BrowserRouter>
  )
}
