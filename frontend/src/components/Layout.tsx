import { Suspense, useState } from 'react'
import { NavLink, Outlet, useLocation } from 'react-router'
import { useAuth } from '../auth/context.ts'
import { Loading } from './StateViews.tsx'

const NAV_ITEMS = [
  { to: '/', label: 'Dashboard', icon: '◧' },
  { to: '/monitor', label: 'Monitor en vivo', icon: '◉' },
  { to: '/traffic', label: 'Analítica de tráfico', icon: '▤' },
  { to: '/devices', label: 'Dispositivos', icon: '▣' },
  { to: '/detection', label: 'Detección de amenazas', icon: '◎' },
  { to: '/alerts', label: 'Alertas de seguridad', icon: '⚠' },
  { to: '/connections', label: 'Historial de conexiones', icon: '⇄' },
  { to: '/reports', label: 'Informes', icon: '▦' },
  { to: '/settings', label: 'Configuración', icon: '⚙' },
] as const

export default function Layout() {
  const { user, logout } = useAuth()
  const [open, setOpen] = useState(false)
  const location = useLocation()
  const [lastPath, setLastPath] = useState(location.pathname)
  // Cierra el menú móvil al navegar (sin efecto: se ajusta durante el render).
  if (lastPath !== location.pathname) {
    setLastPath(location.pathname)
    setOpen(false)
  }

  return (
    <div className="min-h-screen lg:flex">
      <header className="flex items-center justify-between border-b border-soc-border bg-soc-panel px-4 py-3 lg:hidden">
        <span className="font-semibold tracking-wide text-soc-accent">NetSentinel</span>
        <button
          type="button"
          aria-expanded={open}
          aria-controls="sidebar"
          onClick={() => setOpen((v) => !v)}
          className="rounded border border-soc-border px-2 py-1 text-sm"
        >
          {open ? 'Cerrar' : 'Menú'}
        </button>
      </header>

      <aside
        id="sidebar"
        className={`${open ? 'block' : 'hidden'} border-b border-soc-border bg-soc-panel lg:sticky lg:top-0 lg:block lg:h-screen lg:w-60 lg:shrink-0 lg:border-r lg:border-b-0`}
      >
        <div className="hidden px-5 py-5 lg:block">
          <p className="text-lg font-semibold tracking-wide text-soc-accent">NetSentinel</p>
          <p className="text-xs text-soc-muted">Centro de monitoreo</p>
        </div>
        <nav aria-label="Secciones" className="px-2 py-2 lg:py-0">
          <ul className="space-y-0.5">
            {NAV_ITEMS.map((item) => (
              <li key={item.to}>
                <NavLink
                  to={item.to}
                  end={item.to === '/'}
                  className={({ isActive }) =>
                    `flex items-center gap-3 rounded-md px-3 py-2 text-sm ${
                      isActive
                        ? 'bg-soc-accent/15 text-soc-accent'
                        : 'text-soc-text/80 hover:bg-soc-border/50 hover:text-soc-text'
                    }`
                  }
                >
                  <span aria-hidden="true" className="w-4 text-center">
                    {item.icon}
                  </span>
                  {item.label}
                </NavLink>
              </li>
            ))}
          </ul>
        </nav>
        <div className="border-t border-soc-border px-5 py-4 text-xs text-soc-muted lg:absolute lg:bottom-0 lg:w-60">
          <p>
            Sesión: <span className="text-soc-text">{user?.username}</span>
          </p>
          <button type="button" onClick={() => logout()} className="mt-2 text-soc-accent hover:underline">
            Cerrar sesión
          </button>
        </div>
      </aside>

      <main className="min-w-0 flex-1 p-4 lg:p-8">
        <Suspense fallback={<Loading label="Cargando sección…" />}>
          <Outlet />
        </Suspense>
      </main>
    </div>
  )
}
