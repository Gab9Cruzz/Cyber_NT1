import { useCallback, useEffect, useMemo, useState, type ReactNode } from 'react'
import {
  changePassword as apiChangePassword,
  fetchMe,
  login as apiLogin,
  setUnauthorizedHandler,
  tokenStore,
  type User,
} from '../services/api.ts'
import { AuthContext, type AuthContextValue, type AuthStatus } from './context.ts'

export default function AuthProvider({ children }: { children: ReactNode }) {
  const [status, setStatus] = useState<AuthStatus>(() => (tokenStore.get() ? 'checking' : 'anonymous'))
  const [user, setUser] = useState<User | null>(null)
  const [notice, setNotice] = useState<string | null>(null)

  const logout = useCallback((message?: string) => {
    tokenStore.clear()
    setUser(null)
    setNotice(message ?? null)
    setStatus('anonymous')
  }, [])

  useEffect(() => {
    setUnauthorizedHandler(() => logout('La sesión ha caducado. Vuelve a iniciar sesión.'))
    return () => setUnauthorizedHandler(null)
  }, [logout])

  // Al recargar la página, valida el token guardado.
  useEffect(() => {
    if (status !== 'checking') return
    const controller = new AbortController()
    fetchMe(controller.signal)
      .then((me) => {
        setUser(me)
        setStatus('authenticated')
      })
      .catch(() => {
        if (!controller.signal.aborted) logout()
      })
    return () => controller.abort()
  }, [status, logout])

  const login = useCallback(async (username: string, password: string) => {
    const token = await apiLogin(username, password)
    tokenStore.set(token.access_token)
    const me = await fetchMe()
    setNotice(null)
    setUser(me)
    setStatus('authenticated')
  }, [])

  const changePassword = useCallback(async (current: string, next: string) => {
    const token = await apiChangePassword(current, next)
    tokenStore.set(token.access_token) // el token anterior ya no es válido
    setUser(await fetchMe())
  }, [])

  const value = useMemo<AuthContextValue>(
    () => ({ status, user, notice, login, logout, changePassword }),
    [status, user, notice, login, logout, changePassword],
  )
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>
}
