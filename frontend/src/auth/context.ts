import { createContext, useContext } from 'react'
import type { User } from '../services/api.ts'

export type AuthStatus = 'checking' | 'anonymous' | 'authenticated'

export interface AuthContextValue {
  status: AuthStatus
  user: User | null
  /** Mensaje mostrado en el login cuando la sesión caduca. */
  notice: string | null
  login: (username: string, password: string) => Promise<void>
  logout: (notice?: string) => void
  changePassword: (current: string, next: string) => Promise<void>
}

export const AuthContext = createContext<AuthContextValue | null>(null)

export function useAuth(): AuthContextValue {
  const value = useContext(AuthContext)
  if (!value) throw new Error('useAuth debe usarse dentro de <AuthProvider>')
  return value
}
