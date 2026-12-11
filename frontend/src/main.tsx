import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import './index.css'
import StatusPage from './pages/StatusPage.tsx'

const root = document.getElementById('root')
if (!root) {
  throw new Error('No se encontró el elemento #root')
}

createRoot(root).render(
  <StrictMode>
    <StatusPage />
  </StrictMode>,
)
