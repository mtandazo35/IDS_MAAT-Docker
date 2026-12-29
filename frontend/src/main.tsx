import '@fontsource-variable/inter'
import '@fontsource-variable/jetbrains-mono'
import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { ModalApiCaida } from './componentes/ModalApiCaida'
import { aplicarAnimaciones } from './lib/movimiento'
import { aplicarTema, leerTema } from './lib/tema'
import { precargarArranque } from './rutas/pantallas'
import { Router } from './rutas/Router'
import './estilos.css'

aplicarTema(leerTema())
aplicarAnimaciones()
if (window.location.pathname !== '/login') precargarArranque(window.location.pathname)

// Si el panel se actualizó con esta pestaña abierta, las pantallas de la versión anterior ya no existen: se recarga
// para tomar la nueva. Como mucho una vez cada 30 s, para no dar vueltas si lo que falla es la red.
window.addEventListener('vite:preloadError', (e) => {
  try {
    const ultima = Number(sessionStorage.getItem('ids-recarga') ?? 0)
    if (Date.now() - ultima < 30_000) return
    sessionStorage.setItem('ids-recarga', String(Date.now()))
  } catch {
    return
  }
  e.preventDefault()
  window.location.reload()
})

const cliente = new QueryClient({
  defaultOptions: {
    queries: {
      retry: false,
      refetchOnWindowFocus: false,
    },
  },
})

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <QueryClientProvider client={cliente}>
      <Router />
      <ModalApiCaida />
    </QueryClientProvider>
  </StrictMode>,
)
