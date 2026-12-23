import '@fontsource-variable/inter'
import '@fontsource-variable/jetbrains-mono'
import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { ModalApiCaida } from './componentes/ModalApiCaida'
import { aplicarTema, leerTema } from './lib/tema'
import { Router } from './rutas/Router'
import './estilos.css'

aplicarTema(leerTema())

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
