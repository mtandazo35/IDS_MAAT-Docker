import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { ModalApiCaida } from './componentes/ModalApiCaida'
import { Router } from './rutas/Router'
import './estilos.css'

const cliente = new QueryClient()
createRoot(document.getElementById('root')!).render(<StrictMode><QueryClientProvider client={cliente}><Router /><ModalApiCaida /></QueryClientProvider></StrictMode>)
