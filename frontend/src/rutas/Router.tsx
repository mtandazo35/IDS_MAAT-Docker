import { BrowserRouter, Route, Routes } from 'react-router-dom'
import { Inicio } from './Inicio'
export function Router() {
  return <BrowserRouter basename="/app"><Routes><Route path="/" element={<Inicio />} /><Route path="*" element={<main><h1>Página no encontrada</h1></main>} /></Routes></BrowserRouter>
}
