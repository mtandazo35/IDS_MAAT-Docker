import * as React from 'react'
import { BrowserRouter, Navigate, Route, Routes, useLocation } from 'react-router-dom'
import { Marco } from '../componentes/ui/Marco'
import { ProveedorSesion, useSesion } from '../contexto/SesionContexto'
import { Cuarentena } from '../pantallas/Cuarentena'
import { Ajustes } from '../pantallas/Ajustes'
import { Documentacion } from '../pantallas/Documentacion'
import { EnVivo } from '../pantallas/EnVivo'
import { Exclusiones } from '../pantallas/Exclusiones'
import { Login } from '../pantallas/Login'
import { OperacionPunto } from '../pantallas/OperacionPunto'
import { PuntoFicha } from '../pantallas/PuntoFicha'
import { Puntos } from '../pantallas/Puntos'
import { Reputacion } from '../pantallas/Reputacion'
import { Conducta } from '../pantallas/Conducta'
import { Detalle } from '../pantallas/Detalle'
import { Dns } from '../pantallas/Dns'
import { Eventos } from '../pantallas/Eventos'
import { Historico } from '../pantallas/Historico'
import { TopOrigenes } from '../pantallas/TopOrigenes'
import { Registro } from '../pantallas/Registro'

function RutaProtegida({ children }: { children: React.ReactNode }) {
  const { sesion, cargando } = useSesion()
  const location = useLocation()

  if (cargando) {
    return (
      <div className="grid min-h-screen place-items-center text-sm text-ink-2">
        Cargando sesión…
      </div>
    )
  }

  if (!sesion) {
    const destino = `${location.pathname}${location.search}`
    const volver = destino && destino !== '/' ? `?volver=${encodeURIComponent(destino)}` : ''
    return <Navigate to={`/login${volver}`} replace />
  }

  return <Marco>{children}</Marco>
}

export function RutasAplicacion() {
  return (
    <ProveedorSesion>
      <Routes>
        <Route path="/login" element={<Login />} />
        <Route
          path="/"
          element={
            <RutaProtegida>
              <EnVivo />
            </RutaProtegida>
          }
        />
        <Route
          path="/top"
          element={
            <RutaProtegida>
              <TopOrigenes />
            </RutaProtegida>
          }
        />
        <Route
          path="/detalle"
          element={
            <RutaProtegida>
              <Detalle />
            </RutaProtegida>
          }
        />
        <Route
          path="/cuarentena"
          element={
            <RutaProtegida>
              <Cuarentena />
            </RutaProtegida>
          }
        />
        <Route
          path="/reputacion"
          element={
            <RutaProtegida>
              <Reputacion />
            </RutaProtegida>
          }
        />
        <Route
          path="/historico"
          element={
            <RutaProtegida>
              <Historico />
            </RutaProtegida>
          }
        />
        <Route
          path="/conducta"
          element={
            <RutaProtegida>
              <Conducta />
            </RutaProtegida>
          }
        />
        <Route
          path="/eventos"
          element={
            <RutaProtegida>
              <Eventos />
            </RutaProtegida>
          }
        />
        <Route
          path="/exclusiones"
          element={
            <RutaProtegida>
              <Exclusiones />
            </RutaProtegida>
          }
        />
        <Route
          path="/puntos"
          element={
            <RutaProtegida>
              <Puntos />
            </RutaProtegida>
          }
        />
        <Route
          path="/dns"
          element={
            <RutaProtegida>
              <Dns />
            </RutaProtegida>
          }
        />
        <Route
          path="/puntos/operaciones/:opId"
          element={
            <RutaProtegida>
              <OperacionPunto />
            </RutaProtegida>
          }
        />
        <Route
          path="/puntos/:pid"
          element={
            <RutaProtegida>
              <PuntoFicha />
            </RutaProtegida>
          }
        />
        <Route
          path="/registro"
          element={
            <RutaProtegida>
              <Registro />
            </RutaProtegida>
          }
        />
        {/* las direcciones de las antiguas pantallas Accesos y Bitácora llevan al Registro, como antes */}
        <Route path="/log" element={<Navigate to="/registro?tipo=accesos" replace />} />
        <Route path="/bitacora" element={<Navigate to="/registro" replace />} />
        <Route
          path="/ajustes/*"
          element={
            <RutaProtegida>
              <Ajustes />
            </RutaProtegida>
          }
        />
        <Route
          path="/documentacion"
          element={
            <RutaProtegida>
              <Documentacion />
            </RutaProtegida>
          }
        />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </ProveedorSesion>
  )
}

export function Router() {
  return (
    <BrowserRouter>
      <RutasAplicacion />
    </BrowserRouter>
  )
}
