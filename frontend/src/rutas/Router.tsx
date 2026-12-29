import * as React from 'react'
import { BrowserRouter, Navigate, Route, Routes, useLocation } from 'react-router-dom'
import { ProveedorSesion, useSesion } from '../contexto/SesionContexto'
import { ErrorPantalla } from '../componentes/ErrorPantalla'
import { Cargando } from '../componentes/ui/Cargando'
import { Tarjeta } from '../componentes/ui/Tarjeta'
import { Login } from '../pantallas/Login'
import {
  Ajustes,
  Ataques,
  Conducta,
  Cuarentena,
  Detalle,
  Dns,
  Documentacion,
  EnVivo,
  Eventos,
  Exclusiones,
  Historico,
  Marco,
  OperacionPunto,
  PuntoFicha,
  Puntos,
  Registro,
  Reputacion,
  TopOrigenes,
} from './pantallas'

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

  return (
    <React.Suspense fallback={<div className="grid min-h-screen place-items-center text-sm text-ink-2">Abriendo…</div>}>
      <Marco>
        <React.Suspense
          fallback={
            <Tarjeta>
              <Cargando texto="Abriendo…" />
            </Tarjeta>
          }
        >
          <ErrorPantalla clave={location.pathname}>{children}</ErrorPantalla>
        </React.Suspense>
      </Marco>
    </React.Suspense>
  )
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
          path="/ataques"
          element={
            <RutaProtegida>
              <Ataques />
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
