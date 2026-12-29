# Titularidad y licencias

Qué es propio, qué es de terceros y qué falta aclarar antes de vender. Es un inventario técnico, **no un
dictamen jurídico**.

## Matriz

| Parte | Dónde | Titular | Se puede licenciar comercialmente |
|---|---|---|---|
| Panel y API | `images/panel/rootfs/usr/local/lib/ids-panel/` | Propio, por confirmar | Sí, tras resolver los puntos 1 y 2 |
| Orquestador e instalador | `orquestador/`, `install.sh` | Propio, por confirmar | Igual |
| Web | `frontend/src/` | Propio; estilo portado de RadiusControl | Igual, y resolver el punto 3 |
| Receptor TZSP y guiones de imagen | `images/*/rootfs/`, `images/vpn/tzsp/` | Propio, por confirmar | Igual |
| Mapa por países | panel y web | Propio, basado en MikroDash (MIT) | Sí, conservando su aviso |
| Suricata, OpenVPN y demás paquetes | dentro de las imágenes | Terceros | Se distribuyen con su licencia; no se cambian de licencia |
| Reglas y listas de amenazas | se descargan en cada servidor | Terceros | Ver [THREAT-FEEDS-LICENSES.md](THREAT-FEEDS-LICENSES.md) |
| Base DB-IP Lite | imagen del panel | DB-IP | CC-BY-4.0: exige un enlace visible (pie de la web) |
| Logo e icono | `frontend/public/logo.png`, `favicon.png` | **OISF (Suricata)** | **No: hay que sustituirlos** |

El detalle de terceros está en [THIRD-PARTY-NOTICES.md](../../THIRD-PARTY-NOTICES.md).

## Por resolver

1. **Titular único.** El historial tiene más de un autor. Quien venda necesita la titularidad o una cesión por
   escrito de cada uno, también si trabaja para la empresa.
2. **Origen `suricata-ids-lab`.** El panel viene de ese proyecto. Confirmar que todo su código era propio.
3. **RadiusControl.** `docs/separacion/ref-radiuscontrol/` es copia de otro repositorio. Confirmar que es del
   mismo titular, y borrarla, como ya estaba previsto.
4. **Logo.** Encargar uno propio. El nombre «Suricata» solo debe usarse para decir qué motor lleva el sistema.
5. **Repositorio público sin licencia.** Verlo no da derecho a usarlo, pero el código ya está expuesto. Hacerlo
   privado sin preparar antes la migración puede romper instalaciones y actualizaciones: es el issue #27.
6. **Código fuente GPL.** Distribuir las imágenes obliga a ofrecer el código fuente exacto de Suricata, OpenVPN y
   los demás paquetes GPL. Cada versión nueva lo adjunta sola; faltan las ya publicadas:
   [GPL-SOURCE.md](GPL-SOURCE.md).
7. **Independencia del motor.** El panel habla con Suricata por archivos y sockets, como procesos separados.
   Confirmar con el abogado que eso lo deja fuera de la GPL.
