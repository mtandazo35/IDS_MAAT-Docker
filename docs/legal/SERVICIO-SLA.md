# Acuerdo de servicio y soporte

> **BORRADOR. No está en vigor.** Propuesta técnica para que la revise un abogado y la apruebe el titular. Los valores
> entre corchetes no están medidos: no los prometa hasta tener datos de al menos un mes.

## Qué se ofrece

Un sistema que detecta y ayuda a bloquear ataques y equipos infectados, con su mantenimiento y soporte. **No promete
detectar todos los ataques ni que no haya falsos positivos.**

## Qué se mide

| Indicador | Dónde se ve | Objetivo |
|---|---|---|
| Panel disponible | Comprobación externa | [99,5 % al mes] |
| Sensor de cada punto en marcha | Puntos | [99 % al mes] |
| Tráfico descartado por el sensor | Ficha del punto | [menos del 1 %] |
| Retraso de un evento hasta el panel | Ficha del punto | [menos de 5 minutos] |
| Antigüedad de las reglas | Ajustes › Reglas de Suricata | [menos de 48 horas] |
| Último respaldo correcto | `ids-orq seguridad` | [menos de 48 horas] |

No cuentan como fallo del servicio: el corte de internet del cliente, su router o su espejo, los servicios de terceros,
ni el mantenimiento avisado.

## Soporte

| Gravedad | Ejemplo | Primera respuesta | Trabajo |
|---|---|---|---|
| Alta | Un bloqueo corta a abonados legítimos; datos expuestos | [1 hora, todos los días] | Continuo hasta contenerlo |
| Media | Un punto sin recibir tráfico; sin avisos | [4 horas laborables] | Mismo día laborable |
| Baja | Dudas, informes, cambios | [2 días laborables] | Planificado |

Canal: [correo o portal]. Cada caso lleva número, cliente, servidor, fechas, quién lo atendió y la solución. **Nunca se
piden contraseñas.** Para empezar basta el archivo de diagnóstico (Ajustes › Actualizar el panel), que no lleva IP ni nombres.

## Mantenimiento

Avisado con [48] horas y en horario de poco tráfico. Antes de actualizar se hace un respaldo; si el sistema no queda
sano, se vuelve a la versión anterior. Las correcciones de seguridad urgentes pueden avisarse con menos tiempo.

## Qué mirar en cada caso

| Síntoma | Primer paso | Si no se arregla |
|---|---|---|
| Abonado cortado por error | Quitarlo de Cuarentena y añadirlo a Exclusiones | Pausar los bloqueos del punto |
| Punto sin eventos | Puntos: ¿túnel conectado?, ¿llega el espejo? | [OPERACION.md](../OPERACION.md) §2 |
| El panel no abre | Consola del proveedor: `ids-orq estado` | [OPERACION.md](../OPERACION.md) §4 |
| Falla una actualización | Volver a la versión anterior | [ACTUALIZACIONES.md](../ACTUALIZACIONES.md) §5 |
| Servidor perdido | Restaurar en uno nuevo | [OPERACION.md](../OPERACION.md) §3.3 |

La detección y el DNS siguen funcionando aunque el panel no abra.

## Prueba de recuperación

Cada [seis meses] se restaura un respaldo en otra máquina y se anota cuánto tardó. Sin esa prueba no se puede prometer
un tiempo de recuperación.

## Alta y baja

En [VENTA-Y-LICENCIAS.md](../VENTA-Y-LICENCIAS.md). La baja nunca borra registros sin la confirmación escrita del cliente
ni limita lo que permiten las licencias de los programas libres.
