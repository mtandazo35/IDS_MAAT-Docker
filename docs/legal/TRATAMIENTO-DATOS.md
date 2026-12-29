# Tratamiento de datos personales

> **BORRADOR. No está en vigor.** Propuesta técnica para que la revise un abogado ecuatoriano y la apruebe el titular.
> Lo que va entre corchetes está por decidir. No afirma que el sistema cumpla la ley.

Referencia: [Ley Orgánica de Protección de Datos Personales](https://www.spdp.gob.ec/docs/normativa/lopdp/lopdp/).

## 1. Quién es quién

- **Responsable:** el proveedor de internet que usa el sistema. Decide para qué se tratan los datos de sus abonados.
- **Encargado:** el Titular del software, solo si da soporte con acceso a los datos o aloja el servidor. Si el
  servidor es del cliente y nadie más entra, el Titular no trata datos.

## 2. Qué datos hay

| Dato | De quién | Para qué | Dónde está | Cuánto dura |
|---|---|---|---|---|
| Alertas y conexiones: IP, puerto, fecha, firma y datos de servicios sin cifrar | Abonados y terceros | Detectar ataques y equipos infectados | Servidor del cliente | 30 días (1 a 90 por punto) |
| Consultas DNS | Abonados | Bloquear dominios dañinos | Servidor del cliente | 3 días en bruto; 30 días, el resumen por abonado |
| Nombre del abonado, usuario PPPoE, IP y MAC | Abonados | Saber a qué equipo avisar | Servidor del cliente | Las últimas 40 000 asignaciones |
| IP de atacantes, ciudad aproximada y operador | Terceros | Priorizar y bloquear | Servidor del cliente | 30 días |
| Usuarios del panel, IP y acciones | Personal del cliente | Seguridad y auditoría | Servidor del cliente | 365 días en la edición comercial |

**Riesgo principal:** las consultas DNS revelan hábitos de una persona. Son el dato más delicado: conviene conservar el
mínimo y dar acceso a muy pocos. El sistema no guarda el contenido de las comunicaciones, pero sí a qué
servidor se conectó cada equipo. En las páginas web **sin cifrar** guarda además su dirección. El correo y el FTP sin
cifrar ya no se registran (2026-12-29), porque podían llevar el usuario y la clave. Dos límites: una **alerta** de esos
servicios puede incluir un fragmento de lo que la disparó, y lo registrado antes del cambio sigue hasta que vence su plazo.

El plazo exacto y dónde se cambia cada uno está en [DATOS.md](../DATOS.md) §5.

## 3. Qué sale del servidor

| Destino | Qué recibe | Por defecto |
|---|---|---|
| IA externa | Firmas, puertos, textos de denuncias y dominios. Sin IP, MAC, correos ni nombres locales | Apagada. En la edición comercial, además, bloqueada hasta autorizar cada modelo ([IA-PROVEEDORES.md](IA-PROVEEDORES.md)) |
| Telegram | Avisos, que **pueden llevar la IP y el nombre de un abonado** | Apagado hasta poner un bot |
| AbuseIPDB | IP consultadas y denunciadas | Bloqueado en la edición comercial |
| Listas negras por DNS | IP públicas propias | Las no aprobadas, bloqueadas en la edición comercial |
| Registros de internet (RDAP) | IP de atacantes, para saber su operador | Activo |
| Listas, base de ciudades y actualizaciones | Nada: solo descarga | Activo |
| **Titular del software** | **Nada.** No hay envío de datos ni telemetría | — |

Telegram y la mayoría de las IA están fuera de Ecuador: usarlos es una transferencia internacional que el responsable
tiene que valorar. Una IA en la red propia lo evita.

## 4. Base legal propuesta

[Interés legítimo del responsable en proteger su red y a sus abonados; obligación legal si el regulador la impone.] El
abogado debe confirmar que copiar el tráfico para analizarlo respeta el secreto de las comunicaciones, si hace falta
informar al abonado en su contrato, y si corresponde una evaluación de impacto y un delegado de protección de datos.

## 5. Compromisos del encargado

1. Tratar los datos solo por instrucción escrita del responsable y para dar soporte.
2. Acceso con usuario propio, el tiempo necesario y registrado.
3. No copiar datos a sus equipos, no usarlos para otros fines ni para entrenar modelos.
4. Confidencialidad, también después del contrato.
5. No contratar a otro encargado sin permiso. Lista actual: [ninguno].
6. Ayudar a responder a los abonados y avisar de cualquier incidente.
7. Al terminar, devolver o borrar los datos según el §7.

## 6. Solicitudes de los abonados

Las recibe y contesta el responsable en el plazo legal [confirmar]. Con el panel: **Conducta** e **Histórico** reúnen lo
que hay de una IP, y el informe se descarga en PDF. Para corregir un nombre se corrige en el router. **No existe un
borrado de un solo abonado:** sus datos caducan solos en 30 días o se borran al dar de baja el punto. Cada solicitud se
anota con fecha, quién la atendió y qué se hizo.

## 7. Fin del contrato

1. El cliente descarga sus informes y, si quiere, los datos de cada punto.
2. Pasados [30] días, y **solo con su confirmación escrita**, se dan de baja los puntos: se borran datos y cachés.
3. Los respaldos diarios caducan en 7 días. Los manuales y las copias externas se borran a mano.
4. Se firma un acta de borrado.

## 8. Incidentes

1. **Contener:** cerrar el acceso y cambiar las claves afectadas. No borrar nada.
2. **Guardar pruebas:** respaldo del servidor y del Registro.
3. **Valorar:** qué datos, de cuántas personas y qué daño pueden causar.
4. **Avisar:** el encargado, al responsable, en [24] horas. El responsable, a la autoridad y a los afectados, en el
   plazo que marque la ley [confirmar con el abogado].
5. **Corregir y dejar constancia** de la causa, los plazos y las medidas.

Responsable de coordinar: [nombre y teléfono].

## Falta por decidir

- [ ] Abogado que revisa este texto y aprueba la base legal.
- [ ] Persona de contacto para incidentes y solicitudes.
- [ ] Texto para informar a los abonados.
- [ ] Si se mantiene Telegram y con qué datos.
