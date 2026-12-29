# Plan: control de suscripción mensual

Propuesta para aprobar; no hay nada construido. Cubre la parte de los issues #28 y #33 que hace falta para cobrar a
los primeros clientes.

## Qué se propone

Una **licencia firmada por instalación**: un archivo con cliente, instalación, plan, número de puntos y fecha de
vencimiento. El servidor la comprueba sin internet, con una clave pública incluida en el programa. La clave privada
con la que se firma nunca sale de su equipo.

Cada mes, al cobrar, se genera la licencia nueva y el cliente la pega en Ajustes.

## Qué pasa al vencer

| Momento | Qué ocurre |
|---|---|
| 10 días antes | Aviso en el panel al administrador |
| Vencida, 15 días de gracia | Todo funciona, con aviso fijo |
| Pasada la gracia | Se bloquean altas de puntos, cambios de configuración y actualizaciones |
| Siempre | Siguen la detección, el DNS, la consulta y la exportación de datos |

Una licencia manipulada, de otra instalación o con el reloj del servidor atrasado se trata como vencida. Quien ya
lo tiene instalado sin licencia sigue como hoy: el control solo se exige en la edición comercial.

## Límite que hay que conocer

El programa se instala en el servidor del cliente y él es administrador: alguien con conocimientos puede quitar el
control. Frena el descuido, no a quien quiera saltárselo. Para eso están el contrato, las actualizaciones y el
soporte. Solo alojarlo usted lo evita del todo.

## Entregas

1. **Licencia firmada:** herramienta para generar claves y licencias, y verificación en el servidor.
2. **Aplicación:** estados, avisos, límites de puntos y pantalla en Ajustes.
3. **Más adelante:** servicio central con clientes, renovación automática y cobro. Conviene con más de unos 10
   clientes; antes, una hoja y la herramienta bastan.

## Por decidir

1. Precio por servidor, por punto o por tramos.
2. Días de gracia (propuesto: 15).
3. Quién genera las licencias y dónde guarda la clave privada.

## Antes de vender

Resolver los puntos de [legal/OWNERSHIP.md](legal/OWNERSHIP.md): titularidad, logo, repositorio público y código
fuente GPL.
