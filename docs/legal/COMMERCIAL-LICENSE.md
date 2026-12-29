# Contrato de licencia y suscripción de IDS MAAT

> **BORRADOR. No está en vigor.** Propuesta técnica para que la revise un abogado y la apruebe el titular. Lo que
> va entre corchetes está por decidir.

**Titular:** [razón social, identificación y domicilio]
**Cliente:** [razón social, identificación y domicilio]
**Fecha de inicio:** [fecha]

## 1. Objeto

El Titular concede al Cliente el derecho a usar IDS MAAT mientras la suscripción esté vigente. Es una licencia de
uso: no se vende el programa ni se cede su propiedad.

## 2. Alcance

- No exclusiva e intransferible, para [un servidor] y hasta [número] puntos.
- Solo para proteger las redes que el Cliente administra. Dar servicio a terceros requiere [plan MSSP].
- El Cliente puede hacer copias de seguridad.

## 3. Límites

Salvo autorización escrita o cuando la ley lo permita, el Cliente no puede copiar el software para otros,
revenderlo, alquilarlo, publicarlo, quitar los avisos de autoría ni eludir el control de la suscripción.

Que parte del código sea legible no concede ningún derecho sobre él. [Si se entrega código fuente: solo para
auditoría y mantenimiento interno, bajo confidencialidad.]

## 4. Componentes de terceros

El software incluye piezas con licencia propia, como Suricata y OpenVPN (GPL-2.0), enumeradas en
`THIRD-PARTY-NOTICES.md`. **Para esas piezas prevalece su licencia sobre este contrato**, y nada de lo aquí escrito
limita los derechos que ella da. El Titular facilitará el código fuente que esas licencias exijan junto a cada versión publicada, en [dirección de descarga].

Las fuentes de amenazas tienen condiciones propias. Las que requieran contrato con su proveedor las contrata
[el Cliente / el Titular].

## 5. Precio y pago

- [Importe] por [mes] y por [servidor / punto], más impuestos.
- Se paga por adelantado, dentro de los [número] primeros días del periodo.
- El precio puede cambiar con [30] días de aviso.

## 6. Falta de pago y fin del contrato

1. Desde el vencimiento hay [15] días de gracia con todo en marcha.
2. Después se suspenden las altas de puntos, las actualizaciones y el soporte.
3. **La detección, el DNS y el acceso y exportación de los datos del Cliente no se apagan por impago.**
4. Al terminar el contrato, el Cliente dispone de [30] días para exportar sus datos y después desinstala el software.

Cualquiera puede no renovar avisando con [30] días.

## 7. Soporte y actualizaciones

Se presta según el [acuerdo de servicio](SERVICIO-SLA.md). Incluye las actualizaciones publicadas durante la suscripción. No
incluye [visitas, equipos de red, desarrollos a medida].

## 8. Datos personales

El sistema trata direcciones IP, nombres de abonado y consultas DNS. El Cliente es responsable de esos datos y de
informar a sus abonados. Si el Titular accede a ellos para dar soporte o los aloja, actúa como encargado, según el
[anexo de tratamiento de datos](TRATAMIENTO-DATOS.md).

## 9. Garantía y responsabilidad

Un IDS reduce el riesgo, pero no garantiza detectar ni bloquear todos los ataques. Puede haber falsos positivos. La
responsabilidad del Titular se limita a [lo pagado en los últimos 12 meses], salvo donde la ley no permita limitarla.

## 10. Confidencialidad, ley y conflictos

Cada parte protege la información confidencial de la otra durante [plazo]. Ley aplicable: [Ecuador]. Conflictos:
[mediación, arbitraje o juzgados de ciudad].
