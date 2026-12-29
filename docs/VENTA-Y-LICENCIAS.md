# Vender IDS MAAT: licencias y clientes

Cada comprador tiene su servidor, su panel y su licencia mensual por número de puntos. Guía para quien vende.

## Qué ve cada cliente

Entra en su propio panel y ve solo lo suyo: ataques en vivo, histórico, consultas DNS y bloqueos, cuarentena,
reputación de sus IPs e informes en PDF. Si un mismo servidor atiende a varias empresas, a cada usuario se le asignan
sus puntos en Ajustes › Usuarios ([OPERACION.md](OPERACION.md) §6), y la licencia es del servidor, no de cada empresa.

## Una sola vez: la clave de firma

En su equipo, no en un servidor, con Python y `pip install cryptography`:

```sh
python scripts/licencia.py clave --privada "D:/seguro/ids-firma.pem"
```

- Pide una frase de al menos 12 caracteres. **Guarde el archivo y la frase por separado y con copia:** con los dos se
  pueden emitir licencias, y sin ellos no se puede renovar a nadie.
- Añade la clave pública a `suscripcion-claves.json`. Publique una versión con ese cambio antes de vender.

## Por cada cliente

1. Instale el sistema y ejecute `ids-orq edicion comercial`.
2. El cliente abre **Ajustes › Suscripción** y le envía su código de instalación.
3. Emita la licencia y envíesela:
   ```sh
   python scripts/licencia.py emitir --privada "D:/seguro/ids-firma.pem" \
     --cliente "Empresa Ejemplo" --instalacion 0000-1111-2222-3333-4444 --puntos 3 --meses 1
   ```
4. El cliente la pega en la misma pantalla.

Para renovar, repita los pasos 3 y 4 con `--desde` y la fecha del vencimiento anterior. Para ampliar, emita otra con
más puntos. Se paga por adelantado: una licencia ya entregada no se puede anular a distancia, solo dejar de renovarla.

## Alta y baja de un cliente

**Alta:** contrato firmado con sus anexos → instalación → `ids-orq seguridad` sin faltas → licencia → usuarios con sus
puntos → prueba: que lleguen eventos, que un aviso llegue a Telegram y que el cliente entre y vea solo lo suyo.

**Baja:** aviso por escrito → el cliente exporta sus informes y datos → plazo acordado → dar de baja sus puntos (borra
sus datos, [DATOS.md](DATOS.md) §8) → borrar respaldos y copias externas → acta con fecha y responsable. **Nada se borra
antes de que el cliente confirme que ya tiene su copia.** Los programas libres que recibió los puede conservar.

## Qué pasa si no paga

| Momento | Qué ocurre |
|---|---|
| 10 días antes | Aviso en el panel |
| 15 días después de vencer | Todo funciona, con aviso |
| Pasada la gracia | No se agregan puntos ni se actualiza desde el panel |
| Siempre | Siguen la detección, el DNS, la consulta y los informes |

`--gracia` cambia los 15 días (de 0 a 60). La edición laboratorio no pide licencia.

## Límites que hay que conocer

- El cliente es administrador de su servidor: quien sepa puede volver a laboratorio, crear puntos con `ids-orq` o
  cambiar el código. El control frena el descuido; lo demás lo cubre el contrato.
- Copiar la carpeta del panel a otro servidor copia también su código de instalación.
- No hay cobro automático ni lista de clientes: lleve una hoja con cliente, código, puntos y vencimiento. Un servicio
  central es el issue #28 y conviene a partir de unos 10 clientes.

## Antes de la primera venta

Resolver [legal/OWNERSHIP.md](legal/OWNERSHIP.md) (titularidad, logo, repositorio público, código fuente GPL de las versiones ya publicadas), aprobar el
[contrato](legal/COMMERCIAL-LICENSE.md), el [tratamiento de datos](legal/TRATAMIENTO-DATOS.md), el
[acuerdo de servicio](legal/SERVICIO-SLA.md), las [fuentes de amenazas](legal/THREAT-FEEDS-LICENSES.md) y las
[IA](legal/IA-PROVEEDORES.md). En cada servidor, `ids-orq seguridad` tiene que salir sin ningún «FALTA»
([SEGURIDAD-PRODUCCION.md](SEGURIDAD-PRODUCCION.md)).
