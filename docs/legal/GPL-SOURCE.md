# Código fuente de los paquetes GPL

Las imágenes llevan programas GPL (Suricata, OpenVPN, nftables y otros). Quien las distribuye tiene que ofrecer el
código fuente **exacto** de esas versiones. Es una lectura técnica: confirme el mecanismo con el abogado.

## Cómo se cumple

Cada versión que se publica recibe estos adjuntos, en la misma página de descarga y sin pedir cuenta:

| Archivo | Qué es |
|---|---|
| `fuentes-ids-maat-V-N.tar` | El paquete fuente de Debian de cada paquete instalado: original, parches y guiones de construcción |
| `fuentes.json` y su firma | Imagen por digest, paquetes, licencias, fuentes y sha256 |
| `THIRD-PARTY-NOTICES.md` | Avisos de terceros |

Son las fuentes de **todos** los paquetes de Debian, no solo de los GPL, y también las de lo enlazado dentro de otro
programa. La única excepción es el compilador de Rust, de licencia permisiva. Pesan unos 735 MB por versión.

Lo hace el flujo `fuentes`, al terminar `release`. En la edición comercial (`IDS_EDICION=comercial`), la versión se
queda en borrador hasta que las fuentes estén adjuntas y comprobadas. En laboratorio se publica igual y, si las
fuentes fallan, el flujo queda en rojo.

## Versiones ya publicadas

Las versiones anteriores a este cambio **se publicaron sin código fuente**. Para regularizarlas, por cada una que
siga disponible: GitHub › Actions › **fuentes** › Run workflow, con su número (`0.1.30`). Si una ya no se usa, otra
opción es retirar sus imágenes, pero antes compruebe que ningún servidor depende de ella.

## Obligaciones que quedan

- **Conservarlas.** No borre los adjuntos mientras la versión se distribuya, ni en los 3 años siguientes a la última
  entrega. Ese plazo es el de la oferta por escrito de la GPLv2; adoptarlo siempre es lo prudente.
- **Repositorio privado.** Si se cierra (issue #27), las fuentes tienen que seguir accesibles para todo el que reciba
  las imágenes.
- **Entrega en mano.** Si instala desde un disco o una memoria USB, copie también los archivos de fuentes.
- **Si alguien pide el código,** envíele el enlace a su versión. No se le puede exigir un motivo ni un contrato.
- **Si se modifica un programa GPL,** hay que publicar también esos cambios. Hoy se instalan sin modificar.

## Comprobar una versión

Con los adjuntos en una carpeta:

```sh
python scripts/fuentes_gpl.py comprobar CARPETA --release release.json
```

Falla si falta una imagen o una fuente, si un archivo está alterado o si un paquete no tiene licencia conocida.
