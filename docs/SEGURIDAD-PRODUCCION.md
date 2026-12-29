# Seguridad de un servidor en producción

Cómo tiene que quedar un servidor de un cliente y cómo llegar ahí sin cortes. La instalación por defecto deja el acceso
abierto para no dejar a nadie fuera; **en producción hay que cerrarlo**.

## Comprobar

```sh
ids-orq seguridad
```

Solo lee: no cambia nada. `FALTA` hay que arreglarlo antes de entregar el servidor. `AVISO` puede ser una decisión
válida, pero alguien tiene que haberla tomado.

## Matriz de configuración

| Control | En producción | Cómo se pone |
|---|---|---|
| Panel | Solo por HTTPS, con dominio propio | `ids-orq tls activar <dominio>` |
| Acceso al panel | Solo desde las redes del cliente y las de soporte | `install.sh --panel <redes>` |
| SSH | Solo desde las redes de gestión, con clave y sin contraseña | `install.sh --gestion <redes>`; lo segundo, en la configuración de SSH del servidor |
| Clave maestra | Permisos 440 y copia en un gestor de secretos, nunca junto al respaldo | [OPERACION.md](OPERACION.md) §3.1 |
| Respaldos | Diario y con copia en otra máquina | [OPERACION.md](OPERACION.md) §3.2 |
| Espejo entre sedes | Siempre por el túnel cifrado | Punto con VPN |
| Espejo directo | Solo dentro de una red propia: va sin cifrar y quien alcance el puerto puede meter tráfico falso | [RED-Y-FIREWALL.md](RED-Y-FIREWALL.md) §11 |
| API del router | API-SSL, con la huella del certificado confirmada por un administrador | Ficha del punto |
| Usuarios | Uno por persona, cada uno con sus puntos y el mínimo permiso | Ajustes › Usuarios |
| Actualizaciones | Canal estable: solo versiones firmadas y aprobadas | `ids-orq canal estable` |
| Edición | Comercial | `ids-orq edicion comercial` |

**Límite conocido:** el panel no tiene segundo factor. Por eso restringir las redes de acceso no es opcional.

## Pasar un servidor en marcha sin cortes

1. Tenga abierta la **consola del proveedor**: es la salida si algo deja fuera el SSH.
2. Haga un respaldo y compruébelo: `systemctl start ids-respaldo.service`.
3. Active HTTPS y entre por el dominio nuevo antes de seguir.
4. Restrinja las redes con `install.sh --gestion … --panel …`. El cambio **se deshace solo a los 5 minutos**: abra
   otra sesión SSH y confirme con `install.sh --confirmar`. No cierre la primera hasta entonces.
5. Compruebe que el espejo sigue entrando en todos los puntos.
6. Ponga la edición comercial, sabiendo qué fuentes se apagan ([THREAT-FEEDS-LICENSES.md](legal/THREAT-FEEDS-LICENSES.md)).
7. Repita `ids-orq seguridad`.

**Vuelta atrás:** `/root/ids-maat/revertir-acceso.sh` para el acceso, `ids-orq tls desactivar` y
`ids-orq edicion laboratorio`. Ninguno toca los datos.

## Lista antes de entregar

- [ ] `ids-orq seguridad` sin `FALTA`, y cada `AVISO` aceptado por escrito.
- [ ] Entrada probada desde una red **no** autorizada: ni el panel ni el SSH responden.
- [ ] Un usuario de un punto no ve ningún otro.
- [ ] Contraseña inicial cambiada y ningún usuario compartido.
- [ ] Un respaldo restaurado de prueba en otra máquina.
- [ ] Versión publicada y firmada, no una copia de trabajo.

## Fallos de seguridad

No se publican en los issues, que son públicos: se envían por un canal privado, [por definir: correo de seguridad o los
avisos privados de GitHub]. En el issue solo se escribe que hay una corrección, cuando ya esté instalada.
