#!/usr/bin/env python3
"""ids-orq: orquestador de IDS_MAAT-Docker (servicio systemd + CLI). Solo stdlib.

F1a, según docs/CONTRATO-F1a.md (§3, §4, §5.9-§5.12). Un solo módulo:

- `ids-orq servicio` abre /run/ids-orq/orq.sock (SO_PEERCRED uid 0 o 10500 + token), ejecuta
  la cola global en serie (persistida en orq.db), supervisa (docker events, netns por inodo,
  reinicios con espera creciente) y escribe /srv/ids/run/estado.json cada 15 s.
- El resto de subórdenes son la CLI, que habla con el servicio por el socket.
- F1b: `ids-orq panel aplicar|crear-admin|restablecer` (locales, de root, como `fw-render`)
  renderizan y levantan el núcleo `ids-core` (el panel) y crean o restablecen sus usuarios;
  `ids-orq panel confianza ver|agregar|vaciar` es el rescate cuando la lista de IPs de confianza
  del panel deja fuera al administrador
  (docs/CONTRATO-F1b.md «Integración»).

Importable en Windows (pruebas): nada de fcntl/pwd/grp/AF_UNIX a nivel de módulo.
`IDS_RAIZ` antepone un prefijo a las rutas del host; `IDS_KERNEL_RAIZ` (interno de C, pruebas)
hace lo mismo con /proc y /sys.
"""

import argparse
import base64
import datetime as dt
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import statistics
import shutil
import sqlite3
import stat
import string
import struct
import subprocess
import sys
import threading
import time
import uuid
from contextlib import contextmanager
from pathlib import Path

ORQ_VERSION = "0.1.31"
UID_PANEL = 10500
GID_PANEL = 10500
REGISTRO = "ghcr.io/mtandazo35"
# `\Z` y `[0-9]`, no `$` ni `\d` (auditoría A-23): `$` deja pasar un «\n» final (un nombre con
# salto de línea rompía el bloque RouterOS) y `\d` acepta dígitos Unicode.
RE_IMAGEN_PROD = re.compile(r"^ghcr\.io/mtandazo35/ids-maat-(vpn|suricata|panel|dns|web)@sha256:[0-9a-f]{64}\Z")
RE_IMAGEN_DEV = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,254}\Z")
RE_PID = re.compile(r"^p[0-9]{3}\Z")
RE_NOMBRE = re.compile(r"^[a-z0-9][a-z0-9-]{1,30}\Z")
RE_USUARIO = re.compile(r"^vpn[0-9a-f]{6}\Z")
RE_OPID = re.compile(r"^[0-9A-Za-z-]{8,64}\Z")
RE_TS = re.compile(r"^[0-9]{8}T[0-9]{6}Z\Z")
RE_MARCADOR = re.compile(r"@@([A-Z0-9_]+)@@")

# Perfiles (§4.6.2). La tabla vive SOLO aquí.
PERFILES = {
    "reducido": {"reglas": "reducido", "detect": "medium", "sgh": "auto",
                 "flow": "64mb", "stream": "64mb", "reassembly": "128mb", "defrag": "32mb",
                 "reserva_mb": 900},
    "completo-low": {"reglas": "completo", "detect": "low", "sgh": "single",
                     "flow": "64mb", "stream": "64mb", "reassembly": "128mb", "defrag": "32mb",
                     "reserva_mb": 1300},
    "completo": {"reglas": "completo", "detect": "medium", "sgh": "auto",
                 "flow": "64mb", "stream": "64mb", "reassembly": "128mb", "defrag": "32mb",
                 "reserva_mb": 1700},
}
PERFIL_DEFECTO = "reducido"
MEM_VPN_MB = 192
DNS_RECARGA_TIMEOUT_S = 30        # unbound-control auth_zone_reload de la zona pequeña (cambios)
DNS_BASE_TIMEOUT_S = 90           # ídem de la zona base (todos los dominios; congela Unbound ~11 s)
DNS_DELTA_TOPE = 20000            # con más diferencias que esto, se recarga la base en el momento
DNS_ROTAR_DESDE_H, DNS_ROTAR_HASTA_H = 4, 6     # hora local: cuándo se recarga la base cada noche
DNS_ZONA_MAX_BYTES = 128 * 1024 * 1024
DNS_ZONA_BASE, DNS_ZONA_DELTA = "rpz-ids.local", "rpz-delta.local"
MEM_DNS_MB = 520
# mem_limit del contenedor dns (render_compose). Uno creado antes (128m, imagen sin la zona grande)
# muere por OOM al recargar la zona de HaGeZi: reconciliar_dns y recargar_dns lo recrean antes
MEM_DNS_LIMITE_MB = 640
RESERVA_HOST_MB = 1024
RESERVA_PANEL_MB = 1536            # CONTRATO-F2 §6: panel heredado + generador por nodo (RLIMIT_AS 1 GiB)
MARGEN_DISPONIBLE_MB = 512
ANILLO_MB_POR_HILO = 32          # 1024 frames x 32 KiB (INSTANCIA §10.1)
TZSP_PUERTO = 37008
TZSP_BYTES = 10000
IDS_ESPERA_MON_S = 60
ENFRIAMIENTO_S = 7 * 86400
RETENCION_OPS_S = 30 * 86400
N_MAX = 28
# Espera a que un punto quede sano (alta, arrancar, reiniciar, ajustar): como mínimo
# ESPERA_SALUD_S y, si la orden pasó por `suricata -T`, 2 × lo que tardó + ESPERA_SALUD_MARGEN_S
# (Suricata carga en el contenedor las mismas reglas que el -T y luego espera a ids-mon y al primer
# `stats`). El start_period de suricata en compose.yml.tmpl (600 s) es mayor que el mínimo, para
# que Docker no lo marque unhealthy mientras se le espera.
ESPERA_SALUD_S = 300
ESPERA_SALUD_MARGEN_S = 90
CURA_ERROR_S = 180                   # un punto en `error` con todo healthy este tiempo vuelve a activo
LOGS_VIVOS = ("eve.json", "dns.json")  # los que logrotate rota sin copytruncate (hay que reabrirlos)
REABRIR_CADA_S = 60                  # como mucho una petición de reopen-log-files por punto y minuto
STATUS_OVPN_VIEJO_S = 45             # OpenVPN reescribe openvpn-status.log cada 10 s (server.conf)
MAX_LOG_OP = 100                     # líneas del log de una orden (log_tail), cada una de 500 como mucho
LINEAS_LOG_FALLO = 40                # de `docker logs` por contenedor cuando falla la salud
INTERVALO_SONDEO_S = 2.0
INTERVALO_ESTADO_S = 15
DNS_QPS_MIN = 500
DNS_FACTOR = 5
# solicitudes descartadas (requestlist exceeded/overwritten) por muestra de 60 s que cuentan como
# saturación; como con las qps, hacen falta 3 muestras seguidas para el aviso DNS-ATAQUE
DNS_DESCARTADAS_MIN = 50
# una muestra de la serie de dns-stats.json (lista, no dict: 1440 por punto): lo que usa api_dns y
# `alto` (superó el umbral: no entra en la mediana base, o un ataque sostenido se «apagaría» solo)
DNS_CAMPOS = ("ts", "qps", "bloqueadas", "nxdomain", "consultas", "hits", "segundos", "descartadas", "alto")
INTERVALO_NETNS_S = 30
ESPERAS_REINICIO_S = (30, 120, 600)
MAX_REINICIOS_HORA = 3
MAX_MENSAJE = 1024 * 1024          # cabe un threshold de MAX_THRESHOLD con el escapado JSON (A-23)
MAX_PETICIONES_MIN = 240
RELEASES_A_CONSERVAR = 3
MAX_RESPALDOS_FW = 20
RETENCION_DIAS = 30                  # CONTRATO-F2 §9: objetivo de días de eve.json/dns.json por punto
# 2026-12-24 (el dueño): cada punto lleva su máximo de días (punto.retencion_dias; NULL = RETENCION_DIAS),
# de 1 a RETENCION_MAX_DIAS; más de 90 días de eve.json llenaría el disco de un servidor con mucho tráfico
RETENCION_MAX_DIAS = 90
# dns.json crudo (todas las consultas de los abonados, la mitad del disco): solo 3 días. Lo que
# lo lee mira menos (Conducta 3 días, el informe 1) y el histórico de 30 días ya lo guarda el
# panel en nodos/<pid>/historial.db, que lo ingiere cada 5 min (2026-12-23).
RETENCION_DNS_DIAS = 3
DISCO_MIN_LIBRE_PCT = 15             # por debajo, se borran antes de tiempo los rotados más viejos
INTERVALO_PODA_S = 86400             # poda por fecha: una vez al día (y al arrancar)
ALERTAS_VENTANA_S = 86400            # alertas_24h de estado.json (§5.10)
ALERTAS_CUBO_S = 300                 # ... en cubos de 5 min en /srv/ids/estado/alertas.json
ALERTAS_GUARDAR_S = 60               # alertas.json se reescribe como mucho una vez por minuto
MAX_THRESHOLD = 256 * 1024
MAX_LINEAS_THRESHOLD = 5000
MAX_LINEA_THRESHOLD = 4096           # Suricata lee el threshold.config con líneas de 8191 bytes (A-23)
MIN_TOKEN = 32
MIN_PREFIJO_REDES = 8                # redes de abonados: como mucho /8 (A-28)

# Núcleo (F1b, CONTRATO-F1b «Integración»): el panel en la red ids-core reservada en F1a
CORE_PROYECTO = "ids-core"
CORE_COMPOSE = "/srv/ids/core/compose.yml"
PANEL_CONTENEDOR = "ids-core-panel"
WEB_CONTENEDOR = "ids-core-web"       # Nginx: interfaz estática y proxy hacia el panel
UID_WEB = 10510
WEB_IP = "10.254.0.3"
PUERTO_HTTPS = 443                    # con DOMINIO_PANEL: el panel por https://<dominio>/
PUERTO_HTTP = 80                      # con DOMINIO_PANEL: reto de Let's Encrypt y redirección a https
WEB_HTTP_INTERNO = 8081               # el 80 dentro de la web (corre sin root: no abre puertos < 1024)
TLS_DIR = "/srv/ids/tls"              # cert.pem y key.pem que sirve la web (los lee por grupo 10510)
ACME_DIR = "/srv/ids/acme"            # webroot de certbot; la web lo monta ro en /acme
LE_DIR = "/etc/letsencrypt"
GANCHO_RENOVACION = "/etc/letsencrypt/renewal-hooks/deploy/ids-maat-web"
PANEL_RED = "10.254.0.0/29"
PANEL_PUERTA = "10.254.0.1"
PANEL_IP = "10.254.0.2"
PANEL_PUERTO = 5637                  # el del contenedor; el publicado es PUERTO_PANEL de ids.conf
PANEL_DIR = "/srv/ids/panel"
PANEL_USUARIOS = PANEL_DIR + "/conf/usuarios.json"     # CONTRATO-F2 §7 (lo escribe ids-panel)
MASTER_KEY = "/etc/ids-maat/master.key"               # en el panel: /run/secrets/master_key (ro)
ESPERA_PANEL_S = 120
RE_USUARIO_PANEL = re.compile(r"^[a-z0-9][a-z0-9._-]{0,31}\Z")     # el mismo que ids-panel
# IP o rango para `panel confianza agregar` (el panel lo valida y normaliza; aqui solo se filtra
# lo que no puede ser una IP antes de lanzar un contenedor)
RE_RED_PANEL = re.compile(r"^[0-9A-Fa-f][0-9A-Fa-f:.]{0,44}(/[0-9]{1,3})?\Z")
RE_ZONA = re.compile(r"^(UTC|[A-Za-z]+(/[A-Za-z0-9_+-]+){1,2})\Z")
# SSL propio del panel (2026-12-24, el dueño: «vamos a usar con ssl propio ya no proxy»): un nombre
# DNS de verdad (al menos un punto, sin «_», etiquetas de 1-63) y un correo sencillo para Let's Encrypt
RE_DOMINIO = re.compile(r"^(?=.{4,253}\Z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\Z")
RE_CORREO = re.compile(r"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,63}\Z")
SALIDA_PANEL_YA_EXISTE = 3

PASOS_CREAR = ["validar", "asignar", "admisión de RAM", "directorios", "certificado",
               "usuario VPN", "server.conf", "suricata.yaml", "suricata -T", "threshold.config",
               "compose.yml", "firewall", "compose up", "esperar salud"]

ORDENES_COLA = {"punto.crear", "punto.borrar", "punto.arrancar", "punto.parar",
                "punto.reiniciar", "punto.ajustar", "punto.vpn.regenerar", "punto.threshold",
                "punto.reconfigurar", "punto.dns-clientes", "reglas.actualizar", "sistema.reconciliar",
                "sistema.actualizar", "sistema.dns", "redes.migrar"}
ORDENES_LECTURA = {"punto.estado", "punto.logs", "punto.comandos", "punto.api.huella",
                   "punto.medir", "logs.reabrir", "sistema.estado", "sistema.capacidad",
                   "op.estado", "reglas.estado"}
# Cambian algo pero no esperan a la cola (un alta de minutos no debe retrasar un desbaneo): se
# ejecutan al recibirlas y quedan en orq.jsonl con quién las pidió. En el panel, solo para admin.
ORDENES_INMEDIATAS = {"vpn.desbanear", "dns.recargar", "dns.reconciliar", "reglas.programar"}
JAULA_VPN = "ids-vpn"
ORDENES_RESERVADAS = {"acceso.aplicar", "acceso.confirmar",
                      "sistema.buscar_actualizacion", "sistema.revertir",
                      "sistema.respaldar", "bitacora.anclar"}

# Botón «Actualizar» del panel (ACTUALIZACIONES.md §4): sistema.actualizar arranca esta unidad, que
# lleva el panel y el orquestador a un commit de main y reinicia los dos (por eso corre fuera de
# ids-orq). Mientras corre, la cola no empieza ninguna orden: un reinicio la cortaría a medias.
ACTUALIZAR_UNIDAD = "ids-actualizar.service"
ACTUALIZAR_SCRIPT = "/usr/local/lib/ids-orq/ids-actualizar.sh"
ACTUALIZAR_PEDIDO = "/srv/ids/estado/actualizar-pedido.json"
ACTUALIZAR_ARRANQUE_S = 30          # lo que puede tardar la unidad en pasar a «activating»
ACTUALIZAR_MAX_S = 3600             # una actualización colgada no para la cola más que esto
RE_COMMIT = re.compile(r"\A[0-9a-f]{7,40}\Z")
RE_ETIQUETA = re.compile(r"\Av[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}\Z")     # versión publicada y firmada

# Actualización automática de las reglas (Ajustes → Reglas → «Actualizaciones automáticas»). El
# timer del instalador (host/systemd/ids-reglas.timer) corre a las 08:15 UTC; la hora que elige el
# panel va en un drop-in aparte, que ni ids-actualizar.sh ni install.sh tocan, y el estado
# (activo/hora) en estado/, para que install.sh no vuelva a encender un timer que se apagó.
# Una vez al día es lo que recomienda ET Open (se publica a diario los días laborables): no se
# ofrece nada más frecuente.
REGLAS_TIMER = "ids-reglas.timer"
REGLAS_DROPIN = "/etc/systemd/system/ids-reglas.timer.d/panel.conf"
REGLAS_PROGRAMA = "/srv/ids/estado/reglas-programa.json"
REGLAS_HORA_UTC = (8, 15)           # la del timer del instalador
REGLAS_MARGEN_MIN = 10              # RandomizedDelaySec del timer
RE_HORA = re.compile(r"\A([01][0-9]|2[0-3]):([0-5][0-9])\Z")

CODIGOS_SALIDA = {"OK": 0, "ACEPTADA": 0, "FALLO": 1, "REVERTIDA": 1, "INVALIDO": 2,
                  "CONFLICTO": 3, "CONFLICTO_PUERTO": 3, "NO_EXISTE": 4, "CANCELADA": 1}
SALIDA_SIN_SERVICIO = 5


# --------------------------------------------------------------------------------------------
# Rutas, registro y utilidades
# --------------------------------------------------------------------------------------------

def raiz():
    return os.environ.get("IDS_RAIZ", "/") or "/"


def _prefijar(base, p):
    if base in ("/", ""):
        return Path(p)
    return Path(base) / p.lstrip("/")


def ruta(p):
    """Ruta del host con el prefijo IDS_RAIZ."""
    return _prefijar(raiz(), p)


def kruta(p):
    """Ruta del kernel (/proc, /sys) con el prefijo IDS_KERNEL_RAIZ (solo pruebas)."""
    return _prefijar(os.environ.get("IDS_KERNEL_RAIZ", "/") or "/", p)


def host_str(p):
    """Ruta del host como texto POSIX (para compose.yml), con el prefijo IDS_RAIZ."""
    r = raiz()
    if r in ("/", ""):
        return p
    return r.replace("\\", "/").rstrip("/") + p


def dir_plantillas():
    return Path(__file__).resolve().parent / "plantillas"


def log(msg):
    try:
        print("ids-orq: " + msg, file=sys.stderr, flush=True)
    except Exception:
        pass


def ahora():
    return int(time.time())


def canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_txt(txt):
    return hashlib.sha256(txt.encode("utf-8")).hexdigest()


def es_root():
    return hasattr(os, "geteuid") and os.geteuid() == 0


def _chown(path, uid, gid):
    if hasattr(os, "chown") and es_root():
        os.chown(path, uid, gid)


def _chmod(path, modo):
    try:
        os.chmod(path, modo)
    except OSError:
        pass


def asegurar_dir(path, modo, uid=0, gid=0):
    path = Path(path)
    path.mkdir(parents=True, exist_ok=True)
    _chmod(path, modo)
    _chown(path, uid, gid)
    return path


def escribir_atomico(path, contenido, modo=0o644, uid=0, gid=0):
    """Escribe con fichero temporal en el mismo directorio y os.replace (rename atómico)."""
    path = Path(path)
    # temporal NUEVO (O_EXCL|O_NOFOLLOW, nombre único): nunca se escribe a través de un enlace o
    # de un fichero que ya estuviera ahí, y modo y dueño van sobre el descriptor (A-04)
    tmp = path.with_name(".%s.tmp%d.%s" % (path.name, os.getpid(), secrets.token_hex(4)))
    datos = contenido.encode("utf-8") if isinstance(contenido, str) else contenido
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
                 | getattr(os, "O_BINARY", 0) | getattr(os, "O_CLOEXEC", 0), 0o600)
    try:
        with os.fdopen(fd, "wb", closefd=False) as f:
            f.write(datos)
            f.flush()
            try:
                os.fsync(fd)
            except OSError:
                pass
        if hasattr(os, "fchmod"):
            try:
                os.fchmod(fd, modo)
            except OSError:
                pass
        if hasattr(os, "fchown") and es_root():
            os.fchown(fd, uid, gid)
    except BaseException:
        os.close(fd)
        try:
            os.unlink(str(tmp))
        except OSError:
            pass
        raise
    os.close(fd)
    if not hasattr(os, "fchmod"):
        _chmod(tmp, modo)                  # solo Windows (pruebas): el nombre es nuestro (O_EXCL)
    try:
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(str(tmp))
        except OSError:
            pass
        raise
    return path


def borrar_arbol(path):
    path = Path(path)
    if path.is_symlink() or path.is_file():
        path.unlink()
    elif path.exists():
        shutil.rmtree(path)


def podar_releases(releases, actual):
    """Conserva las RELEASES_A_CONSERVAR releases completas (con LISTO) más recientes y `actual`
    (la que se acaba de crear o revalidar); borra las demás, también las huérfanas sin LISTO que
    dejó una descarga interrumpida. Devuelve los nombres borrados."""
    releases = Path(releases)
    rel = sorted(d.name for d in releases.iterdir() if d.is_dir() and RE_TS.match(d.name))
    listas = [x for x in rel if (releases / x / "LISTO").is_file()]
    conservar = set(listas[-RELEASES_A_CONSERVAR:]) | {actual}
    borradas = []
    for x in rel:
        if x not in conservar:
            borrar_arbol(releases / x)
            borradas.append(x)
    return borradas


class ErrorOrden(Exception):
    def __init__(self, codigo, mensaje, datos=None):
        super().__init__(mensaje)
        self.codigo = codigo
        self.mensaje = mensaje
        self.datos = datos or {}


class FalloCmd(ErrorOrden):
    def __init__(self, args, rc, out, err):
        corto = (err or out or "").strip().splitlines()
        detalle = corto[-1] if corto else ""
        super().__init__("FALLO", "%s salió con %s: %s" % (args[0] if args else "?", rc, detalle))
        self.rc = rc
        self.out = out
        self.err = err


class Resultado:
    def __init__(self, rc, out="", err=""):
        self.rc = rc
        self.out = out or ""
        self.err = err or ""


def ejecutar(args, entrada=None, timeout=600):
    """Único punto de ejecución de órdenes del sistema (shell=False). Las pruebas lo sustituyen."""
    try:
        p = subprocess.run([str(a) for a in args], input=entrada, capture_output=True, text=True,
                           timeout=timeout, shell=False)
        return Resultado(p.returncode, p.stdout, p.stderr)
    except subprocess.TimeoutExpired:
        return Resultado(124, "", "tiempo agotado")
    except FileNotFoundError:
        return Resultado(127, "", "no existe la orden %s" % args[0])


def ejecutar_ok(args, entrada=None, timeout=600):
    r = ejecutar(args, entrada=entrada, timeout=timeout)
    if r.rc != 0:
        raise FalloCmd(list(args), r.rc, r.out, r.err)
    return r


def unidad_en_marcha(nombre):
    """¿La unidad systemd está corriendo? Una oneshot que trabaja está en «activating»
    (`systemctl is-active` da distinto de 0 en ese estado: por eso se mira ActiveState). Sin
    systemd, o si no contesta, se da por parada: así nunca deja la cola en pausa para siempre."""
    r = ejecutar(["systemctl", "show", "-p", "ActiveState", "--value", nombre], timeout=15)
    return r.rc == 0 and r.out.strip() in ("activating", "active", "reloading", "deactivating")


def ncpu():
    try:
        return len(os.sched_getaffinity(0))
    except AttributeError:
        return os.cpu_count() or 1


# --------------------------------------------------------------------------------------------
# Configuración del VPS
# --------------------------------------------------------------------------------------------

def leer_kv(path):
    datos = {}
    for linea in Path(path).read_text(encoding="utf-8").splitlines():
        linea = linea.strip()
        if not linea or linea.startswith("#") or "=" not in linea:
            continue
        k, v = linea.split("=", 1)
        datos[k.strip()] = v.strip()
    return datos


def _redes(txt, campo):
    out = []
    for parte in [x for x in (txt or "").split(",") if x]:
        try:
            out.append(ipaddress.IPv4Network(parte, strict=False))
        except ValueError:
            raise ErrorOrden("FALLO", "ids.conf: %s tiene un valor inválido" % campo)
    return out


EDICIONES = ("laboratorio", "comercial")
# De dónde salen las actualizaciones (issue #34): solo versiones firmadas y aprobadas, también las firmadas
# que están a prueba, o cualquier commit de main (laboratorio). Lo hace cumplir ids-actualizar.sh.
CANALES = ("estable", "canario", "pruebas")
RE_FEED_AUTORIZADO = re.compile(r"(?:[a-z0-9][a-z0-9-]{0,60}|lista:[0-9a-f]{12}|ia:[A-Za-z0-9._:/@+-]{3,200})\Z")


def feeds_autorizados(texto):
    """«a,b» → [a, b] sin repetir; error si alguna no tiene forma de fuente."""
    salida = []
    for x in (y.strip() for y in (texto or "").split(",")):
        if not x or x in salida:
            continue
        if not RE_FEED_AUTORIZADO.match(x):
            raise ErrorOrden("INVALIDO", "fuente autorizada no válida: %s" % x[:80])
        salida.append(x)
    return salida


class Config:
    def __init__(self, kv):
        faltan = [k for k in ("VERSION", "NOMBRE_DNS", "TUN_BASE", "REDES_GESTION",
                              "PUERTO_PANEL", "POOL_DOCKER") if not kv.get(k)]
        if faltan:
            raise ErrorOrden("FALLO", "ids.conf: faltan " + ", ".join(faltan))
        self.version = kv["VERSION"]
        self.nombre_dns = kv["NOMBRE_DNS"]
        if kv["TUN_BASE"] not in ("100.64", "198.18"):
            raise ErrorOrden("FALLO", "ids.conf: TUN_BASE debe ser 100.64 o 198.18")
        self.tun_base = kv["TUN_BASE"]
        self.redes_gestion = _redes(kv["REDES_GESTION"], "REDES_GESTION")
        # Las redes heredadas solo conservan el acceso al firewall, no la confianza en cabeceras.
        self.redes_panel = (_redes(kv.get("REDES_PANEL", ""), "REDES_PANEL") +
                            _redes(kv.get("IPS_PROXY", ""), "IPS_PROXY"))
        self.ignoreip = kv.get("IGNOREIP_DUENO", "")
        self.puerto_panel = int(kv["PUERTO_PANEL"])
        self.pool = ipaddress.IPv4Network(kv["POOL_DOCKER"], strict=False)
        disposicion(self.pool)
        if not self.redes_gestion or not self.redes_panel:
            raise ErrorOrden("FALLO", "ids.conf: REDES_GESTION y REDES_PANEL no pueden estar vacías")
        # F1b: zona horaria con la que el panel muestra las fechas (opcional; por defecto la de
        # Ecuador: los clientes son ISP de Ecuador y todo se lee en su hora)
        self.zona = kv.get("ZONA_HORARIA") or "America/Guayaquil"
        if not RE_ZONA.match(self.zona):
            raise ErrorOrden("FALLO", "ids.conf: ZONA_HORARIA inválida")
        # SSL propio (opcional): con dominio, la web sirve HTTPS en el 443 (y en PUERTO_PANEL) con el
        # certificado de Let's Encrypt, y el 80 solo valida el certificado y redirige a https
        self.dominio = (kv.get("DOMINIO_PANEL") or "").strip().lower()
        if self.dominio and not RE_DOMINIO.match(self.dominio):
            raise ErrorOrden("FALLO", "ids.conf: DOMINIO_PANEL inválido")
        self.correo_acme = (kv.get("CORREO_ACME") or "").strip()
        if self.correo_acme and not RE_CORREO.match(self.correo_acme):
            raise ErrorOrden("FALLO", "ids.conf: CORREO_ACME inválido")
        # Edición (issue #23): «comercial» solo usa fuentes de inteligencia con licencia aprobada, más las
        # autorizadas aquí por contrato. Sin la clave, laboratorio: todo como siempre.
        self.edicion = (kv.get("EDICION") or EDICIONES[0]).strip().lower()
        if self.edicion not in EDICIONES:
            raise ErrorOrden("FALLO", "ids.conf: EDICION debe ser %s" % " o ".join(EDICIONES))
        self.feeds_autorizados = feeds_autorizados(kv.get("FEEDS_AUTORIZADOS"))
        # Sin la clave (servidores de antes), estable: solo versiones firmadas (decisión del dueño 2026-12-29)
        self.canal = (kv.get("CANAL") or CANALES[0]).strip().lower()
        if self.canal not in CANALES:
            raise ErrorOrden("FALLO", "ids.conf: CANAL debe ser %s" % ", ".join(CANALES))

    def entorno_edicion(self):
        """Variables de la política de licencias, iguales para el panel y para ids-reglas. En laboratorio,
        ninguna: el compose no cambia."""
        if self.edicion == EDICIONES[0]:
            return {}
        return {"IDS_EDICION": self.edicion, "IDS_FEEDS_AUTORIZADOS": ",".join(self.feeds_autorizados)}

    @property
    def red_tuneles(self):
        return ipaddress.IPv4Network(self.tun_base + ".0.0/16")

    @property
    def panel_desde(self):
        """Quién llega al panel; agrupa intervalos para que nft no los rechace."""
        return list(ipaddress.collapse_addresses(self.redes_panel))


def config():
    p = ruta("/etc/ids-maat/ids.conf")
    if not p.exists():
        raise ErrorOrden("FALLO", "no existe %s (¿se ejecutó install.sh?)" % p)
    return Config(leer_kv(p))


def imagenes():
    p = ruta("/etc/ids-maat/imagenes.json")
    if not p.exists():
        raise ErrorOrden("FALLO", "no existe %s" % p)
    d = json.loads(p.read_text(encoding="utf-8"))
    dev = bool(d.get("dev", False))
    imgs = d.get("imagenes") or {}
    # el panel es opcional aquí (un imagenes.json de F1a no lo trae); `panel aplicar` lo exige
    for parte in ("vpn", "suricata") + tuple(x for x in ("panel", "dns", "web") if x in imgs):
        ref = imgs.get(parte, "")
        if dev:
            if not RE_IMAGEN_DEV.match(ref or ""):
                raise ErrorOrden("FALLO", "imagenes.json: referencia de %s inválida" % parte)
        else:
            m = RE_IMAGEN_PROD.match(ref or "")
            if not m or m.group(1) != parte:
                raise ErrorOrden("FALLO", "imagenes.json: %s no es ghcr.io/mtandazo35/ids-maat-%s@sha256:…"
                                 % (parte, parte))
    # commit: el de main que puso ids-actualizar (o lab-actualizar); una release no lo trae
    commit = d.get("commit") if isinstance(d.get("commit"), str) and RE_COMMIT.match(d["commit"]) else ""
    return {"dev": dev, "version": d.get("version", ""), "vpn": imgs["vpn"],
            "suricata": imgs["suricata"], "panel": imgs.get("panel"), "dns": imgs.get("dns"),
            "web": imgs.get("web"), "commit": commit}


def leer_token():
    """El token del socket. Uno vacío o corto no vale (A-23): con él cualquier token vacío entraría."""
    t = ruta("/etc/ids-maat/orq_token").read_text(encoding="utf-8").strip()
    if len(t) < MIN_TOKEN:
        raise OSError("orq_token vacío o demasiado corto (mín. %d caracteres)" % MIN_TOKEN)
    return t


def meminfo():
    datos = {}
    for linea in kruta("/proc/meminfo").read_text(encoding="utf-8").splitlines():
        partes = linea.split()
        if len(partes) >= 2 and partes[0].endswith(":"):
            try:
                datos[partes[0][:-1]] = int(partes[1]) // 1024
            except ValueError:
                pass
    return {"total": datos.get("MemTotal", 0), "disponible": datos.get("MemAvailable", 0)}


# --------------------------------------------------------------------------------------------
# Identificadores y asignación (§3)
# --------------------------------------------------------------------------------------------

def disposicion(pool):
    pool = ipaddress.IPv4Network(pool, strict=False)
    if pool.prefixlen == 24:
        core = ipaddress.IPv4Network((int(pool.network_address), 29))
        inicio, paso, prefijo, n_max = 32, 8, 29, 28
    elif pool.prefixlen == 16:
        core = ipaddress.IPv4Network((int(pool.network_address) + 255 * 256, 24))
        inicio, paso, prefijo, n_max = 16, 16, 28, 250
    else:
        raise ErrorOrden("FALLO", "ids.conf: POOL_DOCKER debe ser un /24 (o el /16 heredado)")

    def subred(n):
        if not 1 <= n <= n_max:
            raise ErrorOrden("INVALIDO", "N debe estar entre 1 y %d" % n_max)
        return str(ipaddress.IPv4Network((int(pool.network_address) + inicio + paso * (n - 1), prefijo)))

    return {"panel_red": str(core), "panel_puerta": str(core[1]), "panel_ip": str(core[2]),
            "web_ip": str(core[3]), "n_max": n_max, "subred": subred}


def derivar(n, tun_base, pool=None):
    pool = pool or ipaddress.IPv4Network("10.254.0.0/24")
    base = "%s.%d" % (tun_base, n)
    subred = disposicion(pool)["subred"](n)
    return {"n": n, "puerto": 1194 + n - 1, "tun_net": base + ".0/24", "tun_red": base + ".0",
            "sensor": base + ".1", "mk": base + ".2", "subred": str(subred),
            "cluster_id": 100 + n}


# Punto «directo» (decision del user, 2026-10-18): sin VPN, para quien trabaja en la LAN. El MikroTik
# manda el espejo a un puerto UDP propio del punto en el host (el del contenedor es TZSP_PUERTO) y el
# panel llega a su API en su IP de la LAN. Solo LAN: la IP del MikroTik tiene que ser privada o CGNAT.
MODOS = ("vpn", "directo")
REDES_LAN = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10")


def puerto_espejo(n):
    """El puerto UDP del host por el que entra el espejo de un punto directo (37008 + N - 1)."""
    return TZSP_PUERTO + n - 1


def es_directo(p):
    return (p.get("modo") or "vpn") == "directo"


def formato_cpus(cpus):
    cpus = sorted(set(cpus))
    trozos = []
    i = 0
    while i < len(cpus):
        j = i
        while j + 1 < len(cpus) and cpus[j + 1] == cpus[j] + 1:
            j += 1
        trozos.append(str(cpus[i]) if i == j else "%d-%d" % (cpus[i], cpus[j]))
        i = j + 1
    return ",".join(trozos)


def leer_cpus(txt):
    out = set()
    for trozo in [x for x in (txt or "").split(",") if x]:
        if "-" in trozo:
            a, b = trozo.split("-", 1)
            out.update(range(int(a), int(b) + 1))
        else:
            out.add(int(trozo))
    return out


def cpuset_suricata(nc, hilos, ocupadas):
    """Las `hilos` CPU libres más bajas a partir de la 2; si no quedan, 2-<nc-1> compartido."""
    if nc <= 2:
        return None
    libres = [c for c in range(2, nc) if c not in ocupadas]
    if len(libres) >= hilos:
        return formato_cpus(libres[:hilos])
    return formato_cpus(range(2, nc))


def coste_punto(perfil, hilos):
    return PERFILES[perfil]["reserva_mb"] + MEM_VPN_MB + ANILLO_MB_POR_HILO * hilos


def memoria_comprometida(puntos):
    """puntos: lista de (perfil, hilos). Fórmula de INSTANCIA §10.3."""
    total = sum(coste_punto(p[0], p[1]) + (MEM_DNS_MB if len(p) > 2 and p[2] else 0) for p in puntos)
    reserva_t = max([PERFILES[p[0]]["reserva_mb"] for p in puntos] or [0])
    return total + reserva_t + RESERVA_HOST_MB + RESERVA_PANEL_MB


def cabe(puntos, nuevo, mem):
    pf = nuevo[0]
    if memoria_comprometida(puntos + [nuevo]) > mem["total"]:
        return False
    return mem["disponible"] >= PERFILES[pf]["reserva_mb"] + MARGEN_DISPONIBLE_MB + (MEM_DNS_MB if len(nuevo) > 2 and nuevo[2] else 0)


def caben(puntos, mem, dns_activo=False, n_max=N_MAX):
    out = {}
    for pf in PERFILES:
        k = 0
        lista = list(puntos)
        while k < n_max:
            nuevo = (pf, 1, dns_activo)
            if memoria_comprometida(lista + [nuevo]) > mem["total"]:
                break
            dns_mb = MEM_DNS_MB if dns_activo else 0
            if mem["disponible"] - k * (coste_punto(pf, 1) + dns_mb) < PERFILES[pf]["reserva_mb"] + MARGEN_DISPONIBLE_MB + dns_mb:
                break
            lista.append(nuevo)
            k += 1
        out[pf] = k
    return out


def hash_clave(clave, sal=None):
    sal = sal if sal is not None else secrets.token_bytes(16)
    h = hashlib.scrypt(clave.encode("utf-8"), salt=sal, n=16384, r=8, p=1, dklen=32)
    return "scrypt$16384$8$1$%s$%s" % (sal.hex(), h.hex())


def nueva_clave():
    alfabeto = string.ascii_letters + string.digits
    return "".join(secrets.choice(alfabeto) for _ in range(24))


def nuevo_usuario():
    return "vpn" + secrets.token_hex(3)


# --------------------------------------------------------------------------------------------
# Clave VPN del punto guardada CIFRADA (el user, 2026-10-16: «el plan es que las vpn se carguen ya
# todo»). Antes el orquestador solo guardaba su hash (ovpn-auth la verifica) y la clave en claro
# vivía una sola entrega: si no llegaba al panel (alta o regeneración por la consola, orquestador
# reiniciado a mitad) los comandos salían con <CLAVE-VPN> y había que regenerarla, cortando el
# MikroTik. Ahora se guarda cifrada con la clave maestra del VPS (AES-256-GCM, el mismo formato
# `enc1:` y el mismo dato asociado `vpn:<pid>` que secretos.py del panel) y los comandos salen
# siempre completos. Los respaldos no llevan la clave maestra: un respaldo solo no la descifra.
# --------------------------------------------------------------------------------------------
CLAVE_VPN_PREFIJO = "enc1:"
PANEL_VPN_CLAVES = "/srv/ids/panel/conf/vpn-claves.json"     # la copia del panel (puntos_web.py)
RE_HASH_CLAVE = re.compile(r"scrypt\$([0-9]{1,8})\$([0-9]{1,3})\$([0-9]{1,3})\$([0-9a-f]{32})\$([0-9a-f]{64})")


class ClaveNoDisponible(Exception):
    """Sin python3-cryptography, sin clave maestra legible o con un valor que no se descifra."""


def _aesgcm():
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError:
        raise ClaveNoDisponible("falta python3-cryptography") from None
    try:
        k = bytes.fromhex(ruta(MASTER_KEY).read_text(encoding="ascii").strip())
    except (OSError, ValueError, UnicodeError):
        raise ClaveNoDisponible("no se puede leer la clave maestra") from None
    if len(k) != 32:
        raise ClaveNoDisponible("la clave maestra no tiene 32 bytes")
    return AESGCM(k)


def _asoc_vpn(pid):
    return ("vpn:%s" % pid).encode("utf-8")


def cifrar_clave_vpn(pid, clave):
    nonce = os.urandom(12)
    return CLAVE_VPN_PREFIJO + base64.b64encode(
        nonce + _aesgcm().encrypt(nonce, clave.encode("utf-8"), _asoc_vpn(pid))).decode("ascii")


def descifrar_clave_vpn(pid, valor):
    """La clave en claro de un valor `enc1:` del punto `pid`. Un valor sin cifrar, manipulado o de
    otro punto (el dato asociado lleva el pid) lanza ClaveNoDisponible: nunca se acepta en claro."""
    if not isinstance(valor, str) or not valor.startswith(CLAVE_VPN_PREFIJO):
        raise ClaveNoDisponible("valor sin cifrar o ilegible")
    try:
        bruto = base64.b64decode(valor[len(CLAVE_VPN_PREFIJO):], validate=True)
    except ValueError:
        raise ClaveNoDisponible("valor cifrado ilegible") from None
    if len(bruto) < 12 + 16:
        raise ClaveNoDisponible("valor cifrado ilegible")
    aead = _aesgcm()
    try:
        return aead.decrypt(bruto[:12], bruto[12:], _asoc_vpn(pid)).decode("utf-8")
    except Exception:  # noqa: BLE001 - InvalidTag (manipulado o de otro punto) o texto que no es UTF-8
        raise ClaveNoDisponible("valor cifrado manipulado o de otro punto") from None


def clave_es_vigente(pid, usuario, clave):
    """¿Es `clave` la que acepta hoy ovpn-auth para `usuario`? Se comprueba con el hash scrypt del
    fichero de usuarios del punto (las mismas cotas que ovpn-auth): así nunca se da por buena una
    clave vieja (regenerada sin guardarla, o una copia antigua del panel)."""
    try:
        lineas = ruta("/srv/ids/puntos/%s/vpn/usuarios" % pid).read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeError):
        return False
    for linea in lineas:
        nombre, sep, resto = linea.strip().partition(":")
        if not sep or nombre != usuario:
            continue
        m = RE_HASH_CLAVE.fullmatch(resto)
        if not m:
            return False
        n, r, p = int(m.group(1)), int(m.group(2)), int(m.group(3))
        if n < 2 or n > 1 << 20 or n & (n - 1) or not 1 <= r <= 32 or not 1 <= p <= 16:
            return False
        try:
            calculado = hashlib.scrypt(clave.encode("utf-8"), salt=bytes.fromhex(m.group(4)), n=n, r=r, p=p,
                                       maxmem=64 * 1024 * 1024, dklen=32)
        except (ValueError, MemoryError):
            return False
        return hmac.compare_digest(calculado, bytes.fromhex(m.group(5)))
    return False


# --------------------------------------------------------------------------------------------
# Plantillas (render con str.replace de @@X@@)
# --------------------------------------------------------------------------------------------

def renderizar(texto, valores, lineas=None):
    """Sustituye @@X@@; una línea que es solo @@L@@ (con `lineas`) se cambia por su texto o se quita.
    Falla si queda algún marcador."""
    lineas = lineas or {}
    out = []
    for linea in texto.split("\n"):
        m = re.fullmatch(r"\s*@@([A-Z0-9_]+)@@\s*", linea)
        if m and m.group(1) in lineas:
            valor = lineas[m.group(1)]
            if valor:
                out.append(valor)
            continue
        out.append(linea)
    texto = "\n".join(out)
    for k, v in valores.items():
        texto = texto.replace("@@%s@@" % k, str(v))
    sobran = sorted(set(RE_MARCADOR.findall(texto)))
    if sobran:
        raise ErrorOrden("FALLO", "plantilla: marcadores sin valor: " + ", ".join(sobran))
    return texto


def leer_plantilla(nombre):
    return (dir_plantillas() / nombre).read_text(encoding="utf-8")


def estado_dns(pid=None):
    """¿Está encendido el DNS del IDS? Con `pid`, el de ese punto; sin él, el de alguno.

    dns.json sin «puntos» vale para todos los de túnel, también los que se creen después (así lo deja
    encenderlo sin decir punto). Con «puntos», solo para esos: un punto nuevo ("" aquí, antes de tener
    pid) nace apagado."""
    path = ruta("/srv/ids/estado/dns.json")
    if not path.exists():
        return False
    datos = json.loads(path.read_text(encoding="utf-8"))
    puntos = datos.get("puntos")
    if datos.get("v") != 1 or not isinstance(datos.get("activo"), bool) or not (
            puntos is None or isinstance(puntos, list) and all(isinstance(x, str) for x in puntos)):
        raise ErrorOrden("FALLO", "estado DNS inválido")
    if not datos["activo"] or puntos is None:
        return datos["activo"]
    return bool(puntos) if pid is None else pid in puntos


def render_compose(p, imgs, version, nc, raiz_host="/", dns_activo=None):
    """p: dict del punto (pid, n, puerto, tun_net, sensor, mk, api_puerto, perfil, hilos,
    cpuset_suricata, subred)."""
    prefijo = "" if raiz_host in ("/", "") else raiz_host.replace("\\", "/").rstrip("/")
    sur_cpu = p.get("cpuset_suricata")
    directo = es_directo(p)
    dns_activo = estado_dns(p["pid"]) if dns_activo is None else dns_activo
    bloque_dns = None
    if dns_activo and not directo:
        if not imgs.get("dns"):
            raise ErrorOrden("FALLO", "imagenes.json no trae la imagen dns")
        bloque_dns = '''  dns:
    image: @@IMAGEN_DNS@@
    container_name: ids-@@PID@@-dns
    network_mode: "service:vpn"
    depends_on: { vpn: { condition: service_healthy, restart: true } }
    restart: unless-stopped
    labels: { ids-maat.punto: "@@PID@@", ids-maat.parte: "dns", ids-maat.version: "@@VERSION@@" }
    cap_drop: [ALL]
    cap_add: [NET_BIND_SERVICE, SETUID, SETGID]
    security_opt: ["no-new-privileges:true"]
    read_only: true
    tmpfs: ["/run:size=8m", "/tmp:size=4m"]
    environment: { PUNTO: "@@PID@@", TUN_SENSOR: "@@TUN_SENSOR@@", TUN_MK: "@@TUN_MK@@", REDES_CLIENTES: "@@REDES_CLIENTES@@", TZ: "UTC" }
    volumes:
      - @@RAIZ@@/srv/ids/dns:/dns:ro
    logging: { driver: journald, options: { tag: ids-dns } }
    mem_limit: @@MEM_DNS@@
    mem_reservation: 256m
    pids_limit: 32
    healthcheck: { test: ["CMD", "/usr/local/bin/salud-dns"], interval: 30s, timeout: 10s, retries: 3, start_period: 30s, start_interval: 5s }'''
    valores = {
        "PID": p["pid"], "N": p["n"], "PUERTO": p["puerto"], "TUN_NET": p["tun_net"],
        "TUN_SENSOR": p["sensor"], "TUN_MK": p["mk"], "API_PUERTO": p["api_puerto"],
        "TZSP_PUERTO": TZSP_PUERTO, "TZSP_BYTES": TZSP_BYTES, "ESPERA_MON": IDS_ESPERA_MON_S,
        "IMAGEN_VPN": imgs["vpn"], "IMAGEN_SURICATA": imgs["suricata"], "VERSION": version,
        "RAIZ": prefijo, "HILOS": p["hilos"],
        "MEM_SURICATA": "%dm" % PERFILES[p["perfil"]]["reserva_mb"], "MEM_VPN": "%dm" % MEM_VPN_MB,
        "SUBRED": p["subred"],
        "IMAGEN_DNS": imgs.get("dns") or "",
        "MEM_DNS": "%dm" % MEM_DNS_LIMITE_MB,
        "REDES_CLIENTES": " ".join(redes_por_defecto(config())) if bloque_dns else "",
    }
    # un punto directo no lleva túnel: publica su puerto UDP del espejo en vez del de OpenVPN, no
    # necesita /dev/net/tun y le dice al contenedor el modo y la IP del MikroTik en la LAN
    lineas = {
        "BLOQUE_DNS": bloque_dns,
        "LINEA_CPUSET_SURICATA": '    cpuset: "%s"' % sur_cpu if sur_cpu else None,
        "LINEA_DEVICES": None if directo else '    devices: ["/dev/net/tun:/dev/net/tun"]',
        "LINEA_PUERTOS": ('    ports: ["%s:%s/udp"]' % (p["puerto"], TZSP_PUERTO) if directo
                          else '    ports: ["%s:1194/tcp"]' % p["puerto"]),
        "LINEA_MODO": '      MODO: "directo"' if directo else None,
        "LINEA_MK_IP": '      MK_IP: "%s"' % p["mk_ip"] if directo else None,
        "LINEA_REDES_CLIENTES": ('      REDES_CLIENTES: "%s"' % ",".join(redes_por_defecto(config()))
                                 if not directo else None),
    }
    return renderizar(leer_plantilla("compose.yml.tmpl"), valores, lineas)


def render_server_conf(pid, tun_red, ros_version, compat_v6, redes=()):
    lineas = {
        "RUTAS_CLIENTES": "\n".join(_rutas_openvpn("route", redes)),
        "LINEA_TLS_CIPHER": 'tls-cipher "DEFAULT:@SECLEVEL=0"' if compat_v6 in ("seclevel0", "legacy") else None,
        "LINEA_TLS_CERT_PROFILE": "tls-cert-profile legacy" if compat_v6 == "legacy" else None,
    }
    valores = {"PID": pid, "TUN_RED": tun_red,
               "FALLBACK": "AES-256-CBC" if int(ros_version) == 6 else "AES-256-GCM"}
    return renderizar(leer_plantilla("server.conf.tmpl"), valores, lineas)


def _rutas_openvpn(directiva, redes):
    for red in redes:
        net = ipaddress.IPv4Network(str(red))
        yield "%s %s %s" % (directiva, net.network_address, net.netmask)


def render_ccd(mk, redes=()):
    # OpenVPN descarta orígenes sin iroute; los abonados consultan con su IP (2026-12-24).
    lineas = ["ifconfig-push %s 255.255.255.0" % mk]
    return "\n".join(lineas + list(_rutas_openvpn("iroute", redes))) + "\n"


def render_usuarios(pid, usuario, hash_txt):
    return "# ids-maat %s — generado por ids-orq; no editar\n%s:%s\n" % (pid, usuario, hash_txt)


def huella_clave_vpn(pid):
    """Huella de la clave VPN VIGENTE del punto: sha256 del fichero de usuarios (usuario + hash
    scrypt con sal propia), recortada. Cambia en cada regeneración (también por la CLI) y no dice
    nada de la clave. El panel la guarda junto a la clave cifrada y solo la pone en los comandos
    si coincide: así nunca da una clave vieja como buena. None si el fichero no se puede leer."""
    try:
        return hashlib.sha256(ruta("/srv/ids/puntos/%s/vpn/usuarios" % pid).read_bytes()).hexdigest()[:16]
    except OSError:
        return None


def render_threshold(pid):
    return "# ids-maat %s — generado por ids-orq; no editar\n" % pid


def _elems_ip(redes):
    return ", ".join(str(r.network_address) if r.prefixlen == 32 else str(r) for r in redes)


def render_nft(cfg, puertos, origenes):
    """puertos: lista de int; origenes: lista de (pid, puerto, ip) o (pid, puerto, ip, proto). Sin
    proto, «tcp»: el origen fijo de la VPN. «udp» filtraría un espejo directo por origen; desde
    2026-10-20 puertos_y_origenes no lo pide (el espejo directo entra desde cualquier IP)."""
    puertos = sorted(set(int(x) for x in puertos))
    elementos = "elements = { %s } " % ", ".join(str(x) for x in puertos) if puertos else ""
    def _linea(o):
        pid, puerto, ip = o[:3]
        proto = o[3] if len(o) > 3 else "tcp"
        return ('    meta l4proto %s ct direction original ct status dnat ct original proto-dst %d '
                'ip saddr != %s counter drop comment "%s %s"'
                % (proto, puerto, ip, "espejo directo" if proto == "udp" else "origen fijo", pid))
    lineas_origen = "\n".join(_linea(o) for o in sorted(origenes, key=lambda o: tuple(o[:3])))
    # con dominio (SSL propio) el panel también se publica en el 443, para las mismas redes que el
    # PUERTO_PANEL; el 80 queda abierto a todos: Let's Encrypt valida desde IPs que no se conocen y
    # la web en él solo entrega el reto y redirige a https
    panel = [cfg.puerto_panel] + ([PUERTO_HTTPS] if cfg.dominio else [])
    publicados = panel + ([PUERTO_HTTP] if cfg.dominio else [])
    def _conj(xs):
        return str(xs[0]) if len(xs) == 1 else "{ %s }" % ", ".join(str(x) for x in xs)
    valores = {"GESTION": _elems_ip(cfg.redes_gestion), "PROXY": _elems_ip(cfg.panel_desde),
               "PUERTOS_VPN": elementos, "PUERTOS_PANEL": _conj(panel),
               "PUERTOS_PUBLICADOS": _conj(publicados)}
    return renderizar(leer_plantilla("ids_host.nft.tmpl"), valores,
                      {"LINEAS_ORIGEN_FIJO": lineas_origen or None})


def puertos_y_origenes(puntos):
    """Lo que el firewall del host deja publicado: el puerto de cada punto (OpenVPN por TCP o, en
    uno directo, el del espejo por UDP) y desde dónde. El espejo de un punto directo entra desde
    cualquier IP (el dueño, 2026-10-20: «necesito que escuche cualquier IP»): el MikroTik puede
    mandarlo desde una IP que no es la de su API. Solo la VPN puede llevar origen fijo."""
    puertos, origenes = [], []
    for p in puntos:
        puertos.append(p["puerto"])
        if es_directo(p):
            continue
        if p.get("origen_ip"):
            origenes.append((p["pid"], p["puerto"], p["origen_ip"]))
    return puertos, origenes


def entorno_panel(cfg):
    """Entorno del panel (CONTRATO-F1b, interfaz fija). El mismo para el servicio y para las
    órdenes de un solo uso (crear-admin, restablecer). El token va por fichero, nunca en claro."""
    return {
        # Las redes de acceso no confieren confianza en las cabeceras.
        "IDS_PROXY": "",
        "IDS_EMPRESA": cfg.nombre_dns,
        "IDS_PUERTO": str(PANEL_PUERTO),
        "IDS_TZ": cfg.zona,
        "TZ": "UTC",
        "IDS_ORQ_SOCK": "/run/ids-orq/orq.sock",
        "IDS_ORQ_TOKEN": "/run/secrets/orq_token",
        "IDS_PANEL_DIR": PANEL_DIR,
        "IDS_DATOS": "/srv/ids/datos",
        "IDS_RUN": "/srv/ids/run",
        # CONTRATO-F2 §10.3: secretos del panel cifrados con la clave maestra (montada ro)
        "IDS_MASTER_KEY": "/run/secrets/master_key",
        **cfg.entorno_edicion(),
    }


def render_core(cfg, imagen_panel, version, raiz_host="/", imagen_web=None):
    """compose.yml del núcleo (proyecto ids-core)."""
    redes = disposicion(cfg.pool)
    prefijo = "" if raiz_host in ("/", "") else raiz_host.replace("\\", "/").rstrip("/")
    variables = entorno_panel(cfg)
    if imagen_web:
        # La web interna establece las cabeceras reenviadas al panel.
        variables["IDS_PROXY"] = ",".join(filter(None, (variables["IDS_PROXY"], redes["web_ip"])))
    entorno = "\n".join('      %s: "%s"' % kv for kv in variables.items())
    valores = {"IMAGEN_PANEL": imagen_panel, "VERSION": version, "RAIZ": prefijo,
               "PUERTO_PANEL": cfg.puerto_panel, "PUERTO_CONTENEDOR": PANEL_PUERTO,
               "UID": UID_PANEL, "GID": GID_PANEL, "MEM_PANEL": "%dm" % RESERVA_PANEL_MB,
               "PANEL_IP": redes["panel_ip"], "PANEL_RED": redes["panel_red"], "PANEL_PUERTA": redes["panel_puerta"],
               "CONTENEDOR": PANEL_CONTENEDOR, "PROYECTO": CORE_PROYECTO}
    texto = renderizar(leer_plantilla("core.yml.tmpl"), valores, {"LINEAS_ENTORNO": entorno})
    if imagen_web:
        texto = texto.replace('    ports: ["%s:%s/tcp"]\n' % (cfg.puerto_panel, PANEL_PUERTO), "")
        puertos = ["%s:8080" % cfg.puerto_panel]
        if cfg.dominio:
            puertos += ["%s:8080" % PUERTO_HTTPS, "%s:%s" % (PUERTO_HTTP, WEB_HTTP_INTERNO)]
        web = '''  web:
    image: %s
    container_name: ids-core-web
    restart: unless-stopped
    labels: { ids-maat.parte: "web", ids-maat.version: "%s" }
    user: "10510:10510"
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    read_only: true
    tmpfs: ["/tmp:size=64m", "/run/ids-web:size=8m,uid=10510,gid=10510"]
    ports: [%s]
    networks:
      core: { ipv4_address: %s }
    environment:
      IDS_WEB_UPSTREAM: "http://%s:%s"%s
    volumes:
      - %s/srv/ids/tls:/tls:ro%s
    logging: { driver: journald, options: { tag: ids-web } }
    mem_limit: 128m
    healthcheck:
      test: ["CMD", "/usr/local/bin/salud-web"]
      interval: 30s
      timeout: 10s
      retries: 3
      start_period: 30s
''' % (imagen_web, version, ", ".join('"%s/tcp"' % x for x in puertos), redes["web_ip"], redes["panel_ip"], PANEL_PUERTO,
       '\n      IDS_WEB_DOMINIO: "%s"' % cfg.dominio if cfg.dominio else "", prefijo,
       "\n      - %s%s:/acme:ro" % (prefijo, ACME_DIR) if cfg.dominio else "")
        texto = texto.replace("networks:\n  core:\n", web + "networks:\n  core:\n")
    return texto


def valores_suricata(sensor, home_net, rule_path, n, hilos, perfil, hs):
    pf = PERFILES[perfil]
    return {
        "SENSOR_NAME": sensor, "HOME_NET": home_net, "RULE_PATH": rule_path,
        "CLUSTER_ID": str(100 + int(n)), "HILOS": str(hilos), "RING_SIZE": "1024",
        "BLOCK_SIZE": "131072", "SNAPLEN": "32768", "DETECT_PROFILE": pf["detect"],
        "SGH_MPM_CONTEXT": pf["sgh"], "MPM_ALGO": "hs" if hs else "ac-ks",
        "SPM_ALGO": "hs" if hs else "bm", "FLOW_MEMCAP": pf["flow"],
        "STREAM_MEMCAP": pf["stream"], "REASSEMBLY_MEMCAP": pf["reassembly"],
        "DEFRAG_MEMCAP": pf["defrag"],
    }


def render_suricata(tmpl, manifiesto, valores):
    """Sustituye cada @@X@@ de la plantilla de la imagen; falla si sobra o falta alguno."""
    if not isinstance(manifiesto, dict) or manifiesto.get("v") != 1:
        raise ErrorOrden("FALLO", "plantilla.json: versión no soportada")
    marc = set(manifiesto.get("marcadores") or [])
    en_tmpl = set(RE_MARCADOR.findall(tmpl))
    if en_tmpl - marc:
        raise ErrorOrden("FALLO", "suricata.yaml.tmpl: marcadores no declarados: " + ", ".join(sorted(en_tmpl - marc)))
    if marc - en_tmpl:
        raise ErrorOrden("FALLO", "suricata.yaml.tmpl: faltan marcadores: " + ", ".join(sorted(marc - en_tmpl)))
    if set(valores) != marc:
        raise ErrorOrden("FALLO", "plantilla.json: marcadores distintos de los que conoce ids-orq: "
                         + ", ".join(sorted(set(valores) ^ marc)))
    for k, v in valores.items():
        tmpl = tmpl.replace("@@%s@@" % k, str(v))
    if RE_MARCADOR.search(tmpl):
        raise ErrorOrden("FALLO", "suricata.yaml: quedan marcadores sin sustituir")
    return tmpl


def home_net(redes):
    """HOME_NET del suricata.yaml del punto: todo el espacio de abonados de un ISP
    (REDES_POR_DEFECTO: privadas y CGNAT) y, detrás, los prefijos del punto que caen fuera de él
    (públicos: sensor POST-NAT). Decisión del dueño 2026-10-15: Suricata analiza como abonado
    cualquier red privada que llegue por el espejo, esté o no en los prefijos (con prefijos
    estrechos el punto salía sano y con 0 alertas), y cambiar prefijos privados no lo reinicia:
    solo los usan el espejo del MikroTik y el panel."""
    base = [ipaddress.ip_network(r) for r in REDES_POR_DEFECTO]
    extra = []
    for r in redes:
        n = ipaddress.ip_network(r, strict=False)
        if r not in extra and not any(n.version == b.version and n.subnet_of(b) for b in base):
            extra.append(r)
    return "[" + ",".join(list(REDES_POR_DEFECTO) + extra) + "]"


# La CA del VPS va en el script del MikroTik (VPN-01): es pública. Solo pasa lo que cabe en una
# cadena RouterOS sin escapar nada (base64, «-», espacios y saltos de línea): ni comillas, ni «$»,
# ni «\», ni «[», ni «?» (que la terminal toma por la ayuda). `/file set contents=` admite como
# mucho 4095 bytes en v6; una CA RSA 2048 en PEM ocupa unos 1,2 KB.
RE_CA_PEM = re.compile(r"^[A-Za-z0-9+/= \n-]+\Z")
CA_PEM_MAX = 4000


def leer_ca_pem(path=None):
    """El ca.crt del VPS (/srv/ids/pki/ca.crt) listo para el script del MikroTik. Nunca una clave:
    un PEM con «PRIVATE» se rechaza aunque esté en ese fichero."""
    path = ruta("/srv/ids/pki/ca.crt") if path is None else Path(path)
    try:
        txt = Path(path).read_text(encoding="ascii").replace("\r", "").strip()
    except (OSError, UnicodeError) as e:
        raise ErrorOrden("FALLO", "no se puede leer la CA del VPS (%s): %s" % (path, e))
    if not txt or "PRIVATE" in txt or not RE_CA_PEM.match(txt) or len(txt) > CA_PEM_MAX:
        raise ErrorOrden("FALLO", "la CA del VPS (%s) no es un certificado PEM utilizable en RouterOS" % path)
    return txt


def lineas_ca_mikrotik(pid, ca_pem):
    """Líneas RouterOS que llevan la CA del VPS al router (6.49 y v7, el mismo método en los dos):
    `/file print file=X` crea X.txt, `/file set contents=` le pone el PEM (con \\n de RouterOS),
    `/certificate import` lo importa como `X.txt_0` y el fichero se borra. El nombre lleva el
    prefijo `ids-maat-ca-<pid>`: la baja lo quita con `/certificate remove [find name~"^ids-maat-ca-<pid>"]`
    (los certificados no llevan comentario)."""
    nombre = "ids-maat-ca-%s" % pid
    fichero = nombre + ".txt"
    cuerpo = ca_pem.replace("\r", "").strip().replace("\n", "\\n")
    return (
        "# CA del VPS (pública): con ella el MikroTik verifica al servidor (verify-server-certificate)\n"
        "/file print file=%s\n"
        ":delay 2s\n"
        "/file set [find name=\"%s\"] contents=\"%s\\n\"\n"
        "/certificate import file-name=%s passphrase=\"\"\n"
        "/certificate set [find name~\"^%s\"] trusted=yes\n"
        "/file remove [find name=\"%s\"]\n"
        % (nombre, fichero, cuerpo, fichero, nombre, fichero))


IP_HOST_TTL_S = 300
_ip_host_cache = {}


def ip_host_hacia(ip, t=None):
    """La IP del host por la que sale hacia `ip` (`ip -4 route get`): la que el MikroTik de un punto
    directo pone de sniff-target y desde la que le llega el panel a la API. None si no se sabe.
    Se guarda unos minutos: el estado la pide cada pocos segundos."""
    t = ahora() if t is None else t
    guardada = _ip_host_cache.get(ip)
    if guardada and t - guardada[0] < IP_HOST_TTL_S:
        return guardada[1]
    r = ejecutar(["ip", "-4", "-o", "route", "get", str(ip)], timeout=10)
    m = re.search(r"\bsrc (\d{1,3}(?:\.\d{1,3}){3})\b", r.out) if r.rc == 0 else None
    valor = m.group(1) if m else None
    _ip_host_cache[ip] = (t, valor)
    return valor


def comandos_directo(p, ip_host=None):
    """Lo que el MikroTik de un punto directo necesita saber: no hay VPN que crear, solo adónde manda
    el espejo. De la API, nada (el dueño, 2026-10-21: «eso no va»): se configura en la ficha del
    punto y «Probar la conexión» la comprueba y crea el certificado si falta. Lo mismo en v6 y v7."""
    host = ip_host or "<IP-DEL-HOST>"
    return (
        "# ids-maat %s (%s) · N=%s · conexión directa (sin VPN, solo LAN) · MikroTik %s\n"
        "# Este punto no lleva VPN: no hay nada que pegar para conectarlo.\n"
        "#\n"
        "# Espejo (TZSP por UDP): en las reglas sniff-tzsp del MikroTik usa\n"
        "#   sniff-target=%s sniff-target-port=%s\n"
        "# Se acepta desde cualquier IP del router; lo que importa es el puerto: %s.\n"
        % (p["pid"], p["nombre"], p["n"], p["mk_ip"], host, p["puerto"], p["puerto"]))


def comandos_mikrotik(p, nombre_dns, clave=None, ca_pem=None, aviso_cert=None):
    """Bloque de `ids-orq punto ovpn-client` (§5.12). p: pid, nombre, n, puerto, tun_net, sensor,
    ros_version, api_puerto. Sin clave se imprime <CLAVE-VPN>. `ca_pem`: el ca.crt del VPS (si no
    se da, se lee de /srv/ids/pki). `aviso_cert`: texto que va en la cabecera (p. ej. que el
    certificado del servidor de ese punto todavía no lleva el nombre del VPS)."""
    pid = p["pid"]
    ros = int(p["ros_version"])
    pw = clave if clave else "<CLAVE-VPN>"
    cifrado_v7 = "aes256-cbc" if ros == 6 else "aes256-gcm"
    # v6: el respaldo del servidor es AES-256-CBC y RouterOS 7 no negocia el cifrado (solo manda
    # IV_PROTO=2), asi que con cipher=aes256-cbc tambien conecta: valen los dos bloques (asi crea el
    # panel todos los puntos). v7: respaldo GCM, y el v6 (solo CBC) no conecta.
    if ros == 6:
        version = "RouterOS 6.49+ o 7 (AES-256-CBC)"
        nota = "Conectan los dos bloques: pega el de la versión de tu MikroTik."
    else:
        version = "declarado RouterOS v7"
        nota = "El bloque v6 solo conecta tras: ids-orq punto ajustar %s --ros 6" % pid
    ca = lineas_ca_mikrotik(pid, ca_pem if ca_pem is not None else leer_ca_pem())
    # El script SOLO crea la VPN (la CA del VPS y el ovpn-client). Sin reglas de firewall ni rutas
    # (el user, 2026-10-15: «eso no va»), sin certificado para la API-SSL (2026-10-15) y sin el
    # usuario ni el grupo de la API (el user, 2026-10-16: «lo de la vpn está bien, toca sacar el user
    # que crea»): el usuario de la API, si se quiere usar, lo crea el operador en el router.
    comun = ""
    cabecera_aviso = "".join("# AVISO: %s\n" % x for x in (aviso_cert or "").splitlines() if x.strip())
    return (
        "# ids-maat %s (%s) · N=%s · puerto %s · túnel %s · %s\n"
        "# %s\n"
        "# Antes de pegar: el reloj del router en hora (/system ntp client). El certificado del\n"
        "# servidor vale desde 2 días antes de emitirse; con el reloj más atrasado, el MikroTik lo rechaza.\n"
        "%s"
        "#\n"
        "# --- RouterOS v7 ---\n"
        "%s"
        "/interface ovpn-client add name=ids-vpn connect-to=%s port=%s protocol=tcp mode=ip \\\n"
        "    user=%s password=%s cipher=%s auth=sha1 verify-server-certificate=yes \\\n"
        "    add-default-route=no use-peer-dns=no disabled=no\n"
        "%s"
        "#\n"
        "# --- RouterOS v6 (6.49 o superior) ---\n"
        "%s"
        "/interface ovpn-client add name=ids-vpn connect-to=%s port=%s mode=ip \\\n"
        "    user=%s password=%s cipher=aes256 auth=sha1 verify-server-certificate=yes \\\n"
        "    add-default-route=no disabled=no\n"
        "%s"
        % (pid, p["nombre"], p["n"], p["puerto"], p["tun_net"], version,
           nota,
           cabecera_aviso,
           ca,
           nombre_dns, p["puerto"], p["usuario"], pw, cifrado_v7,
           comun,
           ca,
           nombre_dns, p["puerto"], p["usuario"], pw,
           comun))


# --------------------------------------------------------------------------------------------
# Docker
# --------------------------------------------------------------------------------------------

def nombres_contenedores(pid):
    return {"vpn": "ids-%s-vpn" % pid, "suricata": "ids-%s-suricata" % pid}


def _epoch_rfc3339(txt):
    if not txt or txt.startswith("0001-"):
        return None
    m = re.match(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.\d+)?(Z|[+-]\d{2}:\d{2})?$", txt)
    if not m:
        return None
    base = dt.datetime.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S")
    zona = m.group(2) or "Z"
    off = 0
    if zona != "Z":
        signo = 1 if zona[0] == "+" else -1
        off = signo * (int(zona[1:3]) * 3600 + int(zona[4:6]) * 60)
    return int(base.replace(tzinfo=dt.timezone.utc).timestamp()) - off


def docker_inspect(nombres):
    """{nombre: {estado, salud, inicio, imagen, ref, memoria, pid, id}}; los que no existen no
    aparecen. `imagen` es el id de la imagen; `ref`, la referencia con que se creó (la del compose) y
    `memoria`, HostConfig.Memory en bytes (0 = sin límite)."""
    if not nombres:
        return {}
    r = ejecutar(["docker", "inspect", "--type", "container"] + list(nombres), timeout=60)
    try:
        lista = json.loads(r.out or "[]")
    except ValueError:
        lista = []
    out = {}
    for obj in lista or []:
        nombre = (obj.get("Name") or "").lstrip("/")
        st = obj.get("State") or {}
        salud = ((st.get("Health") or {}).get("Status")) or "none"
        out[nombre] = {"estado": st.get("Status", "?"), "salud": salud,
                       "inicio": _epoch_rfc3339(st.get("StartedAt")), "imagen": obj.get("Image", ""),
                       "ref": (obj.get("Config") or {}).get("Image"),
                       "memoria": (obj.get("HostConfig") or {}).get("Memory"),
                       "pid": st.get("Pid") or 0, "id": obj.get("Id", ""),
                       "reinicios": obj.get("RestartCount") or 0}
    return out


def compose_args(pid, *resto):
    return ["docker", "compose", "-p", "ids-%s" % pid, "-f",
            str(ruta("/srv/ids/puntos/%s/compose.yml" % pid))] + list(resto)


def dns_desfase(info, imagen):
    """Por qué el contenedor dns de un punto no es el que daría render_compose ("" si lo es): no
    existe, tiene otra imagen o menos de MEM_DNS_LIMITE_MB. `info`: su entrada de docker_inspect (o
    None); `imagen`: la de imagenes.json (None = no se compara). Un dato que el inspect no trae no
    cuenta como diferencia."""
    if not info:
        return "no existe"
    ref = info.get("ref")
    if imagen and ref and ref != imagen:
        return "imagen %s (la instalada es %s)" % (ref, imagen)
    memoria = info.get("memoria")
    if isinstance(memoria, int) and memoria < MEM_DNS_LIMITE_MB * 1024 * 1024:
        return ("sin límite de memoria" if memoria <= 0
                else "límite de %d MiB (hacen falta %d)" % (memoria // (1024 * 1024), MEM_DNS_LIMITE_MB))
    return ""


def core_compose_args(*resto):
    return ["docker", "compose", "-p", CORE_PROYECTO, "-f", str(ruta(CORE_COMPOSE))] + list(resto)


def limite_salud(dur_T=None):
    """Segundos de espera a la salud de un punto: max(ESPERA_SALUD_S, 2 × dur_T + margen) si la
    orden midió un `suricata -T` (dur_T, en s) y ESPERA_SALUD_S si no."""
    if dur_T is None:
        return ESPERA_SALUD_S
    return max(ESPERA_SALUD_S, 2 * dur_T + ESPERA_SALUD_MARGEN_S)


def _parte_de(nombre):
    """ids-p001-suricata -> suricata (los demás nombres, tal cual)."""
    return re.sub(r"^ids-p[0-9]{3}-", "", nombre)


def esperar_salud(nombres, limite=None, tolerar_arranque=False):
    """Espera a que todos estén `healthy`; falla enseguida si alguno sale (exited/dead) o está
    `restarting` (murió y Docker lo relanza: revisión A3).

    Con `tolerar_arranque`, al vencer el límite NO falla si todos siguen `running` y en
    `healthy` o `starting` (Suricata cargando reglas) Y ninguno ha vuelto a arrancar desde el
    primer sondeo en que se le vio running (mismo StartedAt y mismo RestartCount): un contenedor
    en bucle de reinicios (restart: unless-stopped) vuelve a `starting` cada vez y, con el
    start_period de 600 s, nunca llega a unhealthy. Devuelve el inspect y quien llama mira cuáles
    no están aún healthy. unhealthy, exited, dead, restarting o ausente siguen siendo un fallo."""
    limite = ESPERA_SALUD_S if limite is None else limite
    fin = time.monotonic() + limite
    primera = {}                       # nombre -> (inicio, reinicios) del primer sondeo en running
    while True:
        info = docker_inspect(nombres)
        for n in nombres:
            i = info.get(n) or {}
            if i.get("estado") == "running" and n not in primera:
                primera[n] = (i.get("inicio"), i.get("reinicios", 0))
        if all(info.get(n, {}).get("salud") == "healthy" for n in nombres):
            return info
        muertos = [n for n in nombres if info.get(n, {}).get("estado") in ("exited", "dead", "restarting")]
        vencido = time.monotonic() >= fin
        if vencido and not muertos and tolerar_arranque:
            en_bucle = [n for n in nombres if n in primera
                        and (info[n].get("inicio"), info[n].get("reinicios", 0)) != primera[n]]
            if en_bucle:
                raise ErrorOrden("FALLO", "bucle de reinicios: %s volvió a arrancar durante los %d s de espera"
                                 % (", ".join(_parte_de(n) for n in en_bucle), limite))
            if all(info.get(n, {}).get("estado") == "running"
                   and info.get(n, {}).get("salud") in ("healthy", "starting") for n in nombres):
                return info
        if muertos or vencido:
            malos = ", ".join("%s=%s/%s" % (_parte_de(n), info.get(n, {}).get("estado", "ausente"),
                                            info.get(n, {}).get("salud", "-"))
                              for n in nombres if info.get(n, {}).get("salud") != "healthy")
            raise ErrorOrden("FALLO", "no sanos tras %d s: %s" % (limite, malos))
        time.sleep(INTERVALO_SONDEO_S)


def imagenes_ausentes(imgs, partes=("vpn", "suricata")):
    """Las referencias de `imgs` que no están en el Docker local (`docker image inspect`)."""
    return [imgs[parte] for parte in partes
            if ejecutar(["docker", "image", "inspect", "--format", "{{.Id}}", imgs[parte]], timeout=60).rc != 0]


def imagen_admite_directo(imagen):
    """¿La imagen vpn sabe hacer un punto directo? Lo dice su etiqueta `ids-maat.modos` (desde
    2026-10-18). Una imagen anterior no la tiene: arrancaría OpenVPN sin server.conf y el alta
    fallaría al final, en «esperar salud»."""
    r = ejecutar(["docker", "image", "inspect", "--format", '{{index .Config.Labels "ids-maat.modos"}}', imagen],
                 timeout=60)
    return r.rc == 0 and "directo" in [x.strip() for x in r.out.strip().split(",")]


PUERTOS_API_FIJOS = (8729, 8728)


def imagen_admite_api_libre(imagen):
    """¿La imagen vpn acepta cualquier puerto para la API del router (API_PUERTO 1-65535)? Lo dice su
    etiqueta `ids-maat.api-puerto=libre` (desde 2026-10-20). Una anterior solo acepta 8729 u 8728: su
    render.py no arrancaría el contenedor con otro y el punto quedaría en error."""
    r = ejecutar(["docker", "image", "inspect", "--format", '{{index .Config.Labels "ids-maat.api-puerto"}}',
                  imagen], timeout=60)
    return r.rc == 0 and r.out.strip() == "libre"


def imagen_admite_dns(imagen):
    """¿La imagen vpn trae las reglas nft del DNS del IDS (entrada al 53 desde el MikroTik y salida
    de la recursión)? Lo dice su etiqueta `ids-maat.dns=1` (desde la v0.1.20). Con una anterior el
    contenedor dns arranca sano pero no resuelve nada: la salida del punto sigue en policy drop."""
    r = ejecutar(["docker", "image", "inspect", "--format", '{{index .Config.Labels "ids-maat.dns"}}', imagen],
                 timeout=60)
    return r.rc == 0 and r.out.strip() == "1"


def digest12(imagen):
    m = re.search(r"@sha256:([0-9a-f]{64})$", imagen)
    if m:
        return m.group(1)[:12]
    r = ejecutar_ok(["docker", "image", "inspect", "--format", "{{.Id}}", imagen], timeout=60)
    m = re.search(r"([0-9a-f]{64})", r.out)
    if not m:
        raise ErrorOrden("FALLO", "no se pudo obtener el id de la imagen %s" % imagen)
    return m.group(1)[:12]


def plantilla_suricata(imagen):
    """Extrae (una vez por digest) suricata.yaml.tmpl, plantilla.json y --build-info de la imagen."""
    d12 = digest12(imagen)
    destino = ruta("/srv/ids/estado/plantillas/%s" % d12)
    ficheros = ("suricata.yaml.tmpl", "plantilla.json", "build-info.txt")
    if not all((destino / f).exists() for f in ficheros):
        tmp = ruta("/srv/ids/estado/plantillas/.%s.%s" % (d12, secrets.token_hex(3)))
        asegurar_dir(tmp, 0o700)
        nombre = "ids-orq-plantilla-%s-%s" % (d12, secrets.token_hex(3))
        try:
            ejecutar_ok(["docker", "create", "--pull", "never", "--name", nombre, imagen], timeout=120)
            try:
                for f in ("suricata.yaml.tmpl", "plantilla.json"):
                    ejecutar_ok(["docker", "cp", "%s:/usr/share/ids-maat/%s" % (nombre, f), str(tmp / f)],
                                timeout=120)
            finally:
                ejecutar(["docker", "rm", "-f", nombre], timeout=60)
            r = ejecutar_ok(["docker", "run", "--pull", "never", "--rm", "--network", "none", "--entrypoint",
                             "/usr/bin/suricata", imagen, "--build-info"], timeout=120)
            (tmp / "build-info.txt").write_text(r.out, encoding="utf-8")
            if destino.exists():
                borrar_arbol(destino)
            os.replace(tmp, destino)
        finally:
            if tmp.exists():
                borrar_arbol(tmp)
    tmpl = (destino / "suricata.yaml.tmpl").read_text(encoding="utf-8")
    manifiesto = json.loads((destino / "plantilla.json").read_text(encoding="utf-8"))
    info = (destino / "build-info.txt").read_text(encoding="utf-8")
    hs = bool(re.search(r"Hyperscan support:\s*yes", info, re.I))
    return tmpl, manifiesto, hs


# --------------------------------------------------------------------------------------------
# Ficheros en directorios que escriben los contenedores (auditoría A-04)
# --------------------------------------------------------------------------------------------
# datos/<pid> lo escribe suricata y run/<pid> y ctl/<pid> los escribe vpn: root dentro del
# contenedor, sin userns. El orquestador es root en el host, así que ahí NUNCA sigue un enlace
# ni escribe por nombre en algo que el contenedor pueda haber plantado:
#   - abre sin seguir enlaces (O_NOFOLLOW) ni bloquearse (O_NONBLOCK: una FIFO no cuelga tick());
#   - solo ficheros regulares (lstat antes y fstat después, mismo inodo) con UN solo nombre
#     (st_nlink == 1: un enlace duro a un fichero ajeno no cuela);
#   - lee con tope de bytes;
#   - los temporales se crean con O_CREAT|O_EXCL|O_NOFOLLOW y el modo, dueño y fechas se ponen
#     sobre el descriptor (fchmod/fchown/futimens), nunca por nombre.
# Los directorios padre (datos/, run/, ctl/) son del host y el contenedor no puede cambiarlos.

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_EXTRA = getattr(os, "O_BINARY", 0) | getattr(os, "O_CLOEXEC", 0)
TOPE_STATUS_OVPN = 1024 * 1024        # openvpn-status.log: un cliente, unas pocas líneas
TOPE_TZSP = 64 * 1024                  # tzsp.json: un objeto pequeño
TOPE_STATS_EVE = 512 * 1024            # cola de eve.json donde buscar el último «stats» (yaml viejo)
TOPE_STATS = 64 * 1024                 # cola de stats.json (un stats con totales y sin hilos: ~8 KB)
TOPE_PRIMER_TS = 64 * 1024             # principio de un eve/dns (descomprimido)
TOPE_PRIMER_TS_GZ = 1024 * 1024        # comprimido que se lee como mucho para sacar ese principio


class FicheroNoSeguro(OSError):
    """Un fichero de un directorio de contenedor que no se toca: enlace, FIFO, dispositivo,
    directorio, varios nombres o cambiado entre la comprobación y la apertura."""


def es_regular_suelto(path):
    """lstat: fichero regular (no enlace, no FIFO) con un solo nombre. Nunca sigue enlaces."""
    try:
        st = os.lstat(str(path))
    except OSError:
        return False
    return stat.S_ISREG(st.st_mode) and st.st_nlink == 1


def abrir_de_contenedor(path):
    """(fd de solo lectura, fstat) de un fichero de un directorio de contenedor, o FicheroNoSeguro
    / OSError. Quien llama cierra el fd."""
    path = str(path)
    lst = os.lstat(path)
    if not stat.S_ISREG(lst.st_mode):
        raise FicheroNoSeguro("%s: no es un fichero regular" % path)
    fd = os.open(path, os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_EXTRA)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or (st.st_dev, st.st_ino) != (lst.st_dev, lst.st_ino):
            raise FicheroNoSeguro("%s: cambió entre la comprobación y la apertura" % path)
        if st.st_nlink != 1:
            raise FicheroNoSeguro("%s: tiene %d nombres (enlace duro)" % (path, st.st_nlink))
    except BaseException:
        os.close(fd)
        raise
    return fd, st


def _leer_fd(fd, tope):
    trozos, n = [], 0
    while n < tope:
        b = os.read(fd, min(1024 * 1024, tope - n))
        if not b:
            break
        trozos.append(b)
        n += len(b)
    return b"".join(trozos)


def leer_de_contenedor(path, tope, desde_el_final=False):
    """Como mucho `tope` bytes de un fichero de un directorio de contenedor (del principio o, con
    `desde_el_final`, de la cola). Lanza OSError (FicheroNoSeguro incluido)."""
    fd, st = abrir_de_contenedor(path)
    try:
        if desde_el_final and st.st_size > tope:
            os.lseek(fd, st.st_size - tope, os.SEEK_SET)
        return _leer_fd(fd, tope)
    finally:
        os.close(fd)


def mismo_inodo(path, st):
    """¿El nombre sigue apuntando (sin seguir enlaces) al inodo `st`, con un solo nombre?"""
    try:
        l = os.lstat(str(path))
    except OSError:
        return False
    return (stat.S_ISREG(l.st_mode) and (l.st_dev, l.st_ino) == (st.st_dev, st.st_ino)
            and l.st_nlink == 1)


# --------------------------------------------------------------------------------------------
# Lecturas de estado (estado.json §5.10)
# --------------------------------------------------------------------------------------------

def leer_status_openvpn(path, t=None):
    """Cliente VPN del punto según openvpn-status.log. OpenVPN lo reescribe cada 10 s: si lleva
    más de STATUS_OVPN_VIEJO_S sin tocarse (OpenVPN caído o colgado), lo que dice ya no vale y
    se da por desconectado con `viejo` = True."""
    vacio = {"conectado": False, "desde": None, "ip_real": None, "usuario": None, "viejo": False}
    try:
        fd, st = abrir_de_contenedor(path)
        try:
            txt = _leer_fd(fd, TOPE_STATUS_OVPN).decode("utf-8", errors="replace")
        finally:
            os.close(fd)
    except OSError:
        return vacio
    t = time.time() if t is None else t
    if t - st.st_mtime > STATUS_OVPN_VIEJO_S:
        return dict(vacio, viejo=True)
    # Con max-clients > 1 puede haber varias líneas: conexiones a medio negociar (Common Name
    # UNDEF: cualquiera que abra el puerto) y, un rato, la sesión vieja del MikroTik junto a la
    # nueva. Solo cuenta un usuario del IDS ya autenticado, y de ellos la sesión más reciente.
    mejor = None
    for linea in txt.splitlines():
        if not linea.startswith("CLIENT_LIST,"):
            continue
        c = linea.split(",")
        if len(c) < 10:
            continue
        usuario = c[9] if c[9] and c[9] != "UNDEF" else c[1]
        if not RE_USUARIO.match(usuario or ""):
            continue
        real = c[2]
        ip = real.rsplit(":", 1)[0] if ":" in real else real
        try:
            desde = int(c[8])
        except ValueError:
            desde = None
        if mejor is None or (desde or 0) > (mejor["desde"] or 0):
            mejor = {"conectado": True, "desde": desde, "ip_real": ip, "usuario": usuario, "viejo": False}
    return mejor or vacio


def leer_tzsp(path, t):
    """El latido de tzsp-decap. `visto_s`: segundos desde el último espejo ACEPTADO (del origen
    autorizado; null si aún no llegó ninguno). En un punto directo es lo que dice si el MikroTik
    está conectado: no hay cliente VPN que mirar."""
    try:
        d = json.loads(leer_de_contenedor(path, TOPE_TZSP).decode("utf-8"))
        vistos = [int(x) for x in (d.get("ultimo_visto") or {}).values()
                  if isinstance(x, (int, float)) and not isinstance(x, bool)]
        return {"edad_s": max(0, t - int(d.get("ts", 0))), "rx": int(d.get("rx", 0)),
                "tx": int(d.get("tx", 0)), "rechazados": int(d.get("rechazados", 0)),
                "visto_s": max(0, t - max(vistos)) if vistos else None}
    except (OSError, ValueError, TypeError, AttributeError):
        return {"edad_s": None, "rx": None, "tx": None, "rechazados": None, "visto_s": None}


def _ts_suricata(txt):
    try:
        return int(dt.datetime.strptime(txt, "%Y-%m-%dT%H:%M:%S.%f%z").timestamp())
    except (ValueError, TypeError):
        try:
            return int(dt.datetime.strptime(txt, "%Y-%m-%dT%H:%M:%S%z").timestamp())
        except (ValueError, TypeError):
            return None


STATS_VACIO = {"stats_edad_s": None, "reglas_cargadas": None, "reglas_fallidas": None,
               "kernel_packets": None, "kernel_drops": None, "alertas": None}


def _contador(v):
    """Un contador de Suricata como entero no negativo, o None si falta o no es un número."""
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return None
    try:
        return int(v) if v >= 0 else None
    except (ValueError, OverflowError):        # Infinity (json.loads lo admite; NaN ya no pasa)
        return None


def _ultimo_stats(path, tope, t):
    """(epoch o None, contadores) del último «stats» en los últimos `tope` bytes de `path`, o None
    si no hay ninguno. Lanza OSError (FicheroNoSeguro incluido) si no se puede leer."""
    bloque = leer_de_contenedor(path, tope, desde_el_final=True).decode("utf-8", errors="replace")
    for linea in reversed(bloque.splitlines()):
        if '"event_type":"stats"' not in linea:
            continue
        try:
            ev = json.loads(linea)
        except ValueError:
            continue
        st = ev.get("stats") or {}
        det = st.get("detect") or {}
        motores = det.get("engines") or []
        cap = st.get("capture") or {}
        ts = _ts_suricata(ev.get("timestamp"))
        return ts, {"stats_edad_s": max(0, t - ts) if ts else None,
                    "reglas_cargadas": sum(int(m.get("rules_loaded", 0)) for m in motores) if motores else None,
                    "reglas_fallidas": sum(int(m.get("rules_failed", 0)) for m in motores) if motores else None,
                    "kernel_packets": cap.get("kernel_packets"), "kernel_drops": cap.get("kernel_drops"),
                    # acumulado desde que arrancó este Suricata (vuelve a 0 al reiniciarlo): alertas_24h
                    "alertas": _contador(det.get("alert"))}
    return None


def leer_stats_eve(path, t):
    """El último «stats» de la cola de eve.json. Con espejo real no basta: entre dos stats del eve
    caben ~1,6 MB de eventos y la cola de TOPE_STATS_EVE casi nunca lo tiene. Solo queda para los
    puntos con el suricata.yaml de antes de stats.json (ver leer_stats_punto)."""
    try:
        r = _ultimo_stats(path, TOPE_STATS_EVE, t)
    except OSError:
        return dict(STATS_VACIO)
    return r[1] if r else dict(STATS_VACIO)


def leer_stats_punto(datos, t):
    """Contadores del Suricata del punto (`datos` = /srv/ids/datos/<pid>): el «stats» más reciente
    de stats.json y stats.json.1 (logrotate corta con copytruncate y, justo después, el vivo está
    vacío). Si no se puede leer ninguno de los dos (punto con el yaml de antes, hasta
    `punto.reconfigurar`), la cola de eve.json como antes."""
    datos = Path(datos)
    mejor, leido = None, False
    for nombre in ("stats.json", "stats.json.1"):
        try:
            r = _ultimo_stats(datos / nombre, TOPE_STATS, t)
        except OSError:
            continue
        leido = True
        if r and (mejor is None or (r[0] or 0) > (mejor[0] or 0)):
            mejor = r
    if leido:
        return mejor[1] if mejor else dict(STATS_VACIO)
    return leer_stats_eve(datos / "eve.json", t)


def _alertas_entrada(e):
    """La entrada de un punto de alertas.json normalizada, o None si no tiene la forma esperada
    (fichero de otra versión o tocado a mano): ese punto vuelve a empezar como la primera vez."""
    try:
        ini = e.get("inicio")
        out = {"inicio": None if ini is None else int(ini), "ult": int(e["ult"]), "ts": int(e["ts"]),
               "desde": int(e["desde"]),
               "cubos": {str(int(k)): int(v) for k, v in e["cubos"].items() if int(v) > 0}}
    except (AttributeError, KeyError, TypeError, ValueError, OverflowError):
        return None
    return out if out["ult"] >= 0 else None


def _alertas_resumen(e, t):
    """{"n", "desde", "completo"} de la entrada `e` de alertas.json en el instante `t`."""
    if e is None:
        return {"n": None, "desde": None, "completo": False}
    corte = t - ALERTAS_VENTANA_S
    return {"n": sum(v for k, v in e["cubos"].items() if int(k) >= corte), "desde": e["desde"],
            "completo": t - e["desde"] >= ALERTAS_VENTANA_S}


def _repartir_alertas(n, desde, hasta):
    """`n` alertas a partes iguales (enteros, el resto al último) entre los cubos de `desde` a
    `hasta`, ambos incluidos; sin los cubos que quedan a 0."""
    cubos = list(range(desde // ALERTAS_CUBO_S * ALERTAS_CUBO_S,
                       hasta // ALERTAS_CUBO_S * ALERTAS_CUBO_S + 1, ALERTAS_CUBO_S))
    parte, resto = divmod(n, len(cubos))
    out = {str(c): parte for c in cubos if parte}
    if parte + resto:
        out[str(cubos[-1])] = parte + resto
    return out


def leer_reglas():
    base = ruta("/srv/ids/reglas")
    rel = base / "releases"
    releases = sorted(d.name for d in rel.iterdir() if d.is_dir() and RE_TS.match(d.name)
                      and (d / "LISTO").exists()) if rel.exists() else []
    actual = None
    cur = base / "current"
    if cur.is_symlink():
        actual = Path(os.readlink(cur)).name
    elif cur.exists():
        actual = cur.resolve().name
    return {"current": actual, "releases": releases}


def _zona_reglas():
    """Zona de la hora de las reglas: la del panel (ids.conf), o la de Ecuador si no se puede leer."""
    try:
        return config().zona
    except (ErrorOrden, OSError, ValueError, KeyError):
        return "America/Guayaquil"


def _tz(zona):
    try:
        from zoneinfo import ZoneInfo
        return ZoneInfo(zona)
    except Exception:  # noqa: BLE001 - sin tzdata: Ecuador es UTC-5 todo el año
        return dt.timezone(dt.timedelta(hours=-5))


def hora_reglas_defecto(zona):
    """La hora del timer del instalador (08:15 UTC) en la zona del panel: 03:15 en Ecuador."""
    hoy = dt.datetime.now(dt.timezone.utc).replace(
        hour=REGLAS_HORA_UTC[0], minute=REGLAS_HORA_UTC[1], second=0, microsecond=0)
    return hoy.astimezone(_tz(zona)).strftime("%H:%M")


def dropin_reglas(hora, zona):
    """Drop-in del timer: `OnCalendar=` vacío borra el del instalador; el nuevo lleva la zona
    (systemd >= 235 admite la zona al final de la expresión), así no depende de la del host."""
    return ("# ids-maat: hora de la actualización automática de reglas, elegida en el panel\n"
            "# (Ajustes > Reglas). La escribe ids-orq (reglas.programar): no editar a mano.\n"
            "[Timer]\nOnCalendar=\nOnCalendar=*-*-* %s:00 %s\n" % (hora, zona))


def leer_programa_reglas(zona=None):
    """{activo, hora, zona}: lo guardado por el panel o, sin nada guardado, lo del instalador."""
    zona = zona or _zona_reglas()
    prog = {"activo": True, "hora": hora_reglas_defecto(zona), "zona": zona, "guardado": False}
    try:
        d = json.loads(ruta(REGLAS_PROGRAMA).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return prog
    if isinstance(d, dict):
        if isinstance(d.get("activo"), bool):
            prog["activo"] = d["activo"]
        if isinstance(d.get("hora"), str) and RE_HORA.match(d["hora"]):
            prog["hora"] = d["hora"]
        prog["guardado"] = True
    return prog


def proxima_reglas(hora, zona, ahora_ts=None):
    """Epoch de la próxima ejecución (sin el margen aleatorio de hasta REGLAS_MARGEN_MIN)."""
    tz = _tz(zona)
    t = dt.datetime.fromtimestamp(ahora_ts if ahora_ts is not None else time.time(), tz)
    h, m = (int(x) for x in hora.split(":"))
    cand = t.replace(hour=h, minute=m, second=0, microsecond=0)
    if cand <= t:
        cand = (cand + dt.timedelta(days=1)).replace(hour=h, minute=m)
    return int(cand.timestamp())


def firmas_release(ts):
    """Conteos de reglas del MANIFEST.json de una release ({} si no se puede leer)."""
    if not ts:
        return {}
    try:
        d = json.loads(ruta("/srv/ids/reglas/releases/%s/MANIFEST.json" % ts).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    r = d.get("reglas") if isinstance(d, dict) else None
    return r if isinstance(r, dict) else {}


def disco_libre_pct():
    p = ruta("/srv/ids")
    try:
        u = shutil.disk_usage(p if p.exists() else ruta("/"))
        return int(round(100.0 * u.free / u.total)) if u.total else None
    except OSError:
        return None



# --------------------------------------------------------------------------------------------
# threshold.config (punto.threshold, CONTRATO-F2 §6)
# --------------------------------------------------------------------------------------------

# Solo `suppress`, `threshold` y `event_filter` con pares «clave valor» de la sintaxis de
# Suricata, y comentarios. Nada de `rate_filter`, `include` ni caracteres fuera de la lista.
RE_TH_LINEA = re.compile(r"^(suppress|threshold|event_filter)\s+(.+)$")
RE_TH_PAR = re.compile(r"^(gen_id|sig_id|track|ip|type|count|seconds)\s+([A-Za-z0-9_.:/,\[\]!$ -]{1,512})$")
TH_TRACK = {"by_src", "by_dst", "by_rule", "by_both", "by_either"}
TH_TIPO = {"limit", "threshold", "both", "backoff"}


def _partir_pares(txt):
    """Separa por comas que no están dentro de corchetes (ip [10.0.0.0/8,192.0.2.1])."""
    trozos, actual, nivel = [], "", 0
    for c in txt:
        if c == "[":
            nivel += 1
        elif c == "]":
            nivel -= 1
        if c == "," and nivel == 0:
            trozos.append(actual)
            actual = ""
        else:
            actual += c
    trozos.append(actual)
    return trozos


def validar_threshold(contenido):
    """Comprueba línea a línea el threshold.config que manda el panel. Devuelve el texto
    normalizado (LF y terminado en salto de línea) o lanza ErrorOrden INVALIDO con la línea."""
    if not isinstance(contenido, str):
        raise _inv("contenido debe ser texto")
    if len(contenido.encode("utf-8")) > MAX_THRESHOLD:
        raise _inv("threshold demasiado grande (máx. %d KiB)" % (MAX_THRESHOLD // 1024))
    lineas = contenido.replace("\r\n", "\n").split("\n")
    if len(lineas) > MAX_LINEAS_THRESHOLD:
        raise _inv("threshold con demasiadas líneas (máx. %d)" % MAX_LINEAS_THRESHOLD)
    for i, linea in enumerate(lineas, 1):
        if any(ord(c) < 32 and c != "\t" for c in linea):
            raise _inv("línea %d: caracteres de control" % i)
        if len(linea.encode("utf-8")) > MAX_LINEA_THRESHOLD:
            raise _inv("línea %d: demasiado larga (máx. %d bytes)" % (i, MAX_LINEA_THRESHOLD))
        x = linea.strip()
        if not x or x.startswith("#"):
            continue                      # comentario en línea propia: se admite tal cual
        if "#" in x:
            # Suricata no admite comentarios al final de una regla del threshold (A-13): el motivo
            # de una exclusión va en una línea propia que empiece por «#», encima de la regla
            raise _inv("línea %d: comentario al final de una regla; ponlo en una línea propia que "
                       "empiece por # (encima de la regla)" % i)
        m = RE_TH_LINEA.match(x)
        if not m:
            raise _inv("línea %d: solo se admiten suppress, threshold, event_filter y comentarios" % i)
        pares = {}
        for trozo in _partir_pares(m.group(2)):
            pm = RE_TH_PAR.match(trozo.strip())
            if not pm or pm.group(1) in pares:
                raise _inv("línea %d: parámetro no válido: %s" % (i, trozo.strip()[:60]))
            pares[pm.group(1)] = pm.group(2).strip()
        if not pares.get("gen_id", "").isdigit() or not pares.get("sig_id", "").isdigit():
            raise _inv("línea %d: gen_id y sig_id numéricos son obligatorios" % i)
        if "track" in pares and pares["track"] not in TH_TRACK:
            raise _inv("línea %d: track no válido" % i)
        if m.group(1) == "suppress":
            if set(pares) - {"gen_id", "sig_id", "track", "ip"}:
                raise _inv("línea %d: suppress solo admite gen_id, sig_id, track e ip" % i)
            if "ip" in pares and "track" not in pares:
                raise _inv("línea %d: suppress con ip necesita track" % i)
        else:
            if set(pares) - {"gen_id", "sig_id", "track", "type", "count", "seconds"}:
                raise _inv("línea %d: %s solo admite gen_id, sig_id, type, track, count y seconds"
                           % (i, m.group(1)))
            if (pares.get("type") not in TH_TIPO or not pares.get("count", "").isdigit()
                    or not pares.get("seconds", "").isdigit() or "track" not in pares):
                raise _inv("línea %d: %s necesita type, track, count y seconds" % (i, m.group(1)))
    texto = "\n".join(lineas).rstrip("\n")
    return texto + "\n" if texto else ""


# --------------------------------------------------------------------------------------------
# Retención de los eventos por fecha (CONTRATO-F2 §9)
# --------------------------------------------------------------------------------------------
# logrotate rota por tamaño con nombre fechado (eve.json-AAAAMMDD-HHMMSS[.gz]) y sin tope de
# número; la poda es del orquestador: por fecha (más de RETENCION_DIAS) y, si el disco baja de
# DISCO_MIN_LIBRE_PCT, antes de tiempo, empezando por los rotados más viejos de cualquier punto.

RE_ROTADO = re.compile(r"^(eve|dns)\.json[-.].+$")
# El .gz puede llevar -2, -3… tras la hora: comprimir_rotado no pisa un .gz que ya existe cuando
# logrotate repite un nombre (el reloj de pared retrocede). La fecha del nombre vale igual.
RE_FECHA_ROTADO = re.compile(r"^(?:eve|dns)\.json-(\d{8})-(\d{6})(?:(?:-\d{1,3})?\.gz)?$")


def fecha_rotado(path):
    """Cota superior de la marca de tiempo de los eventos de un rotado: la más tardía entre la
    fecha de rotación del nombre (hora local del host, la de logrotate) y el mtime. Un rotado
    no recibe eventos posteriores a esa fecha, así que podar por ella nunca borra un evento más
    reciente que el límite."""
    p = Path(path)
    try:
        mtime = int(os.lstat(str(p)).st_mtime)     # sin seguir enlaces (A-04)
    except OSError:
        return None
    m = RE_FECHA_ROTADO.match(p.name)
    if not m:
        return mtime
    try:
        nombre = int(time.mktime(time.strptime(m.group(1) + m.group(2), "%Y%m%d%H%M%S")))
    except (ValueError, OverflowError):
        return mtime
    return max(nombre, mtime)


def rotados(pid):
    """[(cota, path)] de los eve/dns rotados de un punto (nunca los vivos), el más viejo primero."""
    d = ruta("/srv/ids/datos/%s" % pid)
    salida = []
    try:
        hijos = list(d.iterdir())
    except OSError:
        return salida
    for f in hijos:
        if not RE_ROTADO.match(f.name) or f.name.endswith(".tmp") or not es_regular_suelto(f):
            continue
        cota = fecha_rotado(f)
        if cota is not None:
            salida.append((cota, f))
    salida.sort(key=lambda x: (x[0], x[1].name))
    return salida


RE_ROTADO_SIN_COMPRIMIR = re.compile(r"^(?:eve|dns)\.json-\d{8}-\d{6}$")
ESPERA_COMPRIMIR_S = 120             # Suricata ya reabrió (postrotate) y no escribe más en el rotado
INTERVALO_COMPRIMIR_S = 60
MAX_SUFIJO_GZ = 999                  # <rotado>.gz ya existe: -2.gz … -999.gz (RE_FECHA_ROTADO)


def comprimir_rotado(f):
    """gzip de un rotado conservando su mtime (= su último evento), dueño y modo: Eventos del
    panel salta ficheros por mtime y logrotate/gzip no lo conservan. Atómico (.tmp + enlace al
    nombre final); el original solo se borra cuando el .gz está completo. Devuelve la ruta del
    .gz o None.

    Nunca pisa un .gz que ya existe. logrotate fecha el nombre en hora local del host: si el
    reloj de pared retrocede (cambio de zona horaria, p. ej. de UTC a America/Guayaquil, o un
    ajuste de NTP) repite nombres, y el .gz de antes guarda otros eventos. El nuevo se queda
    entonces con el primer nombre libre de <rotado>-2.gz, -3.gz… (hasta MAX_SUFIJO_GZ), que
    RE_ROTADO y RE_FECHA_ROTADO reconocen: la poda y la retención lo tratan como a los demás.
    El paso al nombre final es os.link, que falla si el nombre existe: no hay carrera entre
    mirar si está libre y escribirlo.

    datos/<pid> lo escribe el contenedor suricata (A-04): el origen se abre sin seguir enlaces y
    solo si es un fichero regular con un nombre; el temporal se crea nuevo (O_EXCL|O_NOFOLLOW,
    tras borrar el NOMBRE que hubiera, que nunca sigue un enlace) y su modo, dueño y fechas se
    ponen sobre el descriptor. Antes de enlazar y de borrar se comprueba que cada nombre sigue
    siendo el inodo que se ha escrito o leído, y el enlace no sigue un enlace simbólico (linkat
    sin AT_SYMLINK_FOLLOW): el .gz nunca es un enlace duro a un fichero del host."""
    import gzip
    f = Path(f)
    try:
        fd_src, st = abrir_de_contenedor(f)
    except OSError as e:
        log("comprimir %s: no se toca (%s)" % (f, e))
        return None
    # con punto delante: el glob `eve.json*` del panel (Eventos, generador) no lo ve a medias
    tmp = f.with_name("." + f.name + ".gz.tmp")
    fd_tmp = None
    escrito = False
    try:
        try:
            os.unlink(str(tmp))            # resto o algo plantado: se quita el NOMBRE, sin seguirlo
        except FileNotFoundError:
            pass
        fd_tmp = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_EXTRA,
                         0o600)
        st_tmp = os.fstat(fd_tmp)
        with os.fdopen(fd_src, "rb", closefd=False) as src, \
                os.fdopen(fd_tmp, "wb", closefd=False) as raw:
            with gzip.GzipFile(filename=f.name, mode="wb", fileobj=raw, compresslevel=6,
                               mtime=int(st.st_mtime)) as gz:
                shutil.copyfileobj(src, gz, 1024 * 1024)
            raw.flush()
            os.fsync(fd_tmp)
        if hasattr(os, "fchmod"):
            os.fchmod(fd_tmp, st.st_mode & 0o777)
        else:                              # solo Windows (pruebas): el nombre es el nuestro (O_EXCL)
            os.chmod(str(tmp), st.st_mode & 0o777)
        if es_root() and hasattr(os, "fchown"):
            os.fchown(fd_tmp, st.st_uid, st.st_gid)
        if os.utime in os.supports_fd:
            os.utime(fd_tmp, ns=(st.st_atime_ns, st.st_mtime_ns))
        else:
            os.utime(str(tmp), ns=(st.st_atime_ns, st.st_mtime_ns))
        escrito = True
        if not mismo_inodo(tmp, st_tmp):
            raise FicheroNoSeguro("%s cambió mientras se escribía" % tmp)
        if not mismo_inodo(f, st):
            raise FicheroNoSeguro("%s cambió mientras se comprimía" % f)
        os.close(fd_tmp)
        fd_tmp = None
        os.close(fd_src)
        fd_src = None
        # os.link y no os.replace: si el nombre ya existe falla en vez de pisar el .gz de antes
        sin_seguir = {"follow_symlinks": False} if os.link in os.supports_follow_symlinks else {}
        destino = None
        for n in range(1, MAX_SUFIJO_GZ + 1):
            candidato = f.with_name(f.name + (".gz" if n == 1 else "-%d.gz" % n))
            try:
                os.link(str(tmp), str(candidato), **sin_seguir)
            except FileExistsError:
                continue                   # guarda otros eventos: se prueba el siguiente nombre
            destino = candidato
            break
        if destino is None:
            raise FileExistsError("no queda nombre libre para el .gz (de %s.gz a %s-%d.gz)"
                                  % (f.name, f.name, MAX_SUFIJO_GZ))
        os.unlink(str(tmp))                # el nombre: nunca sigue un enlace
        if destino.name != f.name + ".gz":
            log("comprimir %s: %s.gz ya existe (logrotate repitió el nombre); guardado como %s"
                % (f, f.name, destino.name))
        if mismo_inodo(f, st):
            os.unlink(str(f))
        return destino
    except OSError as e:
        log("comprimir %s: %s" % (f, e))
        if escrito or fd_tmp is not None:
            try:
                os.unlink(str(tmp))        # el nombre: nunca sigue un enlace
            except OSError:
                pass
        return None
    finally:
        for fd in (fd_tmp, fd_src):
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass


def comprimir_rotados(pids, t, espera=ESPERA_COMPRIMIR_S):
    """Comprime los rotados fechados sin comprimir con más de `espera` s sin escribirse."""
    hechos = []
    for pid in pids:
        d = ruta("/srv/ids/datos/%s" % pid)
        try:
            hijos = sorted(d.iterdir())
        except OSError:
            continue
        for f in hijos:
            if f.name.startswith(".") and f.name.endswith(".gz.tmp"):
                try:
                    # resto de una compresión interrumpida (o algo plantado): se borra el NOMBRE
                    if t - os.lstat(str(f)).st_mtime > 3600:
                        os.unlink(str(f))
                except OSError:
                    pass
                continue
            if not RE_ROTADO_SIN_COMPRIMIR.match(f.name) or not es_regular_suelto(f):
                continue
            try:
                if t - os.lstat(str(f)).st_mtime < espera:
                    continue
            except OSError:
                continue
            g = comprimir_rotado(f)
            if g is not None:
                hechos.append(g)
    return hechos


_PRIMER_TS = {}


def _principio_gz(comprimido, tope):
    """Hasta `tope` bytes descomprimidos del principio de un gzip (varios miembros), sin pasar de
    lo que ya se ha leído comprimido: un .gz de miembros vacíos no gasta más que eso."""
    import zlib
    salida = b""
    resto = comprimido
    while resto and len(salida) < tope:
        d = zlib.decompressobj(31)
        salida += d.decompress(resto, tope - len(salida))
        if not d.eof:
            break
        resto = d.unused_data
    return salida[:tope]


def primer_ts(path):
    """Marca de tiempo del primer evento de un fichero (vivo o .gz), con caché por tamaño y
    mtime. Solo lee el principio: como mucho 64 KiB descomprimidos."""
    import zlib
    p = Path(path)
    try:
        st = os.lstat(str(p))              # sin seguir enlaces (A-04)
    except OSError:
        return None
    if not stat.S_ISREG(st.st_mode):
        return None
    clave = (str(p), st.st_size, st.st_mtime_ns)
    if clave in _PRIMER_TS:
        return _PRIMER_TS[clave]
    ts = None
    try:
        if p.name.endswith(".gz"):
            bloque = _principio_gz(leer_de_contenedor(p, TOPE_PRIMER_TS_GZ), TOPE_PRIMER_TS)
        else:
            bloque = leer_de_contenedor(p, TOPE_PRIMER_TS)
        for linea in bloque.decode("utf-8", errors="replace").splitlines()[:50]:
            m = re.search(r'"timestamp"\s*:\s*"([^"]+)"', linea)
            if m:
                ts = _ts_suricata(m.group(1))
                if ts:
                    break
    except (OSError, EOFError, ValueError, zlib.error):
        ts = None
    if len(_PRIMER_TS) > 4096:
        _PRIMER_TS.clear()
    _PRIMER_TS[clave] = ts
    return ts


def datos_mas_viejos(pid):
    """Fecha del dato más viejo disponible del punto (primer evento del fichero más viejo). Si no
    se puede leer, la cota del fichero: así nunca se anuncia más retención de la que hay."""
    candidatos = rotados(pid)
    for nombre in ("eve.json", "dns.json"):
        f = ruta("/srv/ids/datos/%s/%s" % (pid, nombre))
        try:
            st = os.lstat(str(f))           # sin seguir enlaces (A-04)
        except OSError:
            continue
        if stat.S_ISREG(st.st_mode):
            candidatos.append((int(st.st_mtime), f))
    mejor = None
    for cota, f in candidatos:
        ts = primer_ts(f)
        valor = ts if ts is not None else cota
        if valor is not None and (mejor is None or valor < mejor):
            mejor = valor
    return mejor


# --------------------------------------------------------------------------------------------
# PKI (CA común por VPS, certificado de servidor por punto)
# --------------------------------------------------------------------------------------------

def asegurar_ca(nombre_dns):
    pki = asegurar_dir(ruta("/srv/ids/pki"), 0o700)
    asegurar_dir(pki / "servidores", 0o700)
    if not (pki / "ca.crt").exists() or not (pki / "ca.key").exists():
        _crear_ca(pki, nombre_dns)
        _chmod(pki / "ca.key", 0o600)
        _chmod(pki / "ca.crt", 0o644)
    if not (pki / "dh.pem").exists():
        ejecutar_ok(["openssl", "genpkey", "-genparam", "-algorithm", "DH", "-pkeyopt",
                     "dh_param:ffdhe2048", "-out", str(pki / "dh.pem")], timeout=120)
        _chmod(pki / "dh.pem", 0o644)
    return pki


# VPN-01: con verify-server-certificate=yes, RouterOS valida la cadena hasta una CA de confianza
# y comprueba que `connect-to` (el NOMBRE_DNS) está en el CN o en el SAN del certificado del
# servidor (help.mikrotik.com, OpenVPN). Por eso el certificado de cada punto lleva el nombre del
# VPS en los dos; el pid queda en el OU.
EXT_SERVIDOR = """basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
subjectAltName=@@SAN@@
"""
# El mismo nombre que acepta install.sh (--nombre): etiquetas DNS de 1-63, con al menos un punto
RE_NOMBRE_DNS = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
                           r"(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+\Z")


def san_servidor(nombre_dns):
    """El subjectAltName del certificado de servidor: `IP:` si NOMBRE_DNS es una IP, si no `DNS:`."""
    try:
        return "IP:%s" % ipaddress.ip_address(nombre_dns)
    except ValueError:
        pass
    if not RE_NOMBRE_DNS.match(nombre_dns or "") or len(nombre_dns) > 253:
        raise ErrorOrden("FALLO", "ids.conf: NOMBRE_DNS no es un nombre DNS válido")
    return "DNS:%s" % nombre_dns


def sujeto_servidor(pid, nombre_dns):
    """CN = el nombre del VPS (lo que el MikroTik pone en connect-to). Un CN admite 64 caracteres:
    con un nombre más largo el CN es server-<pid> y vale el SAN."""
    cn = nombre_dns if len(nombre_dns) <= 64 else "server-%s" % pid
    return "/OU=server-%s/CN=%s" % (pid, cn)


def problema_cert(crt, nombre_dns, ca=None):
    """Por qué el MikroTik (verify-server-certificate=yes) rechazaría el certificado de servidor
    `crt`, o None si no hay motivo:
      - "nombre": no lleva NOMBRE_DNS en el SAN (los de antes de VPN-01 solo llevaban
        CN=server-<pid>) o no existe;
      - "ca": lo lleva, pero no lo firma la CA actual del VPS (`ca`, por defecto
        /srv/ids/pki/ca.crt), ha caducado o no es de servidor (revisión C5). `openssl verify` con
        -purpose sslserver y -verify_hostname/-verify_ip hace lo que comprueba el router."""
    if not Path(crt).exists():
        return "nombre"
    r = ejecutar(["openssl", "x509", "-in", str(crt), "-noout", "-ext", "subjectAltName"], timeout=30)
    if r.rc != 0:
        return "nombre"
    try:
        objetivo = san_servidor(nombre_dns)
    except ErrorOrden:
        return "nombre"
    tipo, valor = objetivo.split(":", 1)
    etiqueta = "IP Address" if tipo == "IP" else "DNS"
    if re.search(r"(^|[\s,])%s:%s(\s|,|$)" % (re.escape(etiqueta), re.escape(valor)), r.out,
                 re.I | re.M) is None:
        return "nombre"
    ca = ruta("/srv/ids/pki/ca.crt") if ca is None else Path(ca)
    r = ejecutar(["openssl", "verify", "-CAfile", str(ca), "-purpose", "sslserver",
                  "-verify_ip" if tipo == "IP" else "-verify_hostname", valor, str(crt)], timeout=30)
    return None if r.rc == 0 else "ca"


def cert_lleva_nombre(crt, nombre_dns, ca=None):
    """¿Aceptaría el MikroTik el certificado de servidor `crt`? Lleva NOMBRE_DNS en el SAN y lo
    firma la CA actual del VPS (problema_cert)."""
    return problema_cert(crt, nombre_dns, ca) is None


AVISO_CERT_VIEJO = ("el certificado del servidor de este punto es anterior a la verificación del servidor y\n"
                    "el MikroTik lo rechazará con verify-server-certificate=yes: «Regenerar la clave VPN»\n"
                    "(ids-orq punto vpn-regenerar <pid>) lo renueva; hasta entonces no pegues este bloque.")
AVISO_CERT_OTRA_CA = ("el certificado del servidor de este punto no lo firma la CA actual del VPS (o ha caducado)\n"
                      "y el MikroTik lo rechazará con verify-server-certificate=yes: «Regenerar la clave VPN»\n"
                      "(ids-orq punto vpn-regenerar <pid>) lo renueva; hasta entonces no pegues este bloque.")
# Margen para routers con el reloj atrasado (revisión C3): el certificado de servidor vale desde
# 2 días antes de emitirse. El script del MikroTik recomienda además NTP en el router.
MARGEN_RELOJ_S = 2 * 86400
DIAS_CERT_SERVIDOR = 3650
OPENSSL_CA_CONF = """[ca]
default_ca = ids
[ids]
dir              = @@DIR@@
database         = $dir/index.txt
new_certs_dir    = $dir
serial           = $dir/serial
default_md       = sha256
policy           = politica
unique_subject   = no
copy_extensions  = none
email_in_dn      = no
[politica]
organizationalUnitName = optional
commonName             = supplied
"""


EXT_CA = """basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
"""


def _crear_ca(pki, nombre_dns):
    """CA común del VPS (RSA 2048, SHA-256, 20 años), autofirmada con notBefore = ahora −
    MARGEN_RELOJ_S, como el certificado de servidor (revisión C3): un router con el reloj atrasado
    rechazaría la CA «aún no válida» aunque el certificado del punto ya lo fuera. Con
    `openssl ca -selfsign -startdate` por lo mismo que en cert_servidor (= pki() de install.sh)."""
    tmp = pki / (".ca.%s" % secrets.token_hex(4))
    try:
        asegurar_dir(tmp, 0o700)
        (tmp / "index.txt").write_text("", encoding="utf-8")
        (tmp / "serial").write_text(secrets.token_hex(16) + "\n", encoding="ascii")
        conf = tmp / "ca.cnf"
        conf.write_text(OPENSSL_CA_CONF.replace("@@DIR@@", str(tmp).replace("\\", "/")), encoding="utf-8")
        (tmp / "ext").write_text(EXT_CA, encoding="utf-8")
        ejecutar_ok(["openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-sha256",
                     "-keyout", str(pki / "ca.key"), "-subj", "/CN=ids-maat-ca %s" % nombre_dns,
                     "-out", str(tmp / "ca.csr")], timeout=120)
        desde = time.strftime("%Y%m%d%H%M%SZ", time.gmtime(time.time() - MARGEN_RELOJ_S))
        ejecutar_ok(["openssl", "ca", "-batch", "-selfsign", "-config", str(conf), "-notext",
                     "-preserveDN", "-keyfile", str(pki / "ca.key"), "-in", str(tmp / "ca.csr"),
                     "-startdate", desde, "-days", "7300", "-md", "sha256",
                     "-extfile", str(tmp / "ext"), "-out", str(pki / "ca.crt")], timeout=120)
    finally:
        if tmp.exists():
            borrar_arbol(tmp)


def cert_servidor(pid, nombre_dns):
    """Certificado de servidor del punto firmado por la CA del VPS, con notBefore = ahora −
    MARGEN_RELOJ_S. Se firma con `openssl ca -startdate` (en un directorio temporal con su
    index.txt y serial): `openssl x509 -req -not_before` solo existe desde OpenSSL 3.4 (Debian 13
    trae 3.5, pero el CI corre en Ubuntu 24.04 con 3.0) y `openssl ca` admite -startdate en todas."""
    pki = asegurar_ca(nombre_dns)
    srv = pki / "servidores"
    key, crt, csr, ext = (srv / ("%s.key" % pid), srv / ("%s.crt" % pid), srv / ("%s.csr" % pid),
                          srv / ("%s.ext" % pid))
    san = san_servidor(nombre_dns)
    tmp = srv / (".%s.ca.%s" % (pid, secrets.token_hex(4)))
    try:
        asegurar_dir(tmp, 0o700)
        (tmp / "index.txt").write_text("", encoding="utf-8")
        (tmp / "serial").write_text(secrets.token_hex(16) + "\n", encoding="ascii")
        conf = tmp / "ca.cnf"
        conf.write_text(OPENSSL_CA_CONF.replace("@@DIR@@", str(tmp).replace("\\", "/")), encoding="utf-8")
        ext.write_text(EXT_SERVIDOR.replace("@@SAN@@", san), encoding="utf-8")
        ejecutar_ok(["openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-sha256",
                     "-keyout", str(key), "-subj", sujeto_servidor(pid, nombre_dns), "-out", str(csr)],
                    timeout=120)
        desde = time.strftime("%Y%m%d%H%M%SZ", time.gmtime(time.time() - MARGEN_RELOJ_S))
        ejecutar_ok(["openssl", "ca", "-batch", "-config", str(conf), "-notext", "-preserveDN",
                     "-cert", str(pki / "ca.crt"), "-keyfile", str(pki / "ca.key"), "-in", str(csr),
                     "-startdate", desde, "-days", str(DIAS_CERT_SERVIDOR), "-md", "sha256",
                     "-extfile", str(ext), "-out", str(crt)], timeout=120)
    finally:
        for f in (csr, ext):
            if f.exists():
                f.unlink()
        if tmp.exists():
            borrar_arbol(tmp)
    _chmod(key, 0o600)
    _chmod(crt, 0o644)
    return key, crt


def borrar_cert(pid):
    srv = ruta("/srv/ids/pki/servidores")
    for ext in ("key", "crt", "csr", "ext"):
        f = srv / ("%s.%s" % (pid, ext))
        if f.exists():
            f.unlink()


# --------------------------------------------------------------------------------------------
# Base de datos (orq.db)
# --------------------------------------------------------------------------------------------

ESQUEMA = """
CREATE TABLE IF NOT EXISTS secuencia (nombre TEXT PRIMARY KEY, valor INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS punto (
  pid TEXT PRIMARY KEY, nombre TEXT NOT NULL, n INTEGER NOT NULL UNIQUE, puerto INTEGER NOT NULL,
  subred TEXT NOT NULL, cluster_id INTEGER NOT NULL, perfil TEXT NOT NULL, hilos INTEGER NOT NULL,
  ros_version INTEGER NOT NULL, compat_v6 TEXT NOT NULL, api_puerto INTEGER NOT NULL,
  origen_ip TEXT, redes TEXT NOT NULL, usuario TEXT, cpuset_suricata TEXT,
  imagen_vpn TEXT, imagen_suricata TEXT, deseado TEXT NOT NULL, estado TEXT NOT NULL,
  paso_error TEXT, creado INTEGER NOT NULL, actualizado INTEGER NOT NULL, error_desde INTEGER,
  modo TEXT, mk_ip TEXT);
CREATE TABLE IF NOT EXISTS enfriamiento (n INTEGER PRIMARY KEY, hasta INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS op (
  seq INTEGER PRIMARY KEY AUTOINCREMENT, op_id TEXT NOT NULL UNIQUE, orden TEXT NOT NULL,
  params_sha256 TEXT NOT NULL, params TEXT, pid TEXT, quien TEXT, estado TEXT NOT NULL,
  codigo TEXT, mensaje TEXT, datos TEXT, paso TEXT, pasos TEXT, total INTEGER, log TEXT,
  creado INTEGER NOT NULL, inicio INTEGER, fin INTEGER);
CREATE TABLE IF NOT EXISTS reinicio (pid TEXT NOT NULL, parte TEXT NOT NULL, ts INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS clave_vpn (pid TEXT PRIMARY KEY, cifrada TEXT NOT NULL, actualizado INTEGER NOT NULL);
"""


def abrir_db():
    d = asegurar_dir(ruta("/srv/ids/estado"), 0o700)
    db = sqlite3.connect(str(d / "orq.db"), isolation_level=None, check_same_thread=False,
                         timeout=10)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA synchronous=NORMAL")
    db.execute("PRAGMA busy_timeout=5000")
    db.executescript(ESQUEMA)
    migrar_db(db)
    return db


# Columnas añadidas después de la primera versión del esquema: (tabla, columna, tipo). Un orq.db
# anterior las recibe al abrirse (CREATE TABLE IF NOT EXISTS no toca una tabla que ya existe).
# modo: «vpn» (NULL en los puntos de antes) o «directo»; mk_ip: la IP del MikroTik en la LAN (directo)
COLUMNAS_NUEVAS = (("punto", "error_desde", "INTEGER"), ("punto", "modo", "TEXT"), ("punto", "mk_ip", "TEXT"),
                   ("punto", "retencion_dias", "INTEGER"))


def dias_retencion(p):
    """Máximo de días de eventos de un punto (su retencion_dias o, sin ella, RETENCION_DIAS)."""
    try:
        d = int((p or {}).get("retencion_dias") or 0)
    except (TypeError, ValueError):
        d = 0
    return d if 1 <= d <= RETENCION_MAX_DIAS else RETENCION_DIAS


def _quitar_privadas(redes):
    """Los prefijos que no estan dentro de lo privado/CGNAT (lo que queda como adicional)."""
    privadas = [ipaddress.IPv4Network(r) for r in REDES_POR_DEFECTO]
    out = []
    for r in redes:
        try:
            n = ipaddress.IPv4Network(str(r), strict=False)
        except ValueError:
            out.append(r)
            continue
        if not any(n.subnet_of(b) for b in privadas):
            out.append(r)
    return out


def migrar_db(db):
    """Añade las COLUMNAS_NUEVAS que falten. Dos procesos pueden abrir orq.db a la vez (el
    servicio y el `fw-render` de install.sh, revisión A5): si el otro añadió la columna entre el
    PRAGMA y el ALTER, SQLite responde «duplicate column name» y eso ya es lo que se quería."""
    for tabla, columna, tipo in COLUMNAS_NUEVAS:
        if columna not in {f[1] for f in db.execute("PRAGMA table_info(%s)" % tabla)}:
            try:
                db.execute("ALTER TABLE %s ADD COLUMN %s %s" % (tabla, columna, tipo))
            except sqlite3.OperationalError as e:
                if "duplicate column" not in str(e).lower():
                    raise
    # 0.1.7: los prefijos del punto pasan a ser solo los ADICIONALES (lo privado va siempre). Una vez:
    # de los puntos que ya existen se quita lo privado/CGNAT (la lista por defecto o una mas estrecha);
    # el HOME_NET no cambia (home_net ya incluia todo lo privado) y el espejo pasa a ser redes_espejo.
    if db.execute("SELECT 1 FROM secuencia WHERE nombre='prefijos_adicionales'").fetchone() is None:
        for f in db.execute("SELECT pid, redes FROM punto").fetchall():
            try:
                redes = json.loads(f[1] or "[]")
            except ValueError:
                continue
            quedan = _quitar_privadas(redes)
            if quedan != redes:
                db.execute("UPDATE punto SET redes=? WHERE pid=?", (json.dumps(quedan), f[0]))
        db.execute("INSERT OR IGNORE INTO secuencia (nombre, valor) VALUES ('prefijos_adicionales', 1)")


def fila_a_punto(f, cfg_base=None):
    if f is None:
        return None
    p = dict(f)
    p["redes"] = json.loads(p["redes"])
    p["modo"] = p.get("modo") or "vpn"
    p.setdefault("mk_ip", None)
    base = cfg_base or "100.64"
    p.update({k: v for k, v in derivar(p["n"], base, "10.210.0.0/16").items()
              if k in ("tun_net", "tun_red", "sensor", "mk")})
    return p


# --------------------------------------------------------------------------------------------
# Contexto de una orden en curso
# --------------------------------------------------------------------------------------------

class Contexto:
    def __init__(self, orq, op_id, orden, total=None):
        self.orq = orq
        self.op_id = op_id
        self.orden = orden
        self.total = total
        self.pasos = []
        self.log = []
        self.paso_actual = None
        self.deshacer = None
        self.mensaje = None
        self.aviso = None              # se añade al mensaje de una orden que acaba OK
        self.logs_volcados = set()     # pid cuyos `docker logs` ya están en el log de la orden
        self.pid = None
        self.quien = ""

    def registrar(self, linea):
        self.log.append(str(linea)[:500])
        del self.log[:-MAX_LOG_OP]

    @contextmanager
    def paso(self, nombre):
        t0 = time.monotonic()
        self.paso_actual = nombre
        self.orq._progreso(self)
        try:
            yield
        except Exception as e:
            self.pasos.append({"n": len(self.pasos) + 1, "nombre": nombre, "estado": "fallo",
                               "dur_s": round(time.monotonic() - t0, 1),
                               "detalle": getattr(e, "mensaje", str(e))[:300]})
            self.orq._progreso(self)
            raise
        self.pasos.append({"n": len(self.pasos) + 1, "nombre": nombre, "estado": "ok",
                           "dur_s": round(time.monotonic() - t0, 1)})
        self.orq._progreso(self)


# --------------------------------------------------------------------------------------------
# Validación de parámetros (lista blanca)
# --------------------------------------------------------------------------------------------

def _inv(msg):
    return ErrorOrden("INVALIDO", msg)


def _solo(params, permitidos, requeridos=()):
    if not isinstance(params, dict):
        raise _inv("params debe ser un objeto")
    sobran = set(params) - set(permitidos)
    if sobran:
        raise _inv("parámetros no admitidos: " + ", ".join(sorted(sobran)))
    for r in requeridos:
        if r not in params:
            raise _inv("falta el parámetro %s" % r)


def _int(v, nombre, validos=None, rango=None):
    if isinstance(v, bool) or not isinstance(v, int):
        if isinstance(v, str) and v.isascii() and v.isdigit() and len(v) <= 9:   # '²' no (A-23)
            v = int(v)
        else:
            raise _inv("%s debe ser un entero" % nombre)
    if validos is not None and v not in validos:
        raise _inv("%s debe ser uno de %s" % (nombre, ", ".join(str(x) for x in validos)))
    if rango is not None and not (rango[0] <= v <= rango[1]):
        raise _inv("%s fuera de rango (%d-%d)" % (nombre, rango[0], rango[1]))
    return v


def _pid(v):
    if not isinstance(v, str) or not RE_PID.match(v):
        raise _inv("pid inválido (pNNN)")
    return v


def _parte(v):
    if v not in ("vpn", "suricata", "todo"):
        raise _inv("parte debe ser vpn, suricata o todo")
    return v


def _ipv4(v, nombre):
    try:
        return str(ipaddress.IPv4Address(v))
    except (ValueError, TypeError):
        raise _inv("%s no es una IPv4" % nombre)


def _ip_desbanear(v):
    """Una IP (v4 o v6) en forma canónica para `fail2ban-client set ids-vpn unbanip`. Nada de
    rangos: fail2ban banea IP sueltas."""
    if not isinstance(v, str) or len(v) > 45:
        raise _inv("ip debe ser una dirección IP")
    try:
        ip = ipaddress.ip_address(v.strip())
    except ValueError:
        raise _inv("ip: %r no es una dirección IP" % v[:45])
    return str(ip)


def desbanear_vpn(ip):
    """Quita el ban de la jaula ids-vpn (fail2ban banea en todos los puertos de esa IP, VPN-04).
    Devuelve (desbaneada: bool, texto). fail2ban responde «1» si la quitó y «0» (o un error
    «is not banned», según versión) si no estaba baneada; cualquier otro fallo es FALLO."""
    r = ejecutar(["fail2ban-client", "set", JAULA_VPN, "unbanip", ip], timeout=30)
    salida = (r.out or "").strip()
    detalle = (r.err or r.out or "").strip()
    if r.rc == 0 and salida.splitlines()[-1:] == ["0"]:
        return False, "%s no estaba baneada en %s" % (ip, JAULA_VPN)
    if r.rc == 0:
        return True, "%s desbaneada de %s" % (ip, JAULA_VPN)
    if "not banned" in detalle.lower():
        return False, "%s no estaba baneada en %s" % (ip, JAULA_VPN)
    ultima = detalle.splitlines()[-1] if detalle else ""
    raise ErrorOrden("FALLO", "fail2ban-client salió con %s: %s" % (r.rc, ultima[:200]))


def validar_redes(redes, cfg):
    # vacía = sin prefijos adicionales: las privadas y el CGNAT van siempre (redes_espejo)
    if not isinstance(redes, list):
        raise _inv("redes_abonados debe ser una lista")
    if len(redes) > 64:
        raise _inv("redes_abonados admite como mucho 64 redes")
    out = []
    prohibidas = [(cfg.red_tuneles, "la base de túneles"), (cfg.pool, "el pool de Docker")]
    # gestión abierta (0.0.0.0/0, sin --gestion) no es una red: no quita nada a los abonados
    prohibidas += [(g, "las redes de gestión") for g in cfg.redes_gestion if g.prefixlen]
    for r in redes:
        if not isinstance(r, str):
            raise _inv("redes_abonados: cada red es un CIDR IPv4 en texto")
        try:
            net = ipaddress.IPv4Network(r.strip(), strict=False)
        except ValueError:
            raise _inv("redes_abonados: %r no es un CIDR IPv4" % r)
        if net.prefixlen == 0:
            raise _inv("redes_abonados: 0.0.0.0/0 no está permitido")
        if net.prefixlen < MIN_PREFIJO_REDES:
            # /1 a /7 sería medio internet en la address-list del espejo (A-28; el panel usa el
            # mismo tope en _redes_validas)
            raise _inv("redes_abonados: %s es demasiado grande (como mucho /%d)" % (net, MIN_PREFIJO_REDES))
        for p, desc in prohibidas:
            if net.overlaps(p):
                raise _inv("redes_abonados: %s se solapa con %s" % (net, desc))
        if str(net) not in out:
            out.append(str(net))
    return out


# Lo que el espejo recibe SIEMPRE (decision del dueño 2026-10-16: «las VPN siempre reciben todos los
# rangos privados y, si se quiere, otros rangos se cargan en esa lista»): todo el espacio privado y el
# CGNAT, menos lo que no puede ser de abonados (base de tuneles, pool de Docker, redes de gestion).
# Los prefijos del punto (`redes`) son solo los ADICIONALES (p. ej. rangos publicos de abonados);
# vacios por defecto. Antes la lista venia rellena con todo lo privado y parecia que filtraba algo.
REDES_POR_DEFECTO = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10")


def redes_por_defecto(cfg):
    redes = [ipaddress.IPv4Network(r) for r in REDES_POR_DEFECTO]
    for fuera in [cfg.red_tuneles, cfg.pool] + [g for g in cfg.redes_gestion if g.prefixlen]:
        quedan = []
        for r in redes:
            if not r.overlaps(fuera):
                quedan.append(r)
            elif not fuera.supernet_of(r):         # fuera esta dentro de r: r menos fuera
                quedan.extend(r.address_exclude(fuera))
        redes = quedan
    if len(redes) > 64:
        raise _inv("las redes por defecto, sin las reservadas, son %d (como mucho 64): indica "
                   "redes_abonados" % len(redes))
    return validar_redes([str(r) for r in sorted(redes)], cfg)


def redes_espejo(redes, cfg):
    """Lo que espeja el MikroTik (address-list ids-vigilados) y lo que el panel trata como abonados:
    SIEMPRE lo privado y el CGNAT sin lo reservado (redes_por_defecto) y, ademas, los prefijos
    adicionales del punto. Agrupado: un adicional privado ya cubierto no se repite."""
    nets = [ipaddress.IPv4Network(r) for r in redes_por_defecto(cfg)]
    for r in redes or []:
        try:
            nets.append(ipaddress.IPv4Network(str(r), strict=False))
        except ValueError:
            pass
    return [str(n) for n in ipaddress.collapse_addresses(nets)]


def validar_mk_ip(valor, cfg):
    """La IP del MikroTik de un punto directo: solo LAN (privada o CGNAT; el user, 2026-10-18) y que
    no choque con lo que el VPS ya usa por dentro (túneles, pool de Docker, red del panel)."""
    ip = ipaddress.IPv4Address(_ipv4(valor, "mk_ip"))
    if not any(ip in ipaddress.IPv4Network(r) for r in REDES_LAN):
        raise _inv("mk_ip: %s no es una IP privada; el punto directo es solo para la LAN (por "
                   "internet, usa un punto con VPN)" % ip)
    for red, desc in ((cfg.red_tuneles, "la base de túneles"), (cfg.pool, "el pool de Docker"),
                      (ipaddress.IPv4Network(disposicion(cfg.pool)["panel_red"]), "la red del panel")):
        if ip in red:
            raise _inv("mk_ip: %s está dentro de %s (%s)" % (ip, desc, red))
    return str(ip)


def validar_crear(params, cfg):
    _solo(params, {"nombre", "redes_abonados", "perfil", "hilos", "ros_version", "compat_v6",
                   "api_puerto", "origen_ip", "pid", "n", "modo", "mk_ip"}, ("nombre",))
    modo = params.get("modo") or "vpn"
    if modo not in MODOS:
        raise _inv("modo debe ser " + " o ".join(MODOS))
    if modo == "directo":
        if not params.get("mk_ip"):
            raise _inv("un punto directo necesita mk_ip: la IP del MikroTik en la LAN")
        if params.get("origen_ip"):
            raise _inv("origen_ip es de la VPN; un punto directo solo acepta el espejo desde mk_ip")
    elif params.get("mk_ip"):
        raise _inv("mk_ip solo vale con modo directo")
    nombre = params["nombre"]
    if not isinstance(nombre, str) or not RE_NOMBRE.match(nombre):
        raise _inv("nombre inválido (^[a-z0-9][a-z0-9-]{1,30}$)")
    perfil = params.get("perfil") or PERFIL_DEFECTO
    if perfil not in PERFILES:
        raise _inv("perfil debe ser " + ", ".join(PERFILES))
    compat = params.get("compat_v6") or "no"
    if compat not in ("no", "seclevel0", "legacy"):
        raise _inv("compat_v6 debe ser no, seclevel0 o legacy")
    redes = (validar_redes(params["redes_abonados"], cfg) if "redes_abonados" in params
             else [])                      # solo adicionales: lo privado va siempre (redes_espejo)
    out = {"nombre": nombre, "redes_abonados": redes,
           "perfil": perfil, "hilos": _int(params.get("hilos", 1), "hilos", rango=(1, 2)),
           "ros_version": _int(params.get("ros_version", 7), "ros_version", validos=(6, 7)),
           "compat_v6": compat,
           # el que tenga la API en el router (puede estar cambiado; el user, 2026-10-20)
           "api_puerto": _int(params.get("api_puerto", 8729), "api_puerto", rango=(1, 65535)),
           "origen_ip": _ipv4(params["origen_ip"], "origen_ip") if params.get("origen_ip") else None,
           "pid": _pid(params["pid"]) if params.get("pid") else None,
           "n": _int(params["n"], "n", rango=(1, disposicion(cfg.pool)["n_max"])) if params.get("n") is not None else None,
           "modo": modo, "mk_ip": validar_mk_ip(params["mk_ip"], cfg) if modo == "directo" else None}
    return out


def validar_ajustar(params, cfg):
    _solo(params, {"pid", "perfil", "hilos", "redes_abonados", "compat_v6", "ros_version",
                   "origen_ip", "api_puerto", "retencion_dias"}, ("pid",))
    out = {"pid": _pid(params["pid"])}
    if params.get("retencion_dias") is not None:
        # solo se guarda (la poda la usa en su siguiente pasada): no recrea nada, así que va sola
        if set(params) - {"pid", "retencion_dias"}:
            raise _inv("retencion_dias se cambia solo, sin otros ajustes en la misma orden")
        out["retencion_dias"] = _int(params["retencion_dias"], "retencion_dias", rango=(1, RETENCION_MAX_DIAS))
        return out
    if params.get("api_puerto") is not None:
        # 8729 = API-SSL; 8728 = API sin SSL (el dueño, 2026-10-20: «debe aceptar sin ssl»). Va sola:
        # recrea los dos contenedores del punto (reconfigurar) y no se mezcla con otros ajustes
        if set(params) - {"pid", "api_puerto"}:
            raise _inv("api_puerto se cambia solo, sin otros ajustes en la misma orden")
        out["api_puerto"] = _int(params["api_puerto"], "api_puerto", rango=(1, 65535))
        return out
    if params.get("perfil") is not None:
        if params["perfil"] not in PERFILES:
            raise _inv("perfil debe ser " + ", ".join(PERFILES))
        out["perfil"] = params["perfil"]
    if params.get("hilos") is not None:
        out["hilos"] = _int(params["hilos"], "hilos", rango=(1, 2))
    if params.get("redes_abonados") is not None:
        out["redes_abonados"] = validar_redes(params["redes_abonados"], cfg)
    if params.get("compat_v6") is not None:
        if params["compat_v6"] not in ("no", "seclevel0", "legacy"):
            raise _inv("compat_v6 debe ser no, seclevel0 o legacy")
        out["compat_v6"] = params["compat_v6"]
    if params.get("ros_version") is not None:
        out["ros_version"] = _int(params["ros_version"], "ros_version", validos=(6, 7))
    if "origen_ip" in params:
        out["origen_ip"] = _ipv4(params["origen_ip"], "origen_ip") if params["origen_ip"] else None
    return out


def validar_params(orden, params, cfg_fn):
    params = params if params is not None else {}
    if orden == "redes.migrar":
        _solo(params, set())
        return {}
    if orden == "punto.crear":
        return validar_crear(params, cfg_fn())
    if orden == "punto.borrar":
        _solo(params, {"pid", "confirmar"}, ("pid", "confirmar"))
        if not isinstance(params["confirmar"], str):
            raise _inv("confirmar debe ser el nombre del punto")
        return {"pid": _pid(params["pid"]), "confirmar": params["confirmar"]}
    if orden in ("punto.arrancar", "punto.parar", "punto.reiniciar"):
        _solo(params, {"pid", "parte"}, ("pid",))
        return {"pid": _pid(params["pid"]), "parte": _parte(params.get("parte", "todo"))}
    if orden == "punto.ajustar":
        return validar_ajustar(params, cfg_fn())
    if orden == "punto.threshold":
        _solo(params, {"pid", "contenido"}, ("pid", "contenido"))
        return {"pid": _pid(params["pid"]), "contenido": validar_threshold(params["contenido"])}
    if orden == "punto.dns-clientes":
        _solo(params, {"pid", "todos"})
        if params.get("todos") is True and "pid" not in params:
            return {"todos": True}
        if "pid" in params and "todos" not in params:
            return {"pid": _pid(params["pid"])}
        raise _inv("indica un pid o --todos")
    if orden in ("punto.vpn.regenerar", "punto.comandos", "punto.api.huella", "punto.medir",
                 "punto.reconfigurar"):
        _solo(params, {"pid"}, ("pid",))
        return {"pid": _pid(params["pid"])}
    if orden == "punto.estado":
        _solo(params, {"pid"})
        pid = params.get("pid", "*")
        return {"pid": pid if pid == "*" else _pid(pid)}
    if orden == "punto.logs":
        _solo(params, {"pid", "parte", "lineas"}, ("pid",))
        parte = params.get("parte", "vpn")
        if parte not in ("vpn", "suricata"):
            raise _inv("parte debe ser vpn o suricata")
        return {"pid": _pid(params["pid"]), "parte": parte,
                "lineas": _int(params.get("lineas", 100), "lineas", rango=(1, 500))}
    if orden == "reglas.actualizar":
        _solo(params, {"sin_descarga"})
        v = params.get("sin_descarga", False)
        if not isinstance(v, bool):
            raise _inv("sin_descarga debe ser booleano")
        return {"sin_descarga": v}
    if orden == "reglas.programar":
        _solo(params, {"activo", "hora"}, ("activo", "hora"))
        if not isinstance(params["activo"], bool):
            raise _inv("activo debe ser booleano")
        if not isinstance(params["hora"], str) or not RE_HORA.match(params["hora"]):
            raise _inv("hora debe ser HH:MM (00:00 a 23:59)")
        return {"activo": params["activo"], "hora": params["hora"]}
    if orden == "reglas.estado":
        _solo(params, set())
        return {}
    if orden == "logs.reabrir":
        _solo(params, {"pid"})
        return {"pid": _pid(params["pid"])} if params.get("pid") else {}
    if orden == "vpn.desbanear":
        _solo(params, {"ip"}, ("ip",))
        return {"ip": _ip_desbanear(params["ip"])}
    if orden == "sistema.dns":
        _solo(params, {"activo", "pid"}, ("activo",))
        if not isinstance(params["activo"], bool):
            raise _inv("activo debe ser booleano")
        # con pid, solo ese punto; sin él, todos los de túnel
        return dict({"activo": params["activo"]}, **({"pid": _pid(params["pid"])} if "pid" in params else {}))
    if orden in ("sistema.reconciliar", "sistema.estado", "sistema.capacidad", "dns.recargar",
                 "dns.reconciliar"):
        _solo(params, set())
        return {}
    if orden == "sistema.actualizar":
        _solo(params, {"commit"}, ("commit",))
        if not isinstance(params["commit"], str) or not (RE_COMMIT.match(params["commit"])
                                                         or RE_ETIQUETA.match(params["commit"])):
            raise _inv("commit debe ser una versión publicada (vX.Y.Z) o el hash de un commit de main "
                       "(7 a 40 caracteres hex en minúsculas)")
        return {"commit": params["commit"]}
    if orden == "op.estado":
        _solo(params, {"op_id"}, ("op_id",))
        if not isinstance(params["op_id"], str) or not RE_OPID.match(params["op_id"]):
            raise _inv("op_id inválido")
        return {"op_id": params["op_id"]}
    raise _inv("orden desconocida")


# --------------------------------------------------------------------------------------------
# Sockets de control (unix-command de Suricata, management de OpenVPN, relé de la API)
# --------------------------------------------------------------------------------------------

def _unix(path, timeout=10):
    """Conecta a un socket de control de un contenedor (ctl/<pid>, run/<pid>). El contenedor
    puede cambiar lo que hay en ese nombre (A-04): solo se conecta si es un socket y no un
    enlace (que podría llevar al socket de otro punto o del host)."""
    import socket
    if not hasattr(socket, "AF_UNIX"):
        raise ErrorOrden("FALLO", "AF_UNIX no disponible en esta plataforma")
    try:
        st = os.lstat(str(path))
    except OSError as e:
        raise ErrorOrden("FALLO", "sin socket %s: %s" % (path, e.strerror or e))
    if not stat.S_ISSOCK(st.st_mode):
        raise ErrorOrden("FALLO", "%s no es un socket (¿enlace?): no se usa" % path)
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    s.connect(str(path))
    return s


def _leer_json(s):
    buf = b""
    while len(buf) < MAX_MENSAJE:
        trozo = s.recv(4096)
        if not trozo:
            break
        buf += trozo
        try:
            return json.loads(buf.decode("utf-8"))
        except ValueError:
            continue
    return json.loads(buf.decode("utf-8") or "{}")


RECARGA_REGLAS_S = 300


def suricata_comando(pid, comando, timeout=10):
    """Una orden por el socket de control de Suricata. Cada mensaje JSON va terminado en salto
    de línea: Suricata 7 cierra la conexión si la orden llega sin él (visto en el laboratorio:
    `reopen-log-files` fallaba tras cada rotación, el eve nuevo se quedaba sin `stats` y el
    contenedor acababa reiniciado por «unhealthy»)."""
    path = ruta("/srv/ids/ctl/%s/suricata/suricata-command.socket" % pid)
    s = _unix(path, timeout)
    try:
        s.sendall((json.dumps({"version": "0.2"}) + "\n").encode())
        r = _leer_json(s)
        if r.get("return") != "OK":
            raise ErrorOrden("FALLO", "suricata rechazó la versión del protocolo")
        s.sendall((json.dumps({"command": comando}) + "\n").encode())
        r = _leer_json(s)
        if r.get("return") != "OK":
            raise ErrorOrden("FALLO", "suricata: %s" % r.get("message", "error"))
        return r
    finally:
        s.close()


def openvpn_kill(pid, usuario):
    path = ruta("/srv/ids/ctl/%s/vpn/ovpn-mgmt.sock" % pid)
    s = _unix(path)
    try:
        s.recv(4096)
        s.sendall(("kill %s\n" % usuario).encode())
        return s.recv(4096).decode("utf-8", errors="replace").strip()
    finally:
        s.close()


def huella_api(pid):
    import ssl
    s = _unix(ruta("/srv/ids/run/%s/api.sock" % pid), timeout=15)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    except (AttributeError, ValueError):
        pass
    try:
        t = ctx.wrap_socket(s, server_hostname=None)
        der = t.getpeercert(binary_form=True)
        t.close()
    except ssl.SSLError as e:
        # una API-SSL sin certificado (lo normal desde 2026-10-15) solo habla el cifrado anonimo
        raise ErrorOrden("FALLO", "no hubo TLS con certificado con el router (%s): con la API-SSL sin "
                                  "certificado no hay huella que fijar" % e)
    finally:
        s.close()
    if not der:
        raise ErrorOrden("FALLO", "el router no presentó certificado (API-SSL sin certificado: no hay huella "
                                  "que fijar)")
    return hashlib.sha256(der).hexdigest()


# --------------------------------------------------------------------------------------------
# Orquestador
# --------------------------------------------------------------------------------------------

def dns_parsear_stats(texto):
    """Lee los contadores numéricos publicados por stats_noreset."""
    datos = {}
    for linea in texto.splitlines():
        clave, separador, valor = linea.partition("=")
        if separador:
            try:
                datos[clave] = float(valor)
            except ValueError:
                continue
    return datos


def dns_muestra(anterior, actual, t, sonda=None):
    """Calcula una muestra completa, o ninguna tras un reinicio de contadores. `sonda`: consultas que
    hicieron las sondas en el intervalo (dns_sonda_delta); se restan para que la tarjeta cuente solo a
    los clientes (sin bajar de 0). Los aciertos de caché no se restan, pero nunca superan a las consultas."""
    if not anterior or t <= anterior["ts"]:
        return None
    prev = anterior["contadores"]
    claves = {k for k in actual if k.startswith("num.") or k.startswith("total.num.")
              or k in ("total.requestlist.exceeded", "total.requestlist.overwritten")}
    if (actual.get("time.up", 0) < prev.get("time.up", 0)
            or any(actual[k] < prev.get(k, 0) for k in claves)):
        return None
    delta = {k: actual[k] - prev.get(k, 0) for k in claves}
    sonda = sonda or {}
    consultas = max(0, delta.get("total.num.queries", 0) - sonda.get("consultas", 0))
    hits = min(delta.get("total.num.cachehits", 0), consultas)
    segundos = t - anterior["ts"]
    cache = 100 * hits / consultas if consultas else 0
    # acciones RPZ de Unbound (extended-statistics): num.rpz.action.nxdomain, .nodata, .drop...;
    # passthru y disabled no bloquean
    bloqueadas = sum(v for k, v in delta.items() if k.startswith("num.rpz.action.")
                     and k not in ("num.rpz.action.passthru", "num.rpz.action.disabled"))
    tipos = {k[15:]: int(v) for k, v in delta.items() if k.startswith("num.query.type.")}
    for k, v in (sonda.get("tipos") or {}).items():
        if k in tipos:
            tipos[k] = max(0, tipos[k] - int(v))
    return {"ts": int(t), "qps": consultas / segundos,
            "bloqueadas": max(0, bloqueadas - sonda.get("bloqueadas", 0)),
            "nxdomain": max(0, delta.get("num.answer.rcode.NXDOMAIN", 0) - sonda.get("nxdomain", 0)),
            "consultas": consultas, "cache": cache,
            "hits": hits, "segundos": segundos,
            "descartadas": delta.get("total.requestlist.exceeded", 0) + delta.get("total.requestlist.overwritten", 0),
            "tipos": tipos}


def _dns_contadores_utiles(contadores):
    """Solo los contadores que se usan (fuera los thread*, histogram.*...): la última lectura de
    cada punto se guarda entera en dns-stats.json."""
    return {k: v for k, v in contadores.items()
            if k == "time.up" or k.startswith("num.") or k.startswith("total.")}


def dns_compactar(muestra):
    """Una muestra en dict (dns_muestra, o del formato viejo) -> lista con DNS_CAMPOS."""
    return [int(muestra.get("ts", 0)), round(float(muestra.get("qps", 0)), 3),
            int(muestra.get("bloqueadas", 0)), int(muestra.get("nxdomain", 0)),
            int(muestra.get("consultas", 0)), int(muestra.get("hits", 0)),
            round(float(muestra.get("segundos", 0)), 1), int(muestra.get("descartadas", 0)),
            1 if muestra.get("alto") else 0]


def _dns_sumar_tipos(registro, tipos, t):
    """Tipos de consulta agregados por hora (no por muestra); se quedan las últimas 25 h."""
    if not tipos:
        return
    cubos = registro.setdefault("tipos", {})
    hora = str(int(t) - int(t) % 3600)
    cubo = cubos.setdefault(hora, {})
    for k, v in tipos.items():
        cubo[k] = cubo.get(k, 0) + int(v)
    for h in [h for h in cubos if not h.isdigit() or int(h) <= t - 90000]:
        del cubos[h]


def dns_migrar(registro):
    """Formato viejo (muestras en dict con «tipos» dentro) -> el compacto. Idempotente."""
    if not isinstance(registro, dict):
        return {}
    muestras = []
    for m in registro.get("muestras") or []:
        if isinstance(m, dict):
            _dns_sumar_tipos(registro, m.get("tipos") or {}, m.get("ts", 0))
            muestras.append(dns_compactar(m))
        elif isinstance(m, list) and len(m) >= len(DNS_CAMPOS) - 1:
            muestras.append((list(m) + [0])[:len(DNS_CAMPOS)])
    registro["muestras"] = muestras
    if not isinstance(registro.get("tipos"), dict):
        registro["tipos"] = {}
    ultima = registro.get("ultima")
    if isinstance(ultima, dict) and isinstance(ultima.get("contadores"), dict):
        ultima["contadores"] = _dns_contadores_utiles(ultima["contadores"])
    return registro


def dns_actualizar(registro, contadores, t, sonda_total=None):
    """`sonda_total`: el acumulado de consultas de las sondas al punto (registro["consultas_sonda"] de
    las sondas); se guarda con la lectura y la diferencia se descuenta de la muestra."""
    if any(isinstance(x, dict) for x in registro.get("muestras") or []):
        dns_migrar(registro)
    contadores = _dns_contadores_utiles(contadores)
    ultima = registro.get("ultima") or {}
    sonda = dns_sonda_delta(ultima.get("sonda"), sonda_total)
    muestra = dns_muestra(registro.get("ultima"), contadores, t, sonda)
    registro["ultima"] = {"ts": int(t), "contadores": contadores}
    if isinstance(sonda_total, dict):
        registro["ultima"]["sonda"] = json.loads(json.dumps(sonda_total))
    historial = [x for x in registro.get("muestras", []) if x[0] > t - 86400]
    if muestra:
        # la mediana base excluye las muestras que ya superaron el umbral: un ataque sostenido
        # no se convierte en «lo normal»; si la última hora entera fue alta, se mira el día
        base = [x[1] for x in historial if x[0] > t - 3600 and not x[8]]
        if not base:
            base = [x[1] for x in historial if not x[8]]
        umbral = max(DNS_QPS_MIN, DNS_FACTOR * statistics.median(base)) if base else DNS_QPS_MIN
        alto = muestra["qps"] >= umbral
        muestra["alto"] = alto
        registro["consecutivas"] = registro.get("consecutivas", 0) + 1 if alto else 0
        motivo = "Consultas por segundo elevadas" if registro["consecutivas"] >= 3 else ""
        # unas pocas descartadas sueltas (un pico de un segundo) no son un ataque: como las qps,
        # cuentan con DNS_DESCARTADAS_MIN o más en 3 muestras seguidas
        saturada = muestra["descartadas"] >= DNS_DESCARTADAS_MIN
        registro["descartes_seguidos"] = registro.get("descartes_seguidos", 0) + 1 if saturada else 0
        if registro["descartes_seguidos"] >= 3:
            motivo = "Solicitudes descartadas por saturación"
        ataque = registro.get("ataque") or {}
        registro["ataque"] = {"activo": bool(motivo), "desde": (ataque.get("desde") or int(t)) if motivo else None,
                              "motivo": motivo}
        _dns_sumar_tipos(registro, muestra.get("tipos") or {}, t)
        historial.append(dns_compactar(muestra))
    else:
        registro["consecutivas"] = 0
        registro["descartes_seguidos"] = 0
        registro["ataque"] = {"activo": False, "desde": None, "motivo": ""}
    registro["muestras"] = historial[-1440:]
    registro["estado"] = "encendido"


# --------------------------------------------------------------------------------------------
# Sondas activas al DNS de cada punto (issue #15)
# --------------------------------------------------------------------------------------------
# Cada DNS_SONDA_CADA_S el orquestador pregunta al Unbound de cada punto con el DNS encendido, DENTRO de
# la red del contenedor (127.0.0.1:53 en su netns: el Unbound no escucha fuera del túnel). Cliente DNS
# propio sobre socket (sin dependencias): plazo por consulta, ID de transacción y pregunta comprobados.
# Nunca se llama a dig ni a un shell, y solo se pregunta a los Unbound propios.
DNS_SONDA_CADA_S = 30
DNS_SONDA_TIMEOUT_S = 2.0
DNS_SONDA_SEGUIDAS = 3               # caído tras 3 fallos seguidos, recuperado tras 3 aciertos
DNS_SONDA_VENTANA_S = 300            # p50/p95 de los últimos 5 min
DNS_SONDA_MIN_MUESTRAS = 5           # con menos muestras en la ventana, sin p95 (y sin aviso)
# lo que se pregunta y los umbrales; /srv/ids/estado/dns-sondas.json puede cambiar cualquiera
DNS_SONDA_CONF = {
    "referencia": "example.com",           # A por UDP y TCP, y AAAA
    # se pregunta <aleatorio>.<esto>: NXDOMAIN. No example.com ni example.net: responden NOERROR sin
    # datos (NODATA) a cualquier nombre, así que la prueba fallaba en todos los puntos con el DNS sano.
    # iana.org da NXDOMAIN a una etiqueta inventada y está firmado con DNSSEC.
    "inexistente": "iana.org",
    "dnssec_valido": "example.com",        # firmado: respuesta correcta (sin AD no es fallo por sí solo)
    "dnssec_roto": "dnssec-failed.org",    # firma rota a propósito: SERVFAIL si el resolutor valida
    "p95_aviso_ms": 100,
    "p95_critico_ms": 300,
}
DNS_TIPO = {"A": 1, "AAAA": 28, "CNAME": 5}
DNS_RCODE = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}


class ErrorDns(Exception):
    pass


def dns_sonda_conf():
    """DNS_SONDA_CONF con lo que traiga dns-sondas.json (solo claves conocidas y del tipo correcto)."""
    conf = dict(DNS_SONDA_CONF)
    try:
        extra = json.loads(ruta("/srv/ids/estado/dns-sondas.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return conf
    if not isinstance(extra, dict):
        return conf
    for k, v in extra.items():
        if k not in conf or isinstance(v, bool):
            continue
        if isinstance(conf[k], int) and isinstance(v, (int, float)) and 1 <= v <= 60000:
            conf[k] = int(v)
        elif isinstance(conf[k], str) and isinstance(v, str):
            try:
                _dns_nombre_wire(v)
            except ErrorDns:
                continue
            conf[k] = v.strip().rstrip(".").lower()
    return conf


def _dns_nombre_wire(nombre):
    nombre = (nombre or "").strip().rstrip(".")
    if not nombre or len(nombre) > 253:
        raise ErrorDns("nombre inválido")
    out = b""
    for etiqueta in nombre.split("."):
        e = etiqueta.encode("ascii", "strict") if etiqueta.isascii() else b""
        if not 1 <= len(e) <= 63 or not re.fullmatch(rb"[A-Za-z0-9_-]+", e):
            raise ErrorDns("nombre inválido")
        out += bytes([len(e)]) + e
    return out + b"\0"


def dns_pregunta(nombre, tipo, txid, do=False):
    """Mensaje de consulta (RD). Con `do`, EDNS0 con el bit DO (pide las firmas DNSSEC)."""
    cab = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 1 if do else 0)
    msg = cab + _dns_nombre_wire(nombre) + struct.pack("!HH", tipo, 1)
    if do:
        msg += b"\0" + struct.pack("!HHIH", 41, 1232, 0x8000, 0)
    return msg


def _dns_saltar_nombre(datos, pos):
    """Posición tras un nombre (con punteros de compresión). Lanza ErrorDns si está mal formado."""
    saltos = 0
    while True:
        if pos >= len(datos):
            raise ErrorDns("respuesta cortada")
        n = datos[pos]
        if n == 0:
            return pos + 1
        if n & 0xC0 == 0xC0:
            if pos + 1 >= len(datos):
                raise ErrorDns("respuesta cortada")
            return pos + 2
        if n & 0xC0:
            raise ErrorDns("etiqueta inválida")
        pos += 1 + n
        saltos += 1
        if saltos > 128:
            raise ErrorDns("nombre demasiado largo")


def dns_respuesta(datos, txid, pregunta):
    """Lee una respuesta: comprueba ID, bit QR y que la pregunta sea la misma que se hizo.
    Devuelve {rcode, ad, ra, tc, tipos (de las respuestas)}."""
    if len(datos) < 12:
        raise ErrorDns("respuesta cortada")
    rid, flags, qd, an, _ns, _ar = struct.unpack("!HHHHHH", datos[:12])
    if rid != txid:
        raise ErrorDns("ID de transacción distinto")
    if not flags & 0x8000:
        raise ErrorDns("no es una respuesta")
    if qd != 1:
        raise ErrorDns("pregunta ausente")
    fin = _dns_saltar_nombre(datos, 12) + 4
    if datos[12:fin].lower() != pregunta.lower():
        raise ErrorDns("la respuesta es de otra pregunta")
    pos, tipos = fin, []
    for _ in range(an):
        pos = _dns_saltar_nombre(datos, pos)
        if pos + 10 > len(datos):
            raise ErrorDns("respuesta cortada")
        tipo, _clase, _ttl, largo = struct.unpack("!HHIH", datos[pos:pos + 10])
        pos += 10 + largo
        if pos > len(datos):
            raise ErrorDns("respuesta cortada")
        tipos.append(tipo)
    return {"rcode": DNS_RCODE.get(flags & 0xF, str(flags & 0xF)), "ad": bool(flags & 0x0020),
            "ra": bool(flags & 0x0080), "tc": bool(flags & 0x0200), "tipos": tipos}


def _dns_leer_exacto(s, n):
    datos = b""
    while len(datos) < n:
        trozo = s.recv(n - len(datos))
        if not trozo:
            raise ErrorDns("conexión cerrada")
        datos += trozo
    return datos


def dns_consultar(destino, nombre, tipo, transporte="udp", do=False, timeout=DNS_SONDA_TIMEOUT_S):
    """Una consulta a `destino` (host, puerto). Devuelve dns_respuesta + «ms»; lanza ErrorDns si no hay
    respuesta válida dentro del plazo (las de otro ID o de otra pregunta se descartan)."""
    import socket
    txid = secrets.randbelow(65536)
    msg = dns_pregunta(nombre, tipo, txid, do)
    pregunta = msg[12:12 + len(_dns_nombre_wire(nombre)) + 4]
    inicio = time.monotonic()
    limite = inicio + timeout
    try:
        if transporte == "tcp":
            with socket.create_connection(destino, timeout=timeout) as s:
                s.settimeout(max(0.05, limite - time.monotonic()))
                s.sendall(struct.pack("!H", len(msg)) + msg)
                largo = struct.unpack("!H", _dns_leer_exacto(s, 2))[0]
                r = dns_respuesta(_dns_leer_exacto(s, largo), txid, pregunta)
        else:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect(destino)
                s.send(msg)
                while True:
                    resto = limite - time.monotonic()
                    if resto <= 0:
                        raise ErrorDns("sin respuesta en %.1f s" % timeout)
                    s.settimeout(resto)
                    try:
                        r = dns_respuesta(s.recv(4096), txid, pregunta)
                        break
                    except ErrorDns as e:
                        if "ID" not in str(e) and "otra pregunta" not in str(e):
                            raise
    except socket.timeout:
        raise ErrorDns("sin respuesta en %.1f s" % timeout) from None
    except OSError as e:
        raise ErrorDns("sin conexión (%s)" % (e.strerror or type(e).__name__)) from None
    r["ms"] = round((time.monotonic() - inicio) * 1000, 1)
    return r


def _sonda(r, detalle="", ms=None):
    return {"r": r, "detalle": detalle[:120], "ms": ms}


def dns_sonda_sumar(registro, cuenta):
    """Acumula en registro["consultas_sonda"] lo que las sondas le preguntaron al Unbound del punto
    (contadores que solo suben, como los de Unbound; vuelven a 0 si se reinicia el orquestador)."""
    viejo = registro.get("consultas_sonda") if isinstance(registro.get("consultas_sonda"), dict) else {}
    total = {k: int(viejo.get(k, 0)) + int(cuenta.get(k, 0)) for k in ("consultas", "nxdomain", "bloqueadas")}
    tipos = dict(viejo.get("tipos") or {})
    for k, v in (cuenta.get("tipos") or {}).items():
        tipos[k] = int(tipos.get(k, 0)) + int(v)
    total["tipos"] = tipos
    # se sustituye entero (no se modifica): el hilo de las estadísticas lo lee sin cerrojo
    registro["consultas_sonda"] = total


def dns_sonda_delta(anterior, actual):
    """Consultas de las sondas entre dos lecturas de las estadísticas. Si el total bajó (se reinició el
    orquestador), lo contado desde entonces; sin lectura anterior, nada (no se sabe cuándo empezó)."""
    if not isinstance(actual, dict) or not isinstance(anterior, dict):
        return {}
    bajo = any(int(actual.get(k, 0)) < int(anterior.get(k, 0)) for k in ("consultas", "nxdomain", "bloqueadas"))
    base = {} if bajo else anterior
    delta = {k: max(0, int(actual.get(k, 0)) - int(base.get(k, 0))) for k in ("consultas", "nxdomain", "bloqueadas")}
    ta, tb = actual.get("tipos") or {}, (base.get("tipos") or {}) if not bajo else {}
    delta["tipos"] = {k: max(0, int(v) - int(tb.get(k, 0))) for k, v in ta.items()}
    return delta


def dns_sondear(destino, conf, rpz=None, consultar=dns_consultar, timeout=DNS_SONDA_TIMEOUT_S, cuenta=None):
    """Una ronda de pruebas contra un Unbound. Cada prueba: {r: ok|fallo|inconcluso, detalle, ms}.
    `rpz`: un dominio que está en la zona RPZ del punto (None: zona vacía, la prueba queda inconclusa).
    `cuenta` (dict): suma las consultas de la ronda (consultas, tipos, nxdomain, bloqueadas) para
    descontarlas de las estadísticas del punto (dns_muestra)."""
    def preguntar(nombre, tipo, transporte="udp", do=False):
        if cuenta is not None:           # cada pregunta llega al Unbound y suma en sus contadores
            cuenta["consultas"] = cuenta.get("consultas", 0) + 1
            tipos = cuenta.setdefault("tipos", {})
            tipos[tipo] = tipos.get(tipo, 0) + 1
        try:
            r = consultar(destino, nombre, DNS_TIPO[tipo], transporte=transporte, do=do, timeout=timeout)
        except ErrorDns as e:
            return None, str(e)
        if cuenta is not None and r.get("rcode") == "NXDOMAIN":
            cuenta["nxdomain"] = cuenta.get("nxdomain", 0) + 1
        return r, ""

    p = {}
    ref = conf["referencia"]
    for clave, transporte in (("udp", "udp"), ("tcp", "tcp")):
        r, err = preguntar(ref, "A", transporte)
        if r is None:
            p[clave] = _sonda("fallo", err)
        elif r["rcode"] == "NOERROR" and DNS_TIPO["A"] in r["tipos"]:
            p[clave] = _sonda("ok", "", r["ms"])
        else:
            p[clave] = _sonda("fallo", "%s sin registro A" % r["rcode"], r["ms"])
    r, err = preguntar(ref, "AAAA")
    if r is None:
        p["aaaa"] = _sonda("fallo", err)
    elif r["rcode"] == "NOERROR" and all(t in (DNS_TIPO["AAAA"], DNS_TIPO["CNAME"]) for t in r["tipos"]):
        p["aaaa"] = _sonda("ok", "" if r["tipos"] else "sin AAAA (respuesta vacía válida)", r["ms"])
    else:
        p["aaaa"] = _sonda("fallo", r["rcode"], r["ms"])
    r, err = preguntar("ids-sonda-%s.%s" % (secrets.token_hex(6), conf["inexistente"]), "A")
    if r is None:
        p["nxdomain"] = _sonda("fallo", err)
    elif r["rcode"] == "NXDOMAIN":
        p["nxdomain"] = _sonda("ok", "", r["ms"])
    elif r["rcode"] == "NOERROR":
        # el DNS contestó bien: es el dominio de referencia el que responde a cualquier nombre
        p["nxdomain"] = _sonda("inconcluso", "el dominio de referencia responde a cualquier nombre (%s): "
                               "cambia el dominio de la sonda" % ("comodín" if r["tipos"] else "NODATA"), r["ms"])
    else:
        p["nxdomain"] = _sonda("fallo", "%s en vez de NXDOMAIN" % r["rcode"], r["ms"])
    r, err = preguntar(conf["dnssec_valido"], "A", do=True)
    if r is None:
        p["dnssec"] = _sonda("fallo", err)
    elif r["rcode"] == "NOERROR" and r["tipos"]:
        p["dnssec"] = _sonda("ok", "validada (AD)" if r["ad"] else "sin AD", r["ms"])
    else:
        p["dnssec"] = _sonda("fallo", r["rcode"], r["ms"])
    r, err = preguntar(conf["dnssec_roto"], "A", do=True)
    if r is None:
        p["dnssec_roto"] = _sonda("fallo", err)
    elif r["rcode"] == "SERVFAIL":
        p["dnssec_roto"] = _sonda("ok", "", r["ms"])
    elif r["rcode"] == "NOERROR":
        p["dnssec_roto"] = _sonda("fallo", "respondió una firma rota: el resolutor no valida", r["ms"])
    else:
        p["dnssec_roto"] = _sonda("inconcluso", "%s: el dominio de prueba no sirve" % r["rcode"], r["ms"])
    if not rpz:
        p["rpz"] = _sonda("inconcluso", "la zona de bloqueo está vacía")
    else:
        r, err = preguntar(rpz, "A")
        if r is None:
            p["rpz"] = _sonda("fallo", err)
        elif r["rcode"] == "NXDOMAIN" and not r["ra"]:
            # rpz-signal-nxdomain-ra: el bloqueo de la RPZ va sin RA; un NXDOMAIN normal lleva RA
            p["rpz"] = _sonda("ok", "", r["ms"])
            if cuenta is not None:
                cuenta["bloqueadas"] = cuenta.get("bloqueadas", 0) + 1
        elif r["rcode"] == "NXDOMAIN":
            p["rpz"] = _sonda("inconcluso", "NXDOMAIN sin la marca de la RPZ", r["ms"])
        else:
            p["rpz"] = _sonda("fallo", "%s: no se bloqueó" % r["rcode"], r["ms"])
    # sin referencia (el Unbound contesta pero no llega a internet) lo que depende de ella no prueba nada
    if p["udp"]["r"] != "ok" and p["tcp"]["r"] != "ok":
        for k in ("aaaa", "nxdomain", "dnssec", "dnssec_roto"):
            if p[k]["r"] == "fallo":
                p[k] = _sonda("inconcluso", "sin referencia: " + p[k]["detalle"], p[k]["ms"])
    return p


def _percentil(valores, q):
    v = sorted(valores)
    if not v:
        return None
    k = (len(v) - 1) * q
    i = int(k)
    return round(v[i] + (v[min(i + 1, len(v) - 1)] - v[i]) * (k - i), 1)


def dns_sonda_actualizar(registro, pruebas, t, conf=None):
    """Aplica una ronda al registro de un punto. Estado: desconocido -> ok | caido, con histéresis de
    DNS_SONDA_SEGUIDAS rondas. Devuelve "caido" o "recuperado" cuando cambia (si no, None)."""
    conf = conf or DNS_SONDA_CONF
    acierto = pruebas["udp"]["r"] == "ok" or pruebas["tcp"]["r"] == "ok"
    estado = registro.get("estado") or "desconocido"
    cambio = None
    if acierto:
        registro["aciertos_seguidos"] = registro.get("aciertos_seguidos", 0) + 1
        registro["fallos_seguidos"] = 0
        registro["ultimo_acierto"] = int(t)
        if estado == "desconocido" or (estado == "caido" and registro["aciertos_seguidos"] >= DNS_SONDA_SEGUIDAS):
            if estado == "caido":
                cambio = "recuperado"
            estado = "ok"
            registro["desde"] = int(t)
    else:
        registro["fallos_seguidos"] = registro.get("fallos_seguidos", 0) + 1
        registro["aciertos_seguidos"] = 0
        if estado != "caido" and registro["fallos_seguidos"] >= DNS_SONDA_SEGUIDAS:
            cambio = "caido" if estado == "ok" else None
            estado = "caido"
            registro["desde"] = int(t)
    registro["estado"] = estado
    ms = pruebas["udp"]["ms"] if pruebas["udp"]["r"] == "ok" else None
    lat = [x for x in registro.get("latencias") or [] if isinstance(x, list) and len(x) == 2
           and x[0] > t - DNS_SONDA_VENTANA_S]
    if ms is not None:
        lat.append([int(t), ms])
    registro["latencias"] = lat
    valores = [x[1] for x in lat]
    lleno = len(valores) >= DNS_SONDA_MIN_MUESTRAS and lat[0][0] <= t - DNS_SONDA_VENTANA_S + 2 * DNS_SONDA_CADA_S
    registro["p50_ms"] = _percentil(valores, 0.5) if valores else None
    registro["p95_ms"] = _percentil(valores, 0.95) if len(valores) >= DNS_SONDA_MIN_MUESTRAS else None
    lenta = ""
    if lleno and registro["p95_ms"] is not None:
        if registro["p95_ms"] > conf["p95_critico_ms"]:
            lenta = "critico"
        elif registro["p95_ms"] > conf["p95_aviso_ms"]:
            lenta = "aviso"
    registro["lenta"] = lenta
    registro["pruebas"] = pruebas
    registro["fallidas"] = sorted(k for k, v in pruebas.items() if v["r"] == "fallo")
    registro["ts"] = int(t)
    return cambio


_DNS_NOMBRE = re.compile(r"[a-z0-9_-]+(\.[a-z0-9_-]+)*")


def dns_zona_nombres(path):
    """Los dominios bloqueados de una zona RPZ escrita por el panel (líneas «d CNAME .», sin las
    «*.d»), o None si no existe. La escribe un contenedor: sin seguir enlaces y con tope."""
    try:
        fd = os.open(str(path), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as f:
        if os.fstat(f.fileno()).st_size > DNS_ZONA_MAX_BYTES:
            raise ErrorOrden("FALLO", "la zona DNS %s es demasiado grande" % path)
        texto = f.read(DNS_ZONA_MAX_BYTES).decode("utf-8", "replace")
    nombres = set()
    for linea in texto.split("\n"):
        if linea.endswith(" CNAME .") and not linea.startswith("*."):
            nombre = linea[:-8]
            if len(nombre) <= 230 and _DNS_NOMBRE.fullmatch(nombre):
                nombres.add(nombre)
    return nombres


def dns_zona_texto(origen, bloquear, permitir=()):
    """Texto de una zona RPZ: cada dominio y sus subdominios, bloqueados o dejados pasar."""
    partes = ["$ORIGIN %s.\n$TTL 60\n@ SOA localhost. root.localhost. ( 1 3600 1200 604800 60 )\n"
              "@ NS localhost.\n" % origen]
    partes += ["%s CNAME .\n*.%s CNAME .\n" % (d, d) for d in sorted(bloquear)]
    partes += ["%s CNAME rpz-passthru.\n*.%s CNAME rpz-passthru.\n" % (d, d) for d in sorted(permitir)]
    return "".join(partes)


def dns_delta(base, deseado):
    """Lo que hay que poner en la zona pequeña (que Unbound mira ANTES que la base) para que base +
    pequeña respondan como `deseado`: (bloquear, permitir)."""
    def bajo(nombre, conjunto):
        i = nombre.find(".")
        while i >= 0:
            if nombre[i + 1:] in conjunto:
                return True
            i = nombre.find(".", i + 1)
        return False
    # lo quitado se deja pasar, salvo que un dominio padre siga bloqueado
    permitir = {d for d in base - deseado if not bajo(d, deseado)}
    bloquear = deseado - base
    if permitir:
        # «*.padre passthru» taparía en la base a los hijos que siguen bloqueados: se repiten aquí
        bloquear |= {d for d in deseado if bajo(d, permitir)}
    return bloquear, permitir


def dns_zonas_escribir(rotar=False):
    """Pone al día base.zone (lo que Unbound tiene cargado como base) y delta.zone (la diferencia
    con ids.zone, lo que quiere el panel). Con `rotar`, sin base o con más de DNS_DELTA_TOPE
    diferencias, la base pasa a ser ids.zone y la diferencia queda vacía. Devuelve (rotada, huella
    de la pequeña); (False, None) si el panel aún no ha escrito ninguna zona."""
    directorio = ruta("/srv/ids/dns")
    deseado = dns_zona_nombres(directorio / "ids.zone")
    if deseado is None:
        return False, None
    base = dns_zona_nombres(directorio / "base.zone")
    bloquear, permitir = (set(), set()) if rotar or base is None else dns_delta(base, deseado)
    if base is None or len(bloquear) + len(permitir) > DNS_DELTA_TOPE:
        rotar = True
        bloquear, permitir = set(), set()
    if rotar:
        if base is not None:
            # la marca queda hasta que los contenedores cargan la base nueva (_recargar_dns)
            escribir_atomico(directorio / "rotando", "1\n", modo=0o600)
        escribir_atomico(directorio / "base.zone", dns_zona_texto(DNS_ZONA_BASE, deseado),
                         modo=0o644, uid=10500, gid=10500)
    texto = dns_zona_texto(DNS_ZONA_DELTA, bloquear, permitir)
    pequena = directorio / "delta.zone"
    try:
        anterior = pequena.read_text(encoding="utf-8")
    except (OSError, ValueError):
        anterior = None
    if anterior != texto:
        escribir_atomico(pequena, texto, modo=0o644, uid=10500, gid=10500)
    return rotar, hashlib.sha256(texto.encode("utf-8")).hexdigest()


def dns_rotacion_toca(t):
    """¿Toca la recarga nocturna de la base? Una vez por noche y solo si el panel cambió la zona."""
    hora = time.localtime(t)
    if not DNS_ROTAR_DESDE_H <= hora.tm_hour < DNS_ROTAR_HASTA_H:
        return False
    try:
        zona = ruta("/srv/ids/dns/ids.zone").stat().st_mtime
        base = ruta("/srv/ids/dns/base.zone").stat().st_mtime
    except OSError:
        return False
    inicio = time.mktime((hora.tm_year, hora.tm_mon, hora.tm_mday, DNS_ROTAR_DESDE_H, 0, 0, 0, 0, -1))
    return base < inicio and zona > base


def dns_rpz_muestra(zona, tope=65536):
    """El primer dominio de la zona RPZ (sin leerla entera: puede tener 420.000), o None si está vacía."""
    try:
        with open(zona, "rb") as f:
            cabeza = f.read(tope).decode("utf-8", "replace")
    except OSError:
        return None
    partes = cabeza.split("@ NS localhost.\n", 1)
    for linea in (partes[1] if len(partes) == 2 else "").splitlines():
        nombre, _, resto = linea.partition(" ")
        if resto.strip() == "CNAME ." and not nombre.startswith("*."):
            return nombre
    return None


def _entrar_netns(pid_proceso):
    """Mete el HILO actual en la red del proceso (setns de CLONE_NEWNET solo afecta a este hilo)."""
    fd = os.open(kruta("/proc/%d/ns/net" % pid_proceso), os.O_RDONLY)
    try:
        if hasattr(os, "setns"):
            os.setns(fd, getattr(os, "CLONE_NEWNET", 0x40000000))
        else:  # python < 3.12
            import ctypes
            libc = ctypes.CDLL(None, use_errno=True)
            if libc.setns(fd, 0x40000000) != 0:
                e = ctypes.get_errno()
                raise OSError(e, os.strerror(e))
    finally:
        os.close(fd)


def estado_dns_alguno():
    """¿Hay algún DNS encendido? Sin lanzar: un dns.json ilegible no para el tick."""
    try:
        return bool(estado_dns())
    except (ErrorOrden, OSError, ValueError):
        return False


def dns_sondear_en_netns(pid_proceso, conf, rpz, cuenta=None):
    """dns_sondear contra 127.0.0.1:53 dentro de la red del contenedor, en un hilo propio que muere al
    terminar (así el resto del orquestador nunca cambia de red). `cuenta`: ver dns_sondear."""
    salida = {}

    def trabajo():
        try:
            _entrar_netns(pid_proceso)
            salida["pruebas"] = dns_sondear(("127.0.0.1", 53), conf, rpz, cuenta=cuenta)
        except Exception as e:  # noqa: BLE001 - un punto que falla no para la ronda
            salida["error"] = "%s: %s" % (type(e).__name__, e)

    h = threading.Thread(target=trabajo, name="dns-sonda", daemon=True)
    h.start()
    h.join(timeout=DNS_SONDA_TIMEOUT_S * 8 + 5)
    if "pruebas" in salida:
        return salida["pruebas"]
    err = salida.get("error") or "la ronda no terminó a tiempo"
    return {k: _sonda("fallo", err) for k in ("udp", "tcp", "aaaa", "nxdomain", "dnssec", "dnssec_roto", "rpz")}


class Orquestador:
    def __init__(self):
        self.db = abrir_db()
        self._db_lock = threading.RLock()
        self._cola_cv = threading.Condition()
        self._secretos = {}
        self._netns = {}
        self._programados = {}
        self._espejo = {}
        self._peticiones = {}
        self._parar = threading.Event()
        self._ultimo_netns = 0.0
        self._en_curso = None
        self._ultima_poda = 0.0
        self._medicion_disco = None
        self._medicion_puntos = {}
        self._ultima_medicion = None
        self._threshold_fallido = {}     # pid -> {"ts", "mensaje"} hasta el siguiente que vaya bien
        self._sano_desde = {}            # pid en `error` -> desde cuándo (tick) tiene todo healthy
        self._reabierto = {}             # pid -> cuándo (tick) se le pidió reabrir por faltarle un log
        self._alertas_cache = None       # alertas.json en memoria (se carga al primer uso, ver _alertas)
        self._alertas_marca = None       # cuándo (t) se guardó alertas.json por última vez
        self._alertas_lock = threading.Lock()    # estado.json se arma desde varios hilos
        self._actualizando = None        # desde cuándo (t) corre ids-actualizar: la cola espera
        self._actualizando_visto = 0.0   # última vez que se preguntó a systemd por la unidad
        self._dns_ultimo = 0.0
        self._dns_hilo = None
        self._dns_stats = None
        self._dns_sondas = {}           # pid -> registro de las sondas activas (dns_sonda_actualizar)
        self._dns_sonda_ultimo = 0.0
        self._dns_sonda_hilo = None
        self._dns_lock = threading.RLock()   # o_dns, reconciliar_dns y recargar_dns: un compose dns a la vez

    # ---- base de datos -----------------------------------------------------------------------
    def q(self, sql, args=()):
        with self._db_lock:
            return self.db.execute(sql, args).fetchall()

    def q1(self, sql, args=()):
        with self._db_lock:
            return self.db.execute(sql, args).fetchone()

    def x(self, sql, args=()):
        with self._db_lock:
            return self.db.execute(sql, args)

    @contextmanager
    def tx(self):
        with self._db_lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                yield self.db
            except BaseException:
                self.db.execute("ROLLBACK")
                raise
            self.db.execute("COMMIT")

    def _base(self):
        try:
            return config().tun_base
        except ErrorOrden:
            return "100.64"

    def punto(self, pid):
        return fila_a_punto(self.q1("SELECT * FROM punto WHERE pid=?", (pid,)), self._base())

    def puntos(self):
        base = self._base()
        return [fila_a_punto(f, base) for f in self.q("SELECT * FROM punto ORDER BY n")]

    # ---- protocolo ---------------------------------------------------------------------------
    def atender(self, pet, uid=0):
        op_id = pet.get("op_id") if isinstance(pet, dict) else None

        def resp(codigo, mensaje, datos=None):
            return {"op_id": op_id, "ok": codigo in ("OK", "ACEPTADA"), "codigo": codigo,
                    "mensaje": mensaje, "datos": datos or {}}

        if not isinstance(pet, dict) or pet.get("v") != 1:
            return resp("INVALIDO", "petición inválida (v=1)")
        try:
            token = leer_token()
        except OSError:
            return resp("FALLO", "no se puede leer el token del orquestador")
        try:
            token_ok = isinstance(pet.get("token"), str) and hmac.compare_digest(
                pet["token"].encode("utf-8"), token.encode("utf-8"))
        except (UnicodeError, TypeError):       # p. ej. un surrogate suelto (A-23)
            token_ok = False
        if not token_ok:
            log("petición con token inválido (uid %s)" % uid)
            return resp("INVALIDO", "token inválido")
        if not isinstance(op_id, str) or not RE_OPID.match(op_id):
            return resp("INVALIDO", "op_id inválido")
        orden = pet.get("orden")
        quien = pet.get("quien") if isinstance(pet.get("quien"), str) else ""
        quien = re.sub(r"[^\w:.@-]", "_", quien)[:64] or "desconocido"
        if orden in ORDENES_RESERVADAS:
            return resp("INVALIDO", "no disponible en F1a")
        if orden not in ORDENES_COLA and orden not in ORDENES_LECTURA and orden not in ORDENES_INMEDIATAS:
            return resp("INVALIDO", "orden desconocida")
        try:
            params = validar_params(orden, pet.get("params"), config)
        except ErrorOrden as e:
            return resp(e.codigo, e.mensaje, e.datos)
        if orden in ORDENES_INMEDIATAS:
            return self.inmediata(op_id, orden, params, quien, resp)
        if orden == "punto.crear" and params.get("pid") and uid != 0:
            # el pid explícito es solo de la CLI root (reconstruir): desde el panel agotaría la
            # secuencia con p999 (A-22)
            return resp("INVALIDO", "pid explícito: solo desde la CLI del servidor")
        # punto.borrar sí se encola: de un pid inexistente limpia restos («no existía») y solo
        # alcanzaría a un punto posterior con el MISMO nombre (exige confirmar = nombre)
        if (orden in ORDENES_COLA and orden not in ("punto.crear", "punto.borrar") and params.get("pid")
                and self.punto(params["pid"]) is None
                and self.q1("SELECT 1 FROM op WHERE op_id=?", (op_id,)) is None):
            # una orden para un punto que no existe se rechaza al encolar: si no, se ejecutaría
            # sobre el punto que se cree después con ese pid (A-22). Un reintento de una orden ya
            # encolada (mismo op_id) sigue dando su estado.
            return resp("NO_EXISTE", "no existe %s" % params["pid"])
        if orden == "punto.threshold":
            # se rechaza ya al encolar: un punto inexistente o dándose de baja no recibe nada
            p = self.punto(params["pid"])
            if p is None:
                return resp("NO_EXISTE", "no existe %s" % params["pid"])
            if p["estado"] == "borrando":
                return resp("CONFLICTO", "%s se está dando de baja" % params["pid"])
        if orden in ORDENES_COLA:
            try:
                return self.encolar(op_id, orden, params, quien)
            except sqlite3.Error as e:
                log("encolar: %r" % e)
                return resp("FALLO", "no se pudo encolar: %s" % e)
        try:
            datos = self.leer(orden, params)
            return resp("OK", "ok", datos)
        except ErrorOrden as e:
            return resp(e.codigo, e.mensaje, e.datos)
        except Exception as e:  # noqa: BLE001 - una lectura nunca tumba el servicio
            log("fallo en %s: %r" % (orden, e))
            return resp("FALLO", str(e))

    def inmediata(self, op_id, orden, params, quien, resp):
        """Una orden de ORDENES_INMEDIATAS: se ejecuta ya y deja su línea en orq.jsonl (como las de
        la cola: quién, el sha256 de los parámetros y nunca los parámetros en claro)."""
        codigo, mensaje, datos = "OK", "ok", {}
        try:
            if orden == "vpn.desbanear":
                hecho, mensaje = desbanear_vpn(params["ip"])
                datos = {"ip": params["ip"], "desbaneada": hecho, "jaula": JAULA_VPN}
            elif orden == "dns.recargar":
                datos = self.recargar_dns()
            elif orden == "reglas.programar":
                datos = self.programar_reglas(params["activo"], params["hora"])
                mensaje = ("actualización automática de reglas a las %s" % params["hora"] if params["activo"]
                           else "actualización automática de reglas desactivada")
            elif orden == "dns.reconciliar":
                datos = self.reconciliar_dns()
                if datos["fallos"]:
                    codigo = "FALLO"
                    mensaje = "no se pudo recrear el DNS de %s" % ", ".join(
                        "%s (%s)" % kv for kv in sorted(datos["fallos"].items()))
            else:
                raise ErrorOrden("INVALIDO", "orden desconocida")
        except ErrorOrden as e:
            codigo, mensaje, datos = e.codigo, e.mensaje, e.datos
        self._diario_linea({"ts": ahora(), "op_id": op_id, "quien": quien, "orden": orden, "pid": None,
                            "params_sha256": sha256_txt(canon({"orden": orden, "params": params})),
                            "pasos": [], "codigo": codigo,
                            "mensaje": "ok" if codigo == "OK" else "%s en «%s»" % (codigo, orden)})
        return resp(codigo, mensaje, datos)

    def encolar(self, op_id, orden, params, quien):
        sha = sha256_txt(canon({"orden": orden, "params": params}))
        with self.tx() as db:
            f = db.execute("SELECT * FROM op WHERE op_id=?", (op_id,)).fetchone()
            if f is not None:
                if f["orden"] != orden or f["params_sha256"] != sha:
                    return {"op_id": op_id, "ok": False, "codigo": "CONFLICTO",
                            "mensaje": "op_id ya usado con otra orden u otros parámetros", "datos": {}}
                if f["estado"] == "terminada":
                    return {"op_id": op_id, "ok": f["codigo"] == "OK", "codigo": f["codigo"],
                            "mensaje": f["mensaje"], "datos": json.loads(f["datos"] or "{}")}
                delante = db.execute("SELECT COUNT(*) FROM op WHERE estado IN ('pendiente','en_curso') "
                                     "AND seq<?", (f["seq"],)).fetchone()[0]
                return {"op_id": op_id, "ok": True, "codigo": "ACEPTADA", "mensaje": "ya en cola",
                        "datos": {"op_id": op_id, "delante": delante}}
            delante = db.execute("SELECT COUNT(*) FROM op WHERE estado IN ('pendiente','en_curso')").fetchone()[0]
            db.execute("INSERT INTO op (op_id, orden, params_sha256, params, pid, quien, estado, creado) "
                       "VALUES (?,?,?,?,?,?,'pendiente',?)",
                       (op_id, orden, sha, canon(params), params.get("pid"), quien, ahora()))
        with self._cola_cv:
            self._cola_cv.notify_all()
        return {"op_id": op_id, "ok": True, "codigo": "ACEPTADA", "mensaje": "en cola",
                "datos": {"op_id": op_id, "delante": delante}}

    def encolar_interno(self, orden, params, quien):
        """Encola una orden del propio orquestador si no hay otra igual pendiente."""
        sha = sha256_txt(canon({"orden": orden, "params": params}))
        if self.q1("SELECT 1 FROM op WHERE estado='pendiente' AND params_sha256=?", (sha,)):
            return None
        op_id = str(uuid.uuid4())
        self.encolar(op_id, orden, params, quien)
        return op_id

    # ---- cola en serie ------------------------------------------------------------------------
    def _progreso(self, ctx):
        self.x("UPDATE op SET paso=?, pasos=?, total=?, log=? WHERE op_id=?",
               (ctx.paso_actual, json.dumps(ctx.pasos, ensure_ascii=False), ctx.total,
                json.dumps(ctx.log[-MAX_LOG_OP:], ensure_ascii=False), ctx.op_id))

    def _cola_en_pausa(self):
        """True mientras corre ids-actualizar.service (sistema.actualizar): va a reiniciar este
        servicio y el panel, y una orden empezada ahora se cortaría a medias. Las órdenes que
        lleguen esperan en la cola y las ejecuta el orquestador nuevo."""
        t0 = self._actualizando
        if t0 is None:
            return False
        t = ahora()
        if t - t0 < ACTUALIZAR_ARRANQUE_S:
            return True
        if t - t0 > ACTUALIZAR_MAX_S:
            log("ids-actualizar lleva más de %d s: la cola sigue sin esperarla" % ACTUALIZAR_MAX_S)
            self._actualizando = None
            return False
        if t - self._actualizando_visto < 5:
            return True
        self._actualizando_visto = t
        if unidad_en_marcha(ACTUALIZAR_UNIDAD):
            return True
        self._actualizando = None
        return False

    def procesar_una(self):
        """Ejecuta la siguiente orden pendiente. Devuelve False si la cola está vacía (o en pausa
        por una actualización)."""
        if self._cola_en_pausa():
            return False
        with self.tx() as db:
            f = db.execute("SELECT * FROM op WHERE estado='pendiente' ORDER BY seq LIMIT 1").fetchone()
            if f is None:
                return False
            db.execute("UPDATE op SET estado='en_curso', inicio=? WHERE op_id=?", (ahora(), f["op_id"]))
        params = json.loads(f["params"] or "{}")
        ctx = Contexto(self, f["op_id"], f["orden"])
        ctx.pid = params.get("pid")
        ctx.quien = f["quien"] or ""
        self._en_curso = {"op_id": f["op_id"], "orden": f["orden"], "pid": params.get("pid"),
                          "desde": ahora()}
        secretos = None
        try:
            datos, secretos = self.ejecutar_orden(ctx, f["orden"], params)
            codigo, mensaje = "OK", ctx.mensaje or "ok"
            if ctx.aviso:
                mensaje = "%s; %s" % (mensaje, ctx.aviso)
        except ErrorOrden as e:
            codigo, mensaje, datos = e.codigo, e.mensaje, e.datos
            if ctx.deshacer and self._deshacer(ctx) and codigo not in (
                    "INVALIDO", "CONFLICTO", "CONFLICTO_PUERTO", "NO_EXISTE"):
                codigo = "REVERTIDA"
                mensaje = "falló «%s»: %s; deshecho" % (ctx.paso_actual, e.mensaje)
        except Exception as e:  # noqa: BLE001
            log("fallo inesperado en %s: %r" % (f["orden"], e))
            codigo, mensaje, datos = "FALLO", "error interno: %s" % e, {}
            if ctx.deshacer and self._deshacer(ctx):
                codigo = "REVERTIDA"
                mensaje = "falló «%s»: %s; deshecho" % (ctx.paso_actual, e)
        finally:
            self._en_curso = None
        if secretos:
            self._secretos[f["op_id"]] = secretos
        self.x("UPDATE op SET estado='terminada', codigo=?, mensaje=?, datos=?, pasos=?, total=?, "
               "log=?, fin=?, params=NULL, pid=COALESCE(?, pid) WHERE op_id=?",
               (codigo, mensaje, json.dumps(datos or {}, ensure_ascii=False),
                json.dumps(ctx.pasos, ensure_ascii=False), ctx.total,
                json.dumps(ctx.log[-MAX_LOG_OP:], ensure_ascii=False), ahora(), ctx.pid, f["op_id"]))
        self._diario(f, ctx, codigo)
        # estado.json al momento: si no, el panel sigue viendo hasta 15 s el punto recien dado de
        # baja (o parado, o creado) como estaba antes de la orden
        try:
            self.escribir_estado()
        except Exception as e:  # noqa: BLE001 - el ciclo de supervision lo reescribe igual
            log("estado tras %s: %r" % (f["orden"], e))
        with self._cola_cv:
            self._cola_cv.notify_all()
        return True

    def _deshacer(self, ctx):
        try:
            ctx.deshacer()
            return True
        except Exception as e:  # noqa: BLE001
            log("deshacer falló: %r" % e)
            ctx.registrar("deshacer falló: %s" % e)
            return False

    def _diario(self, f, ctx, codigo):
        """orq.jsonl: una línea por orden terminada, sin secretos ni parámetros en claro."""
        linea = {"ts": ahora(), "op_id": f["op_id"], "quien": f["quien"], "orden": f["orden"],
                 "pid": ctx.pid or f["pid"], "params_sha256": f["params_sha256"],
                 "pasos": ["%s:%s" % (p["nombre"], p["estado"]) for p in ctx.pasos],
                 "codigo": codigo,
                 "mensaje": "ok" if codigo == "OK" else "%s en «%s»" % (codigo, ctx.paso_actual or "-")}
        self._diario_linea(linea)

    def _diario_linea(self, linea):
        try:
            with open(ruta("/srv/ids/estado/orq.jsonl"), "a", encoding="utf-8") as fh:
                fh.write(json.dumps(linea, ensure_ascii=False) + "\n")
        except OSError as e:
            log("no se pudo escribir orq.jsonl: %s" % e)

    def trabajador(self):
        while not self._parar.is_set():
            try:
                hubo = self.procesar_una()
            except Exception as e:  # noqa: BLE001
                log("trabajador: %r" % e)
                hubo = False
            if not hubo:
                with self._cola_cv:
                    self._cola_cv.wait(timeout=1.0)

    def ejecutar_orden(self, ctx, orden, params):
        manejadores = {
            "punto.crear": self.o_crear, "punto.borrar": self.o_borrar,
            "punto.arrancar": self.o_arrancar, "punto.parar": self.o_parar,
            "punto.reiniciar": self.o_reiniciar, "punto.ajustar": self.o_ajustar,
            "punto.vpn.regenerar": self.o_regenerar, "punto.threshold": self.o_threshold,
            "punto.reconfigurar": self.o_reconfigurar, "punto.dns-clientes": self.o_dns_clientes,
            "redes.migrar": self.o_redes_migrar,
            "reglas.actualizar": self.o_reglas,
            "sistema.reconciliar": self.o_reconciliar,
            "sistema.actualizar": self.o_actualizar,
            "sistema.dns": self.o_dns,
            "dns.reconciliar": self.o_dns_reconciliar,     # solo encolada por el propio orquestador
        }
        r = manejadores[orden](ctx, params)
        if isinstance(r, tuple):
            return r
        return r, None

    def _cerrojo_dns(self):
        """El cerrojo de los compose dns (las pruebas crean el Orquestador sin __init__)."""
        if getattr(self, "_dns_lock", None) is None:
            self._dns_lock = threading.RLock()
        return self._dns_lock

    def _comprobar_memoria_dns(self, nuevos):
        """Rechaza encender el DNS en `nuevos` (pid que aún no lo tienen) si no cabe: cuenta
        MEM_DNS_MB por punto en la memoria comprometida (como cabe/caben) y, de los que están
        arrancados, exige ese tanto libre de verdad más MARGEN_DISPONIBLE_MB."""
        if not nuevos:
            return
        todos = self.puntos()
        vivos = [(x["perfil"], x["hilos"], (estado_dns(x["pid"]) or x["pid"] in nuevos) and not es_directo(x))
                 for x in todos]
        mem = meminfo()
        comprometida = memoria_comprometida(vivos)
        arrancan = [x["pid"] for x in todos if x["pid"] in nuevos and x.get("deseado") == "activo"]
        hace_falta = len(arrancan) * MEM_DNS_MB + MARGEN_DISPONIBLE_MB if arrancan else 0
        if comprometida > mem["total"] or mem["disponible"] < hace_falta:
            raise ErrorOrden("CONFLICTO", (
                "no hay memoria para encender el DNS en %s: cada DNS reserva %d MB (zona de bloqueo grande); "
                "comprometida con él %d MB de %d MB, disponible %d MB (hacen falta %d MB). Libera memoria "
                "(apaga el DNS o baja el perfil de otro punto) o amplía la RAM del servidor")
                % (", ".join(sorted(nuevos)), MEM_DNS_MB, comprometida, mem["total"], mem["disponible"],
                   hace_falta), {"mem_total_mb": mem["total"], "mem_comprometida_mb": comprometida,
                                 "mem_disponible_mb": mem["disponible"]})

    def o_dns(self, ctx, params):
        with self._cerrojo_dns():
            return self._o_dns(ctx, params)

    def _o_dns(self, ctx, params):
        activo, pid = params["activo"], params.get("pid")
        imgs = imagenes()
        if activo and not imgs.get("dns"):
            raise ErrorOrden("FALLO", "imagenes.json no trae la imagen dns")
        puntos = [p for p in self.puntos() if not es_directo(p)]
        estado = {"v": 1, "activo": activo}
        if pid is not None:
            # un solo punto: los demás ni se tocan ni cambian de estado
            encendidos = {p["pid"] for p in puntos if estado_dns(p["pid"])}
            puntos = [p for p in puntos if p["pid"] == pid]
            if not puntos:
                raise ErrorOrden("CONFLICTO", "%s no tiene túnel (o no existe): no puede usar el DNS del IDS" % pid)
            encendidos = encendidos | {pid} if activo else encendidos - {pid}
            estado = {"v": 1, "activo": bool(encendidos), "puntos": sorted(encendidos)}
        if activo:
            viejos = [p["pid"] for p in puntos if not imagen_admite_dns(p.get("imagen_vpn") or imgs["vpn"])]
            if viejos:
                raise ErrorOrden("FALLO", "la imagen vpn de %s no trae las reglas del DNS (etiqueta ids-maat.dns): "
                                 "pásalos a la imagen nueva con «ids-orq punto reconfigurar <pid>» y vuelve a "
                                 "encenderlo" % ", ".join(viejos))
            self._comprobar_memoria_dns({p["pid"] for p in puntos if not estado_dns(p["pid"])})
        cfg = config()
        ctx.total = 3 + len(puntos)
        with ctx.paso("generar composes DNS"):
            textos = []
            for p in puntos:
                propias = dict(imgs, vpn=p.get("imagen_vpn") or imgs["vpn"],
                               suricata=p.get("imagen_suricata") or imgs["suricata"])
                path = ruta("/srv/ids/puntos/%s/compose.yml" % p["pid"])
                texto = render_compose(p, propias, cfg.version, ncpu(), raiz_host=raiz(), dns_activo=activo)
                textos.append((p, path, texto))
            anteriores = {path: path.read_text(encoding="utf-8") for _, path, _ in textos}
        tocados = []
        try:
            with ctx.paso("preparar zona DNS"):
                directorio = asegurar_dir(ruta("/srv/ids/dns"), 0o755, 10500, 10500)
                zona = directorio / "ids.zone"
                if not zona.exists():
                    escribir_atomico(zona, "$ORIGIN rpz-ids.local.\n$TTL 60\n@ SOA localhost. root.localhost. ( 1 3600 1200 604800 60 )\n@ NS localhost.\n", modo=0o644, uid=10500, gid=10500)
                asegurar_dir(ruta("/srv/ids/estado"), 0o700)
                dns_zonas_escribir()
            for p, path, texto in textos:
                with ctx.paso("aplicar DNS en %s" % p["pid"]):
                    tocados.append((p, path))
                    escribir_atomico(path, texto, modo=0o600)
                    if p["deseado"] == "activo":
                        ejecutar_ok(compose_args(p["pid"], "up", "-d", "--pull", "never", "--remove-orphans"), timeout=600)
            with ctx.paso("guardar estado DNS"):
                escribir_atomico(ruta("/srv/ids/estado/dns.json"), canon(estado) + "\n", modo=0o600)
        except Exception:
            for p, path in tocados:
                try:
                    escribir_atomico(path, anteriores[path], modo=0o600)
                except OSError as e:
                    ctx.registrar("vuelta atrás: no se pudo restaurar %s: %s" % (p["pid"], e))
            for p, path in tocados:
                if p["deseado"] == "activo":
                    try:
                        ejecutar_ok(compose_args(p["pid"], "up", "-d", "--pull", "never", "--remove-orphans"), timeout=600)
                    except (ErrorOrden, OSError) as e:
                        ctx.registrar("vuelta atrás: falló el arranque de %s: %s" % (p["pid"], e))
            raise
        return dict({"activo": activo}, **({"pid": pid} if pid is not None else {}))

    def _recrear_dns(self, p, imgs, cfg):
        """Re-renderiza el compose de un punto con su DNS encendido y recrea SOLO el contenedor dns
        (`--no-deps`: vpn y suricata no se tocan). El nuevo carga la zona al arrancar."""
        propias = dict(imgs, vpn=p.get("imagen_vpn") or imgs["vpn"],
                       suricata=p.get("imagen_suricata") or imgs["suricata"])
        texto = render_compose(p, propias, cfg.version, ncpu(), raiz_host=raiz(), dns_activo=True)
        escribir_atomico(ruta("/srv/ids/puntos/%s/compose.yml" % p["pid"]), texto, modo=0o600)
        ejecutar_ok(compose_args(p["pid"], "up", "-d", "--pull", "never", "--no-deps", "--force-recreate", "dns"),
                    timeout=300)

    def _dns_a_reconciliar(self, p):
        """¿Debe tener este punto su contenedor dns? DNS encendido, deseado activo, con túnel, ni
        creándose ni dándose de baja, y sin una orden suya en curso (la cola es de quien la lleva)."""
        return (not es_directo(p) and p.get("deseado") == "activo"
                and p.get("estado") not in ("creando", "borrando")
                and (getattr(self, "_en_curso", None) or {}).get("pid") != p["pid"]
                and estado_dns(p["pid"]))

    def reconciliar_dns(self, registrar=None):
        """Tras «Actualizar» (imagen dns nueva o límite de memoria nuevo) los contenedores dns ya
        creados siguen con su compose viejo: con 128m, Unbound muere por OOM al recargar la zona
        grande y los puntos se quedan sin DNS. Para cada punto que debe tenerlo, compara el
        contenedor (imagen y HostConfig.Memory) con lo que daría render_compose y, si difiere, lo
        recrea (solo el dns, en paralelo). Devuelve {recreados, al_dia, fallos}."""
        registrar = registrar or log
        with self._cerrojo_dns():
            puntos = [p for p in self.puntos() if self._dns_a_reconciliar(p)]
            if not puntos:
                return {"recreados": [], "al_dia": [], "fallos": {}}
            imgs = imagenes()
            if not imgs.get("dns"):
                raise ErrorOrden("FALLO", "imagenes.json no trae la imagen dns")
            cfg = config()
            dns_zonas_escribir()           # el contenedor nuevo necesita base.zone y delta.zone
            info = docker_inspect(["ids-%s-dns" % p["pid"] for p in puntos])
            recreados, al_dia, fallos = [], [], {}

            def recrear(p, motivo):
                try:
                    self._recrear_dns(p, imgs, cfg)
                    recreados.append(p["pid"])
                    registrar("%s: DNS recreado (%s)" % (p["pid"], motivo))
                except Exception as e:  # noqa: BLE001 - un punto no para a los demás
                    fallos[p["pid"]] = str(getattr(e, "mensaje", e))[:200]
                    registrar("%s: no se pudo recrear el DNS (%s): %s" % (p["pid"], motivo, fallos[p["pid"]]))

            hilos = []
            for p in puntos:
                motivo = dns_desfase(info.get("ids-%s-dns" % p["pid"]), imgs["dns"])
                if not motivo:
                    al_dia.append(p["pid"])
                    continue
                hilos.append(threading.Thread(target=recrear, args=(p, motivo), daemon=True))
            for h in hilos:
                h.start()
            for h in hilos:
                h.join(330)
            return {"recreados": sorted(recreados), "al_dia": sorted(al_dia), "fallos": dict(sorted(fallos.items()))}

    def o_dns_reconciliar(self, ctx, prm):
        """dns.reconciliar encolada por el propio orquestador al arrancar (en la cola, para no
        pisarse con un alta o un reconfigurar; sin bloquear el arranque)."""
        ctx.total = 1
        with ctx.paso("reconciliar DNS"):
            datos = self.reconciliar_dns(registrar=ctx.registrar)
        if datos["fallos"]:
            raise ErrorOrden("FALLO", "no se pudo recrear el DNS de %s" % ", ".join(sorted(datos["fallos"])), datos)
        ctx.mensaje = "DNS recreado en %d punto(s), %d al día" % (len(datos["recreados"]), len(datos["al_dia"]))
        return datos

    def _dns_memoria(self):
        """(huella de la pequeña cargada por punto, puntos que se quedaron con la base vieja)."""
        if getattr(self, "_dns_cargado", None) is None:
            self._dns_cargado, self._dns_base_vieja = {}, set()
        return self._dns_cargado, self._dns_base_vieja

    def recargar_dns(self):
        """dns.recargar (el panel, tras regenerar la zona). Solo recarga la zona pequeña (al
        instante); la base, de noche o si la diferencia pasa de DNS_DELTA_TOPE. Un contenedor dns viejo (menos de
        MEM_DNS_LIMITE_MB o con otra imagen) NO se recarga: moriría por OOM con la zona grande y
        Docker lo relanzaría en bucle. Se recrea como en reconciliar_dns y carga la zona al arrancar."""
        cerrojo = self._cerrojo_dns()
        if not cerrojo.acquire(timeout=DNS_RECARGA_TIMEOUT_S):
            raise ErrorOrden("CONFLICTO", "se está aplicando un cambio en el DNS de los puntos; reintenta en un momento")
        try:
            return self._recargar_dns()
        finally:
            cerrojo.release()

    def _rotar_dns_en_hilo(self):
        """Recarga de la base: la nocturna o la que quedó a medias antes de un reinicio."""
        try:
            with self._cerrojo_dns():
                r = self._recargar_dns(rotar=True)
            log("DNS: zona base recargada: %s" % (r["puntos"] or "sin contenedores"))
        except Exception as e:  # noqa: BLE001 - nunca para la supervisión
            log("DNS: no se pudo recargar la zona base: %r" % e)

    def _recargar_dns(self, rotar=False):
        cargado, base_vieja = self._dns_memoria()
        rotada, huella = dns_zonas_escribir(rotar)
        if rotada:
            cargado.clear()
        puntos = [p for p in self.puntos() if not es_directo(p)]
        nombres = ["ids-%s-dns" % p["pid"] for p in puntos]
        info = docker_inspect(nombres)
        resultados = {}
        previo = {}                    # imagenes() y config(), una vez y solo si hay que recrear

        def recargar(p, nombre):
            pid = p["pid"]
            con_base = rotada or pid in base_vieja
            if not con_base and huella and cargado.get(pid) == huella:
                resultados[pid] = "ok"                     # ya tiene esto mismo: no se recarga
                return
            # la base primero: la pequeña de antes sigue siendo válida mientras carga
            zonas = [(DNS_ZONA_BASE, DNS_BASE_TIMEOUT_S)] if con_base else []
            for zona, plazo in zonas + [(DNS_ZONA_DELTA, DNS_RECARGA_TIMEOUT_S)]:
                r = ejecutar(["docker", "exec", nombre, "unbound-control", "auth_zone_reload", zona],
                             timeout=plazo)
                if r.rc != 0:
                    error = (r.err.strip() or r.out.strip() or "falló la recarga")[:200]
                    cargado.pop(pid, None)
                    if not con_base:
                        resultados[pid] = error
                        return
                    base_vieja.add(pid)
                    if "imgs" not in previo:
                        try:
                            previo["imgs"], previo["cfg"] = imagenes(), config()
                        except ErrorOrden:
                            resultados[pid] = error
                            return
                    recrear(p, "falló la recarga de la base: %s" % error)    # el nuevo carga del disco
                    return
            cargado[pid] = huella
            base_vieja.discard(pid)
            resultados[pid] = "ok"

        def recrear(p, motivo):
            try:
                self._recrear_dns(p, previo["imgs"], previo["cfg"])
                resultados[p["pid"]] = "recreado"
                base_vieja.discard(p["pid"])
                cargado[p["pid"]] = huella
                log("%s: DNS recreado en vez de recargado (%s)" % (p["pid"], motivo))
            except Exception as e:  # noqa: BLE001
                resultados[p["pid"]] = ("no se pudo recrear (%s): %s" % (motivo, getattr(e, "mensaje", e)))[:200]
                log("%s: %s" % (p["pid"], resultados[p["pid"]]))

        hilos, lanzados = [], []
        for p, nombre in zip(puntos, nombres):
            i = info.get(nombre)
            if not i:
                continue
            if self._dns_a_reconciliar(p):
                if "imgs" not in previo:
                    try:
                        previo["imgs"], previo["cfg"] = imagenes(), config()
                    except ErrorOrden as e:
                        previo["imgs"], previo["error"] = {}, e.mensaje
                motivo = dns_desfase(i, previo["imgs"].get("dns"))
                if motivo:
                    if previo.get("error") or not previo["imgs"].get("dns"):
                        resultados[p["pid"]] = ("contenedor viejo (%s) y no se puede recrear: %s"
                                                % (motivo, previo.get("error") or "imagenes.json sin dns"))[:200]
                        continue
                    hilos.append(threading.Thread(target=recrear, args=(p, motivo), daemon=True))
                    lanzados.append(p["pid"])
                    continue
            if i.get("estado") == "running":
                hilos.append(threading.Thread(target=recargar, args=(p, nombre), daemon=True))
                lanzados.append(p["pid"])
        for h in hilos:
            h.start()
        plazo = DNS_RECARGA_TIMEOUT_S + 5 + (DNS_BASE_TIMEOUT_S if rotada or base_vieja else 0)
        for h in hilos:
            h.join(plazo)
        for pid in lanzados:
            resultados.setdefault(pid, "sin terminar tras %d s" % plazo)
            if resultados[pid].startswith("sin terminar") and rotada:
                base_vieja.add(pid)
        if rotada and not base_vieja:
            try:
                ruta("/srv/ids/dns/rotando").unlink()
            except OSError:
                pass
        resultados = {pid: resultados[pid] for pid in sorted(resultados)}
        return {"ok": all(x in ("ok", "recreado") for x in resultados.values()), "puntos": resultados}

    # ---- lecturas -----------------------------------------------------------------------------
    def leer(self, orden, params):
        if orden == "op.estado":
            return self.op_estado(params["op_id"])
        if orden == "punto.estado":
            est = self.construir_estado(con_puntos=True)
            if params["pid"] == "*":
                return {"puntos": est["puntos"]}
            if params["pid"] not in est["puntos"]:
                raise ErrorOrden("NO_EXISTE", "no existe %s" % params["pid"])
            return est["puntos"][params["pid"]]
        if orden == "sistema.estado":
            est = self.construir_estado(con_puntos=False)
            est.pop("puntos", None)
            con_dns = [p["pid"] for p in self.puntos() if not es_directo(p) and estado_dns(p["pid"])]
            est["dns"] = {"activo": estado_dns(), "puntos": con_dns}
            return est
        if orden == "sistema.capacidad":
            return self.capacidad()
        if orden == "reglas.estado":
            return self.estado_reglas()
        p = None
        if params.get("pid"):
            p = self.punto(params["pid"])
            if p is None:
                raise ErrorOrden("NO_EXISTE", "no existe %s" % params["pid"])
        if orden == "punto.comandos":
            # con la clave puesta si el orquestador la tiene y es la vigente; `clave` aparte para la
            # orden «cambiar la clave» del panel. Es una lectura: no queda en orq.db ni en orq.jsonl
            clave = self.clave_vpn_vigente(p)
            d = {"comandos": self.comandos(p, config().nombre_dns, clave), "clave_id": huella_clave_vpn(p["pid"])}
            if clave:
                d["clave"] = clave
            return d
        if orden == "punto.logs":
            return self.logs(p, params["parte"], params["lineas"])
        if orden == "punto.api.huella":
            return {"sha256": huella_api(p["pid"])}
        if orden == "punto.medir":
            return self.medir(p)
        if orden == "logs.reabrir":
            objetivo = [p] if p else [x for x in self.puntos() if x["estado"] in ("activo", "error")]
            out = {}
            for x in objetivo:
                try:
                    suricata_comando(x["pid"], "reopen-log-files")
                    out[x["pid"]] = "OK"
                except Exception as e:  # noqa: BLE001
                    out[x["pid"]] = "fallo: %s" % e
            return {"puntos": out}
        raise ErrorOrden("INVALIDO", "orden desconocida")

    def op_estado(self, op_id):
        f = self.q1("SELECT * FROM op WHERE op_id=?", (op_id,))
        if f is None:
            raise ErrorOrden("NO_EXISTE", "op desconocida")
        pasos = json.loads(f["pasos"] or "[]")
        total = f["total"]
        out = {"estado": f["estado"], "orden": f["orden"], "paso": f["paso"],
               "avance": "%d/%s" % (len(pasos), total if total else "?"), "pasos": pasos,
               "log_tail": json.loads(f["log"] or "[]")}
        if f["estado"] == "pendiente":
            out["delante"] = self.q1("SELECT COUNT(*) FROM op WHERE estado IN ('pendiente','en_curso') "
                                     "AND seq<?", (f["seq"],))[0]
        if f["estado"] == "terminada":
            out["codigo"] = f["codigo"]
            out["mensaje"] = f["mensaje"]
            datos = json.loads(f["datos"] or "{}")
            secreto = self._secretos.pop(op_id, None)
            if secreto:
                datos = dict(datos, **secreto)
            out["resultado"] = datos
        return out

    def logs(self, p, parte, lineas):
        nombre = nombres_contenedores(p["pid"])[parte]
        r = ejecutar(["docker", "logs", "--tail", str(lineas), nombre], timeout=60)
        filtro = re.compile(r"password|key", re.I)
        todas = (r.out + r.err).splitlines()
        return {"lineas": [x for x in todas if not filtro.search(x)][-lineas:]}

    def medir(self, p):
        nombres = nombres_contenedores(p["pid"])
        info = docker_inspect(list(nombres.values()))
        sur = info.get(nombres["suricata"]) or {}
        actual = pico = None
        cid = sur.get("id")
        if cid:
            for base in ("/sys/fs/cgroup/system.slice/docker-%s.scope" % cid,
                         "/sys/fs/cgroup/docker/%s" % cid):
                d = kruta(base)
                if (d / "memory.current").exists():
                    actual = int((d / "memory.current").read_text().strip()) // (1024 * 1024)
                    if (d / "memory.peak").exists():
                        pico = int((d / "memory.peak").read_text().strip()) // (1024 * 1024)
                    break
        t = ahora()
        st = leer_stats_punto(ruta("/srv/ids/datos/%s" % p["pid"]), t)
        return {"memoria_actual_mb": actual, "memoria_pico_mb": pico,
                "kernel_packets": st["kernel_packets"], "kernel_drops": st["kernel_drops"],
                "reglas_cargadas": st["reglas_cargadas"],
                "tzsp": leer_tzsp(ruta("/srv/ids/run/%s/tzsp.json" % p["pid"]), t)}

    def capacidad(self):
        mem = meminfo()
        dns = estado_dns("")            # «caben» cuenta puntos nuevos
        vivos = [(p["perfil"], p["hilos"], estado_dns(p["pid"]) and not es_directo(p)) for p in self.puntos()]
        return {"mem_total_mb": mem["total"], "mem_comprometida_mb": memoria_comprometida(vivos),
                "mem_disponible_mb": mem["disponible"], "caben": caben(vivos, mem, dns, disposicion(config().pool)["n_max"])}

    # ---- estado.json --------------------------------------------------------------------------
    def _redes_espejo(self, p):
        """redes_espejo del punto para estado.json; sin configuracion legible, sus prefijos (nunca
        tumba estado.json)."""
        try:
            return redes_espejo(p["redes"], config())
        except (ErrorOrden, OSError, ValueError):
            return list(p["redes"])

    def construir_estado(self, con_puntos=True):
        t = ahora()
        try:
            imgs = imagenes()
        except (ErrorOrden, OSError, ValueError):
            imgs = {"dev": False, "version": ""}
        try:
            cfg = config()
            version, base = cfg.version, cfg.tun_base
        except (ErrorOrden, OSError):
            cfg, version, base = None, "", None
        pend = self.q1("SELECT COUNT(*) FROM op WHERE estado='pendiente'")[0]
        en_curso = None
        f = self.q1("SELECT op_id, orden, pid, paso, inicio FROM op WHERE estado='en_curso' LIMIT 1")
        if f is not None:
            en_curso = {"op_id": f["op_id"], "orden": f["orden"], "pid": f["pid"],
                        "paso": f["paso"], "desde": f["inicio"]}
        try:
            cap = self.capacidad()
        except OSError:
            cap = {"mem_total_mb": None, "mem_comprometida_mb": None, "mem_disponible_mb": None,
                   "caben": {}}
        libre = disco_libre_pct()
        est = {"v": 1, "ts": t, "orq_version": ORQ_VERSION, "version": version,
               "dev": bool(imgs.get("dev")), "commit": imgs.get("commit") or "",
               "canal": cfg.canal if cfg else CANALES[0], "tun_base": base,
               "cola": {"en_curso": en_curso, "pendientes": pend}, "capacidad": cap,
               "reglas": leer_reglas(), "disco": dict(self._medicion_disco or {"total": None, "usado": None, "libre": None},
                                                   srv_ids_libre_pct=libre), "puntos": {}}
        if not con_puntos:
            return est
        puntos = self.puntos()
        nombres = []
        for p in puntos:
            nombres += list(nombres_contenedores(p["pid"]).values())
        info = docker_inspect(nombres)
        for p in puntos:
            est["puntos"][p["pid"]] = self._estado_punto(p, info, t, libre)
        self._alertas_podar({p["pid"] for p in puntos}, t)     # alertas.json sin puntos dados de baja
        return est

    def _reinicios_1h(self, pid, parte, t):
        return self.q1("SELECT COUNT(*) FROM reinicio WHERE pid=? AND parte=? AND ts>?",
                       (pid, parte, t - 3600))[0]

    def _estado_punto(self, p, info, t, libre):
        pid = p["pid"]
        cont = {}
        for parte, nombre in nombres_contenedores(pid).items():
            i = info.get(nombre)
            cont[parte] = {"estado": i["estado"] if i else "ausente",
                           "salud": i["salud"] if i else "none",
                           "inicio": i["inicio"] if i else None,
                           "reinicios_1h": self._reinicios_1h(pid, parte, t),
                           "imagen": i["imagen"] if i else None}
        ns = self._netns.get(pid) or {"coherente": None, "vpn": None, "suricata": None}
        tz = leer_tzsp(ruta("/srv/ids/run/%s/tzsp.json" % pid), t)
        su = leer_stats_punto(ruta("/srv/ids/datos/%s" % pid), t)
        avisos = self._avisos_espejo(p, tz, su, t)
        if ns.get("coherente") is False:
            avisos.append("NETNS-DISTINTO")
        if any(c["reinicios_1h"] >= MAX_REINICIOS_HORA for c in cont.values()):
            avisos.append("REINICIOS")
        if libre is not None and libre < DISCO_MIN_LIBRE_PCT:
            avisos.append("DISCO")
        retencion = self.retencion_punto(pid, t)
        if retencion["anticipado"]:
            avisos.append("RETENCION-REDUCIDA")
        if pid in self._threshold_fallido:
            avisos.append("THRESHOLD-FALLIDO")
        if ((getattr(self, "_dns_stats", None) or {}).get(pid, {}).get("ataque") or {}).get("activo"):
            avisos.append("DNS-ATAQUE")
        # alertas_24h solo con un stats del Suricata vivo: tras un reinicio, stats.json guarda el
        # último del anterior hasta el primero del nuevo (minutos, mientras carga reglas) y contarlo
        # como «instancia nueva» sumaría otra vez todo lo de la vieja
        inicio = (cont.get("suricata") or {}).get("inicio")
        cum = su.get("alertas")
        if inicio is not None and (su.get("stats_edad_s") is None or t - su["stats_edad_s"] < inicio):
            cum = None
        # un punto directo: el MikroTik manda el espejo a la IP del host (sensor) y al puerto UDP
        # del punto, y es él mismo (mk) en su IP de la LAN; no hay cliente VPN
        directo = es_directo(p)
        if directo:
            sensor, mk, tzsp_puerto, vpn_cliente = ip_host_hacia(p["mk_ip"], t), p["mk_ip"], p["puerto"], None
        else:
            sensor, mk, tzsp_puerto = p["sensor"], p["mk"], TZSP_PUERTO
            vpn_cliente = leer_status_openvpn(ruta("/srv/ids/run/%s/openvpn-status.log" % pid))
        return {
            "nombre": p["nombre"], "n": p["n"], "puerto": p["puerto"], "tun_net": p["tun_net"],
            "perfil": p["perfil"], "hilos": p["hilos"], "ros_version": p["ros_version"],
            "compat_v6": p["compat_v6"], "deseado": p["deseado"], "estado": p["estado"],
            # por qué está en `error` y desde cuándo (null en cualquier otro estado)
            "paso_error": p.get("paso_error") if p["estado"] == "error" else None,
            "error_desde": p.get("error_desde") if p["estado"] == "error" else None,
            # lo que necesita el panel para hablar con el MikroTik y montar su espejo
            # redes = prefijos ADICIONALES del punto; redes_espejo = lo que va al MikroTik (siempre lo
            # privado y el CGNAT sin lo reservado, mas los adicionales)
            "redes": list(p["redes"]), "redes_espejo": self._redes_espejo(p),
            "api_puerto": p["api_puerto"], "sensor": sensor,
            # el origen fijo de la VPN (null = cualquiera): la ficha lo muestra o lo recomienda (C6)
            "origen_ip": p.get("origen_ip") or None,
            "modo": p["modo"], "mk_ip": p.get("mk_ip"),
            "mk": mk, "tzsp_puerto": tzsp_puerto,
            "contenedores": cont, "netns": ns,
            "vpn_cliente": vpn_cliente,
            "tzsp": tz, "suricata": su, "avisos": avisos,
            # CONTRATO-F2 §9: desde qué fecha hay eventos y si hubo borrado antes de tiempo
            "retencion": retencion,
            # §5.10: alertas de las últimas 24 h con el contador de Suricata (no la cola del eve)
            "alertas_24h": self._alertas_24h(pid, cum, inicio, t),
        }

    def _avisos_espejo(self, p, tz, su, t):
        """SIN-ESPEJO: activo y sin subir tzsp.tx en 10 min. ESPEJO-NO-LLEGA: tzsp.tx sube en los
        últimos 2 min y capture.kernel_packets lleva 2 min sin subir."""
        avisos = []
        if tz["tx"] is None:
            return avisos
        kp = su["kernel_packets"]
        st = self._espejo.get(p["pid"])
        if st is None or tz["tx"] < st["tx"]:          # primera vez o tzsp-decap reiniciado
            st = {"tx": tz["tx"], "kp": kp, "desde": t, "ultimo_tx": None, "tx_sin_kp": None}
        else:
            if kp is not None and (st["kp"] is None or kp > st["kp"]):
                st["tx_sin_kp"] = None                   # Suricata ve paquetes: todo bien
            elif tz["tx"] > st["tx"] and st["tx_sin_kp"] is None:
                st["tx_sin_kp"] = t                      # entra espejo y kernel_packets no sube
            if tz["tx"] > st["tx"]:
                st["ultimo_tx"] = t
            st["tx"], st["kp"] = tz["tx"], kp
        self._espejo[p["pid"]] = st
        if p["deseado"] != "activo":
            return avisos
        if t - (st["ultimo_tx"] or st["desde"]) >= 600:
            avisos.append("SIN-ESPEJO")
        elif (st["tx_sin_kp"] is not None and t - st["tx_sin_kp"] >= 120
              and t - st["ultimo_tx"] < 120):
            avisos.append("ESPEJO-NO-LLEGA")
        return avisos

    def escribir_estado(self):
        est = self.construir_estado(con_puntos=True)
        d = asegurar_dir(ruta("/srv/ids/run"), 0o750, 0, GID_PANEL)
        escribir_atomico(d / "estado.json", json.dumps(est, ensure_ascii=False, indent=1) + "\n",
                         modo=0o640, uid=0, gid=GID_PANEL)
        return est

    # ---- alertas de 24 h (estado.json §5.10) --------------------------------------------------
    def _alertas(self):
        """{pid: {"inicio", "ult", "ts", "desde", "cubos": {"<epoch>": n}}} de
        /srv/ids/estado/alertas.json. Ausente o ilegible = vacío; una entrada con otra forma se
        descarta (ese punto vuelve a empezar como en su primera muestra)."""
        if self._alertas_cache is None:
            try:
                d = json.loads(ruta("/srv/ids/estado/alertas.json").read_text(encoding="utf-8"))
            except (OSError, ValueError):
                d = {}
            self._alertas_cache = {}
            for pid, e in (d.items() if isinstance(d, dict) else ()):
                e = _alertas_entrada(e)
                if e is not None and RE_PID.match(pid):
                    self._alertas_cache[pid] = e
        return self._alertas_cache

    def _alertas_guardar(self, t):
        """alertas.json al disco (0600). Un fallo de E/S se registra y no sale de aquí: estado.json
        se escribe igual y se reintenta a los ALERTAS_GUARDAR_S."""
        self._alertas_marca = t
        try:
            asegurar_dir(ruta("/srv/ids/estado"), 0o700)
            escribir_atomico(ruta("/srv/ids/estado/alertas.json"),
                             json.dumps(self._alertas(), sort_keys=True, separators=(",", ":")) + "\n",
                             modo=0o600)
        except OSError as e:
            log("no se pudo guardar alertas.json: %s" % e)

    def _alertas_24h(self, pid, cum, inicio, t):
        """Alertas de las últimas 24 h del punto para estado.json: {"n", "desde", "completo"}.

        Salen del contador acumulado del Suricata vivo (`cum` = stats.detect.alert, que vuelve a 0
        al reiniciarlo; `inicio` = epoch de arranque del contenedor suricata, o None): lo que sube
        entre dos muestras va al cubo de 5 min de la muestra y `n` suma los cubos con clave dentro
        de las últimas 24 h. La ventana es aproximada a 5 min: el cubo del borde entra o sale
        entero y, en la primera muestra, lo acumulado se reparte a partes iguales desde `inicio`.
        `desde` = desde cuándo se cuenta; `completo` = ya cubre las 24 h enteras (si no, `n` es
        «al menos»).

        - Primera muestra: si el Suricata arrancó hace menos de 24 h, todo `cum` es de la ventana
          y se reparte entre sus cubos (`desde` = `inicio`); si no, o sin `inicio`, solo se fija
          la base (`desde` = `t`, n = 0).
        - Reinicio (`inicio` distinto, o `cum` menor sin un `inicio` con que comparar): delta =
          `cum`, lo de la instancia nueva. Con el mismo `inicio` el contador no baja: una muestra
          menor, o anterior a la última (`t` < `ts`), es una lectura atrasada de otro hilo y se
          ignora. `inicio` None (docker inspect no lo dio) no cuenta como cambio.
        - Más de 24 h sin muestras (orquestador parado): no se sabe cuándo fue lo que subió; se
          descarta, se vacían los cubos y `desde` = `t`.
        - Sin stats (`cum` None): no se toca nada y se da lo que haya.

        Estado por pid en /srv/ids/estado/alertas.json, guardado como mucho cada
        ALERTAS_GUARDAR_S (lo que se pierda entre dos guardados lo recupera el siguiente delta)."""
        t = int(t)
        with self._alertas_lock:
            todos = self._alertas()
            e = todos.get(pid)
            if cum is None:
                return _alertas_resumen(e, t)
            if e is None:
                e = {"inicio": inicio, "ult": cum, "ts": t, "desde": t, "cubos": {}}
                if inicio is not None and 0 <= t - inicio < ALERTAS_VENTANA_S:
                    e["desde"], e["cubos"] = inicio, _repartir_alertas(cum, inicio, t)
                todos[pid] = e
            else:
                conocido = inicio is not None and e["inicio"] is not None
                if t < e["ts"] or (conocido and inicio == e["inicio"] and cum < e["ult"]):
                    return _alertas_resumen(e, t)              # lectura atrasada: no cuenta
                if (conocido and inicio != e["inicio"]) or cum < e["ult"]:
                    delta = cum                                # Suricata reiniciado
                else:
                    delta = cum - e["ult"]
                if t - e["ts"] > ALERTAS_VENTANA_S:
                    e["cubos"], e["desde"] = {}, t             # más de un día sin muestras
                elif delta:
                    cubo = str(t // ALERTAS_CUBO_S * ALERTAS_CUBO_S)
                    e["cubos"][cubo] = e["cubos"].get(cubo, 0) + delta
                e["ult"], e["ts"] = cum, t
                if inicio is not None:
                    e["inicio"] = inicio
            limite = t - ALERTAS_VENTANA_S - ALERTAS_CUBO_S
            for k in [k for k in e["cubos"] if int(k) < limite]:
                del e["cubos"][k]
            if self._alertas_marca is None or not 0 <= t - self._alertas_marca < ALERTAS_GUARDAR_S:
                self._alertas_guardar(t)
            return _alertas_resumen(e, t)

    def _alertas_podar(self, vigentes, t):
        """Quita de alertas.json los puntos que ya no existen (baja) y lo guarda si cambió."""
        with self._alertas_lock:
            todos = self._alertas()
            fuera = [pid for pid in todos if pid not in vigentes]
            for pid in fuera:
                del todos[pid]
            if fuera:
                self._alertas_guardar(t)

    # ---- retención de eventos (CONTRATO-F2 §9) ------------------------------------------------
    def _retencion(self):
        """{pid: {"ultimo_anticipado": ts, "cota": ts}} en /srv/ids/estado/retencion.json."""
        if getattr(self, "_ret_cache", None) is None:
            try:
                d = json.loads(ruta("/srv/ids/estado/retencion.json").read_text(encoding="utf-8"))
                self._ret_cache = d if isinstance(d, dict) else {}
            except (OSError, ValueError):
                self._ret_cache = {}
        return self._ret_cache

    def _retencion_guardar(self):
        asegurar_dir(ruta("/srv/ids/estado"), 0o700)
        escribir_atomico(ruta("/srv/ids/estado/retencion.json"),
                         json.dumps(self._retencion(), ensure_ascii=False, sort_keys=True) + "\n", modo=0o600)

    def retencion_punto(self, pid, t):
        """Retención efectiva publicada en estado.json: fecha del dato más viejo que queda y si
        hubo borrado anticipado por disco en los últimos RETENCION_DIAS (mientras tanto no se
        puede prometer el objetivo)."""
        desde = datos_mas_viejos(pid)
        objetivo = dias_retencion(self.punto(pid))
        ult = (self._retencion().get(pid) or {}).get("ultimo_anticipado")
        anticipado = bool(ult and t - ult < objetivo * 86400)
        return {"objetivo_dias": objetivo, "desde": desde,
                "dias": round(max(0, t - desde) / 86400.0, 1) if desde else None,
                "anticipado": anticipado,
                "ultimo_anticipado": ult if anticipado else None,
                **self._medicion_puntos.get(pid, {"bytes": None, "medido": None})}

    def medir_disco(self, t):
        if self._ultima_medicion is not None and t - self._ultima_medicion < 600:
            return
        self._ultima_medicion = t
        try:
            uso = shutil.disk_usage(ruta("/srv/ids"))
            self._medicion_disco = {"srv_ids_libre_pct": round(100.0 * uso.free / uso.total, 1) if uso.total else None,
                                    "total": uso.total, "usado": uso.used, "libre": uso.free}
        except Exception as e:  # noqa: BLE001
            log("medición de disco: %r" % e)
            self._medicion_disco = None
        try:
            self._medir_puntos(t)
        except Exception as e:  # noqa: BLE001 - la medición nunca tumba el tick
            log("medición de los puntos: %r" % e)

    def _medir_puntos(self, t):
        medidas = {}
        for p in self.puntos():
            pid = p["pid"]
            pendientes = [ruta("/srv/ids/datos/%s" % pid)]
            total = 0
            try:
                while pendientes:
                    directorio = pendientes.pop()
                    try:
                        entradas = os.scandir(directorio)
                    except FileNotFoundError:
                        continue
                    with entradas:
                        for entrada in entradas:
                            try:
                                if entrada.is_dir(follow_symlinks=False):
                                    pendientes.append(entrada.path)
                                elif entrada.is_file(follow_symlinks=False):
                                    total += entrada.stat(follow_symlinks=False).st_size
                            except FileNotFoundError:
                                continue
                medidas[pid] = {"bytes": total, "medido": int(t)}
            except Exception as e:  # noqa: BLE001 - un punto ilegible no deja sin medir al resto
                log("medición de %s: %s" % (pid, e))
                medidas[pid] = {"bytes": None, "medido": None}
        self._medicion_puntos = medidas

    def _pids_datos(self):
        d = ruta("/srv/ids/datos")
        try:
            return sorted(x.name for x in d.iterdir() if x.is_dir() and RE_PID.match(x.name))
        except OSError:
            return []

    def podar_por_fecha(self, t):
        """Borra los rotados cuyo último evento posible tiene más de los días de retención del punto
        (dias_retencion: los suyos o RETENCION_DIAS); los dns.json, más de RETENCION_DNS_DIAS (o de
        los del punto, si son menos)."""
        dias = {p["pid"]: dias_retencion(p) for p in self.puntos()}
        total = 0
        for pid in self._pids_datos():
            d = dias.get(pid, RETENCION_DIAS)
            limite = int(t) - d * 86400
            limite_dns = int(t) - min(d, RETENCION_DNS_DIAS) * 86400
            borrados = 0
            for cota, f in rotados(pid):
                if cota >= (limite_dns if f.name.startswith("dns.json") else limite):
                    continue
                try:
                    f.unlink()
                    borrados += 1
                except OSError as e:
                    log("poda por fecha: %s: %s" % (f, e))
            if borrados:
                total += borrados
                self._diario_linea({"ts": int(t), "evento": "poda.fecha", "pid": pid,
                                    "ficheros": borrados, "limite": limite})
        return total

    def podar_por_disco(self, t, libre_fn=None):
        """Con /srv/ids por debajo de DISCO_MIN_LIBRE_PCT, borra los rotados más viejos (de
        cualquier punto) hasta recuperar el umbral. Cada borrado anticipado queda en orq.jsonl y
        marca el punto (retención efectiva menor que el objetivo). Nunca toca los vivos."""
        libre_fn = libre_fn or disco_libre_pct
        libre = libre_fn()
        if libre is None or libre >= DISCO_MIN_LIBRE_PCT:
            return []
        candidatos = sorted((cota, pid, f) for pid in self._pids_datos() for cota, f in rotados(pid))
        borrados = []
        for cota, pid, f in candidatos:
            if libre is not None and libre >= DISCO_MIN_LIBRE_PCT:
                break
            try:
                f.unlink()
            except OSError as e:
                log("poda por disco: %s: %s" % (f, e))
                continue
            borrados.append((pid, f.name, cota))
            self._diario_linea({"ts": int(t), "evento": "poda.disco", "pid": pid, "fichero": f.name,
                                "cota": cota, "libre_pct": libre})
            self._retencion()[pid] = {"ultimo_anticipado": int(t), "cota": cota}
            libre = libre_fn()
        if borrados:
            self._retencion_guardar()
            log("disco: %d rotado(s) borrado(s) antes de tiempo (libre %s %%)" % (len(borrados), libre))
        if libre is not None and libre < DISCO_MIN_LIBRE_PCT:
            log("disco: sigue por debajo del %d %% libre y no quedan rotados que borrar" % DISCO_MIN_LIBRE_PCT)
        return borrados

    # ---- supervisión --------------------------------------------------------------------------
    def comprobar_netns(self, pid):
        n = nombres_contenedores(pid)
        r = ejecutar(["docker", "inspect", "--type", "container", "-f", "{{.State.Pid}}",
                      n["vpn"], n["suricata"]], timeout=30)
        pids = [int(x) for x in r.out.split() if x.strip().isdigit()]
        res = {"coherente": None, "vpn": None, "suricata": None}
        if r.rc != 0 or len(pids) != 2 or 0 in pids:
            self._netns[pid] = res
            return res
        try:
            ino = [os.stat(kruta("/proc/%d/ns/net" % x)).st_ino for x in pids]
        except OSError:
            self._netns[pid] = res
            return res
        res = {"coherente": ino[0] == ino[1], "vpn": ino[0], "suricata": ino[1]}
        self._netns[pid] = res
        if not res["coherente"]:
            log("%s: netns distintos (vpn %s, suricata %s): se reinicia suricata" % (pid, ino[0], ino[1]))
            self.encolar_interno("punto.reiniciar", {"pid": pid, "parte": "suricata"}, "orq:netns")
        return res

    def evento(self, ev):
        """Un evento de `docker events` filtrado por la etiqueta ids-maat.punto."""
        attrs = ((ev.get("Actor") or {}).get("Attributes")) or {}
        pid = attrs.get("ids-maat.punto")
        parte = attrs.get("ids-maat.parte")
        accion = ev.get("Action") or ev.get("status") or ""
        if not pid or not RE_PID.match(pid) or parte not in ("vpn", "suricata"):
            return
        p = self.punto(pid)
        if p is None:
            return
        if accion == "start" and parte == "vpn":
            self.comprobar_netns(pid)
        elif (accion == "die" and p["deseado"] == "activo" and (self._en_curso or {}).get("pid") != pid
              # estas reinician los puntos a propósito y no llevan pid: no son caídas
              and (self._en_curso or {}).get("orden") not in ("reglas.actualizar", "redes.migrar")):
            self.x("INSERT INTO reinicio (pid, parte, ts) VALUES (?,?,?)", (pid, parte, ahora()))
            # A3: un bucle de reinicios (Docker lo relanza con unless-stopped) no llega a unhealthy
            # con el start_period de 600 s: la regla de 3 en 1 h se aplica también a las muertes
            hechos = self._reinicios_1h(pid, parte, ahora())
            if hechos >= MAX_REINICIOS_HORA and p["estado"] not in ("error", "creando", "borrando"):
                self._marcar_error(pid, "%s murió %d veces en 1 h (bucle de reinicios)" % (parte, hechos))
                log("%s: %s murió %d veces en 1 h: punto en error" % (pid, parte, hechos))
        elif accion.startswith("health_status") and accion.endswith("unhealthy"):
            self.programar_reinicio(pid, parte)

    def programar_reinicio(self, pid, parte, t=None):
        t = t if t is not None else time.time()
        p = self.punto(pid)
        # en `creando` o `borrando` la orden en curso decide (D13): nada de reinicios por detrás
        if p is None or p["deseado"] != "activo" or p["estado"] in ("error", "creando", "borrando"):
            return
        if (pid, parte) in self._programados:
            return
        hechos = self._reinicios_1h(pid, parte, int(t))
        if hechos >= MAX_REINICIOS_HORA:
            self._marcar_error(pid, "%s unhealthy tras %d reinicios en 1 h" % (parte, hechos))
            log("%s: %s sigue unhealthy tras %d reinicios en 1 h: punto en error" % (pid, parte, hechos))
            return
        self._programados[(pid, parte)] = t + ESPERAS_REINICIO_S[min(hechos, len(ESPERAS_REINICIO_S) - 1)]

    def tick(self, t=None):
        t = t if t is not None else time.time()
        try:
            self.medir_disco(t)
        except Exception as e:  # noqa: BLE001 - el disco se vuelve a medir en 10 min
            log("medición de disco: %r" % e)
        hilo = getattr(self, "_dns_hilo", None)
        if t - getattr(self, "_dns_ultimo", 0) >= 60 and (hilo is None or not hilo.is_alive()):
            self._dns_ultimo = t
            self._dns_hilo = threading.Thread(target=self._recoger_dns, args=(int(t),), daemon=True)
            self._dns_hilo.start()
        hilo = getattr(self, "_dns_sonda_hilo", None)
        if (t - getattr(self, "_dns_sonda_ultimo", 0) >= DNS_SONDA_CADA_S
                and (hilo is None or not hilo.is_alive()) and estado_dns_alguno()):
            self._dns_sonda_ultimo = t
            self._dns_sonda_hilo = threading.Thread(target=self._sondear_dns, args=(int(t),), daemon=True)
            self._dns_sonda_hilo.start()
        hilo = getattr(self, "_dns_rotar_hilo", None)
        a_medias = getattr(self, "_dns_rotar_pendiente", False)
        if (hilo is None or not hilo.is_alive()) and (a_medias or dns_rotacion_toca(t)):
            self._dns_rotar_pendiente = False
            self._dns_rotar_hilo = threading.Thread(target=self._rotar_dns_en_hilo, daemon=True)
            self._dns_rotar_hilo.start()
        for (pid, parte), cuando in list(self._programados.items()):
            if cuando <= t:
                del self._programados[(pid, parte)]
                info = docker_inspect([nombres_contenedores(pid)[parte]])
                i = info.get(nombres_contenedores(pid)[parte])
                if i and i["salud"] == "unhealthy":
                    self.x("INSERT INTO reinicio (pid, parte, ts) VALUES (?,?,?)", (pid, parte, int(t)))
                    self.encolar_interno("punto.reiniciar", {"pid": pid, "parte": parte}, "orq:salud")
        if t - self._ultimo_netns >= INTERVALO_NETNS_S:
            self._ultimo_netns = t
            for p in self.puntos():
                if p["deseado"] == "activo" and p["estado"] in ("activo", "error"):
                    self.comprobar_netns(p["pid"])
        try:
            if t - self._ultima_poda >= INTERVALO_PODA_S:
                self._ultima_poda = t
                self.podar_por_fecha(t)
            self.podar_por_disco(t)
        except Exception as e:  # noqa: BLE001 - la poda nunca para la supervisión
            log("poda: %r" % e)
        est = self.escribir_estado()
        for pid, e in est["puntos"].items():
            for parte, c in e["contenedores"].items():
                if c["salud"] == "unhealthy":
                    self.programar_reinicio(pid, parte, t)
        if self._curar_errores(est, t):
            est = self.escribir_estado()
        try:
            self._reabrir_logs_perdidos(est, t)
        except Exception as e:  # noqa: BLE001 - nunca para la supervisión
            log("reabrir logs: %r" % e)
        return est

    def _cargar_dns_stats(self):
        """Lo publicado en /srv/ids/run/dns-stats.json; si no está, la copia vieja de estado/
        (migración: hasta la v22 se escribía en los dos sitios)."""
        for archivo in (ruta("/srv/ids/run/dns-stats.json"), ruta("/srv/ids/estado/dns-stats.json")):
            try:
                puntos = json.loads(archivo.read_text(encoding="utf-8")).get("puntos", {})
            except (OSError, ValueError, AttributeError):
                continue
            if isinstance(puntos, dict):
                return {pid: dns_migrar(r) for pid, r in puntos.items() if isinstance(r, dict)}
        return {}

    def _recoger_dns(self, t):
        """Hilo de las estadísticas del DNS (cada 60 s). Nunca muere con traceback: un punto que
        falla queda en «error» y se sigue con el resto; un fallo al escribir se anota y ya."""
        try:
            if self._dns_stats is None:
                self._dns_stats = self._cargar_dns_stats()
            registros = self._dns_stats
            puntos = self.puntos()
        except Exception as e:  # noqa: BLE001 - el hilo de estadísticas no para nada
            log("estadísticas DNS: %r" % e)
            return
        for p in puntos:
            pid = p.get("pid")
            try:
                registro = registros.setdefault(pid, {})
                if es_directo(p) or not estado_dns(pid) or p["deseado"] != "activo":
                    registro["estado"] = "apagado"
                    registro["ultima"] = None
                    registro["ataque"] = {"activo": False, "desde": None, "motivo": ""}
                    continue
                resultado = ejecutar(["docker", "exec", "ids-%s-dns" % pid, "unbound-control", "stats_noreset"],
                                     timeout=5)
                datos = dns_parsear_stats(resultado.out)
                if resultado.rc or "total.num.queries" not in datos:
                    registro["estado"] = "error"
                    continue
                sondas = (getattr(self, "_dns_sondas", None) or {}).get(pid) or {}
                dns_actualizar(registro, datos, t, sondas.get("consultas_sonda"))
            except Exception as e:  # noqa: BLE001
                log("estadísticas DNS de %s: %r" % (pid, e))
                if isinstance(registros.get(pid), dict):
                    registros[pid]["estado"] = "error"
        try:
            registros = {p["pid"]: registros[p["pid"]] for p in puntos if p.get("pid") in registros}
            self._dns_stats = registros
            contenido = json.dumps({"generado": t, "puntos": registros}, ensure_ascii=False,
                                   separators=(",", ":")) + "\n"
            destino = asegurar_dir(ruta("/srv/ids/run"), 0o750, 0, GID_PANEL)
            escribir_atomico(destino / "dns-stats.json", contenido, modo=0o640, uid=0, gid=GID_PANEL)
            vieja = ruta("/srv/ids/estado/dns-stats.json")      # la copia de antes de la v22
            if vieja.exists():
                vieja.unlink()
        except Exception as e:  # noqa: BLE001
            log("estadísticas DNS: no se pudo escribir dns-stats.json: %r" % e)

    def _sondear_dns(self, t):
        """Hilo de las sondas activas al DNS (cada DNS_SONDA_CADA_S). Publica /srv/ids/run/dns-sondas.json
        para el panel. Un punto que falla queda con sus pruebas en fallo; nunca muere con traceback."""
        try:
            puntos = [p for p in self.puntos()
                      if not es_directo(p) and p["deseado"] == "activo" and estado_dns(p["pid"])]
            conf = dns_sonda_conf()
        except Exception as e:  # noqa: BLE001
            log("sondas DNS: %r" % e)
            return
        registros = self._dns_sondas
        rpz = dns_rpz_muestra(ruta("/srv/ids/dns/ids.zone")) if puntos else None
        nombres = ["ids-%s-dns" % p["pid"] for p in puntos]
        pids_proc = {}
        if nombres:
            r = ejecutar(["docker", "inspect", "--type", "container", "-f", "{{.Name}} {{.State.Pid}}"] + nombres,
                         timeout=30)
            for linea in r.out.splitlines():
                nombre, _, num = linea.strip().lstrip("/").partition(" ")
                if num.isdigit() and int(num) > 0:
                    pids_proc[nombre] = int(num)
        for p in puntos:
            pid = p["pid"]
            registro = registros.setdefault(pid, {})
            try:
                proc = pids_proc.get("ids-%s-dns" % pid)
                if proc is None:
                    pruebas = {k: _sonda("fallo", "el contenedor del DNS no está en marcha")
                               for k in ("udp", "tcp", "aaaa", "nxdomain", "dnssec", "dnssec_roto", "rpz")}
                else:
                    cuenta = {}
                    pruebas = dns_sondear_en_netns(proc, conf, rpz, cuenta)
                    dns_sonda_sumar(registro, cuenta)
                cambio = dns_sonda_actualizar(registro, pruebas, t, conf)
                if cambio:
                    log("sondas DNS de %s: %s" % (pid, "caído (3 fallos seguidos)" if cambio == "caido"
                                                   else "recuperado (3 aciertos seguidos)"))
            except Exception as e:  # noqa: BLE001
                log("sondas DNS de %s: %r" % (pid, e))
        self._dns_sondas = registros = {p["pid"]: registros[p["pid"]] for p in puntos if p["pid"] in registros}
        try:
            contenido = json.dumps({"generado": int(t), "cada_s": DNS_SONDA_CADA_S,
                                    "p95_aviso_ms": conf["p95_aviso_ms"], "p95_critico_ms": conf["p95_critico_ms"],
                                    "puntos": registros}, ensure_ascii=False, separators=(",", ":")) + "\n"
            destino = asegurar_dir(ruta("/srv/ids/run"), 0o750, 0, GID_PANEL)
            escribir_atomico(destino / "dns-sondas.json", contenido, modo=0o640, uid=0, gid=GID_PANEL)
        except Exception as e:  # noqa: BLE001
            log("sondas DNS: no se pudo escribir dns-sondas.json: %r" % e)

    def _reabrir_logs_perdidos(self, est, t):
        """Un Suricata sano sin su eve.json o su dns.json sigue escribiendo en el rotado: el
        postrotate de logrotate no pudo pedir `reopen-log-files` (el orquestador se reiniciaba en
        ese segundo; con el timer cada 5 min ya no hay una hora que evitar). Sin reabrir, el punto
        no vuelve a rotar y el rotado crece sin tope hasta llenar el disco. Como mucho una petición
        por punto cada REABRIR_CADA_S. Devuelve los pid a los que se les pidió."""
        pedidos = []
        for pid, ep in est["puntos"].items():
            su = (ep.get("contenedores") or {}).get("suricata") or {}
            if ep.get("estado") not in ("activo", "error") or su.get("salud") != "healthy":
                continue
            datos = ruta("/srv/ids/datos/%s" % pid)
            if not os.path.isdir(datos):
                continue
            faltan = [n for n in LOGS_VIVOS if not os.path.exists(os.path.join(datos, n))]
            if not faltan or t - self._reabierto.get(pid, 0) < REABRIR_CADA_S:
                continue
            self._reabierto[pid] = t
            pedidos.append(pid)
            try:
                suricata_comando(pid, "reopen-log-files")
                res = "ok"
            except Exception as e:  # noqa: BLE001
                res = "fallo: %s" % getattr(e, "mensaje", e)
            log("%s: Suricata sano sin %s: reopen-log-files %s" % (pid, ", ".join(faltan), res))
            self._diario_linea({"ts": int(t), "evento": "supervision.reabrir_logs", "pid": pid,
                                "faltan": faltan, "resultado": res})
        return pedidos

    def _curar_errores(self, est, t):
        """Un punto en `error` (deseado activo) cuyos dos contenedores llevan CURA_ERROR_S seguidos
        `healthy` vuelve a `activo` y desde ahí lo vigila la supervisión normal. La cuenta empieza
        en el primer tick que los ve sanos y vuelve a cero con cualquier tick que no. Devuelve los
        pid curados."""
        curados = []
        for pid, e in est["puntos"].items():
            sanos = all(c["salud"] == "healthy" for c in e["contenedores"].values())
            if (e["estado"] != "error" or e["deseado"] != "activo" or not sanos
                    or (self._en_curso or {}).get("pid") == pid):
                self._sano_desde.pop(pid, None)
                continue
            desde = self._sano_desde.setdefault(pid, t)
            if t - desde < CURA_ERROR_S:
                continue
            self._sano_desde.pop(pid, None)
            p = self.punto(pid)
            if p is None or p["estado"] != "error":
                continue
            if self.x("UPDATE punto SET estado='activo', paso_error=NULL, error_desde=NULL, actualizado=? "
                      "WHERE pid=? AND estado='error'", (ahora(), pid)).rowcount != 1:
                continue
            log("%s: lleva %d s sano: de error a activo (era: %s)" % (pid, int(t - desde), p["paso_error"]))
            self._diario_linea({"ts": int(t), "evento": "supervision.curado", "pid": pid,
                                "paso_error": p["paso_error"], "error_desde": p.get("error_desde"),
                                "sano_s": int(t - desde)})
            curados.append(pid)
        return curados

    def bucle_supervision(self):
        while not self._parar.is_set():
            try:
                self.tick()
            except Exception as e:  # noqa: BLE001
                log("supervisión: %r" % e)
            self._parar.wait(INTERVALO_ESTADO_S)

    def bucle_compresion(self):
        """Hilo aparte: comprimir un rotado de 100 MB tarda y no puede retrasar estado.json."""
        while not self._parar.is_set():
            try:
                comprimir_rotados(self._pids_datos(), time.time())
            except Exception as e:  # noqa: BLE001
                log("compresión: %r" % e)
            self._parar.wait(INTERVALO_COMPRIMIR_S)

    def bucle_eventos(self):
        espera = 1
        while not self._parar.is_set():
            try:
                proc = subprocess.Popen(["docker", "events", "--format", "{{json .}}", "--filter",
                                         "label=ids-maat.punto"], stdout=subprocess.PIPE,
                                        stderr=subprocess.DEVNULL, text=True)
                espera = 1
                for linea in proc.stdout:
                    if self._parar.is_set():
                        break
                    try:
                        self.evento(json.loads(linea))
                    except Exception as e:  # noqa: BLE001
                        log("evento: %r" % e)
                proc.kill()
            except OSError as e:
                log("docker events: %s" % e)
            self._parar.wait(espera)
            espera = min(espera * 2, 30)

    def arrancar(self):
        """Libera la cola tras un reinicio del servicio y encola la reconciliación."""
        for f in self.q("SELECT * FROM op WHERE estado='en_curso'"):
            self.x("UPDATE op SET estado='terminada', codigo='FALLO', mensaje='error: interrumpida', "
                   "fin=?, params=NULL WHERE op_id=?", (ahora(), f["op_id"]))
        for p in [x for x in self.puntos() if x["estado"] == "creando"]:
            log("%s: alta interrumpida; se deshace" % p["pid"])
            try:
                self.limpiar_punto(p, enfriar=False)
            except Exception as e:  # noqa: BLE001
                log("%s: no se pudo deshacer: %r" % (p["pid"], e))
        self.x("DELETE FROM op WHERE estado='terminada' AND fin<?", (ahora() - RETENCION_OPS_S,))
        # arranque a mitad de una actualización (la reinicia ids-actualizar): la cola sigue en pausa
        # hasta que la unidad acabe, porque aún recrea el panel y, si falla, vuelve atrás y reinicia
        # otra vez este servicio
        if unidad_en_marcha(ACTUALIZAR_UNIDAD):
            self._actualizando = ahora() - ACTUALIZAR_ARRANQUE_S
        # zonas del DNS al día antes de recrear nada; una recarga de la base a medias se repite
        try:
            dns_zonas_escribir()
            self._dns_rotar_pendiente = ruta("/srv/ids/dns/rotando").exists()
        except Exception as e:  # noqa: BLE001 - el DNS no impide arrancar
            log("DNS: no se pudieron preparar las zonas: %r" % e)
        self.encolar_interno("sistema.reconciliar", {}, "orq:arranque")
        # detrás de la reconciliación: recrea los dns que se quedaron con el compose de antes
        # (imagen vieja, 128m) tras una actualización; en la cola, así no bloquea el arranque
        self.encolar_interno("dns.reconciliar", {}, "orq:arranque")

    # ---- piezas comunes -----------------------------------------------------------------------
    def regenerar_fw(self, excluir=None):
        cfg = config()
        puertos, origenes = puertos_y_origenes(
            p for p in self.puntos()
            if p["pid"] != excluir and p["estado"] != "borrando"
            and ruta("/srv/ids/puntos/%s" % p["pid"]).is_dir())
        texto = render_nft(cfg, puertos, origenes)
        d = asegurar_dir(ruta("/srv/ids/fw"), 0o700)
        actual = d / "ids_host.nft"
        nuevo = d / "ids_host.nuevo.nft"
        escribir_atomico(nuevo, texto, modo=0o600)
        try:
            ejecutar_ok(["nft", "-c", "-f", str(nuevo)], timeout=60)
            if actual.exists():
                self._respaldo_fw(actual)
            ejecutar_ok(["nft", "-f", str(nuevo)], timeout=60)
            os.replace(nuevo, actual)
        finally:
            if nuevo.exists():
                nuevo.unlink()
        return texto

    def _respaldo_fw(self, actual):
        d = asegurar_dir(ruta("/root/backups"), 0o700)
        destino = d / ("ids-maat-fw-%s.nft" % time.strftime("%Y%m%dT%H%M%S", time.gmtime()))
        shutil.copyfile(actual, destino)
        _chmod(destino, 0o600)
        viejos = sorted(d.glob("ids-maat-fw-*.nft"))
        for v in viejos[:-MAX_RESPALDOS_FW]:
            v.unlink()

    def puerto_ocupado(self, puerto, proto="tcp"):
        # TCP: quien escucha (LISTEN); UDP: cualquier socket ligado a ese puerto
        r = ejecutar(["ss", "-Hlun" if proto == "udp" else "-Hltn"], timeout=30)
        for linea in r.out.splitlines():
            c = linea.split()
            if len(c) >= 4 and c[3].rsplit(":", 1)[-1] == str(puerto):
                return True
        return False

    def esperar_salud(self, nombres, limite=None, tolerar_arranque=False):
        return esperar_salud(nombres, limite, tolerar_arranque)

    def _esperar_tolerante(self, ctx, nombres, limite):
        """Espera la salud sin tumbar una orden buena porque Suricata tarde en cargar reglas (D1):
        si al vencer `limite` todo sigue running y solo falta pasar de `starting` a `healthy`, la
        orden sigue con un aviso y lo vigila la supervisión (si acaba unhealthy, la regla de
        reinicios de siempre)."""
        info = self.esperar_salud(nombres, limite, tolerar_arranque=True)
        pendientes = [_parte_de(n) for n in nombres if (info.get(n) or {}).get("salud") != "healthy"]
        if pendientes:
            ctx.aviso = ("Suricata sigue cargando reglas; la supervisión lo vigila" if "suricata" in pendientes
                         else "la VPN sigue arrancando; la supervisión la vigila")
            ctx.registrar("tras %d s sigue en starting: %s (%s)" % (limite, ", ".join(pendientes), ctx.aviso))
        return info

    def _marcar_error(self, pid, motivo):
        """Punto en `error` con su motivo (paso_error, 300 caracteres como mucho). error_desde se
        queda con el primer paso a error: un fallo nuevo sobre uno viejo no lo rejuvenece."""
        t = ahora()
        self.x("UPDATE punto SET estado='error', paso_error=?, "
               "error_desde=CASE WHEN estado='error' AND error_desde IS NOT NULL THEN error_desde ELSE ? END, "
               "actualizado=? WHERE pid=?", (str(motivo)[:300], t, t, pid))

    def _marcar_activo(self, pid):
        self.x("UPDATE punto SET estado='activo', paso_error=NULL, error_desde=NULL, actualizado=? WHERE pid=?",
               (ahora(), pid))

    def _volcar_logs(self, ctx, pid, lineas=None):
        """Las últimas `lineas` de `docker logs` de cada contenedor del punto al log de la orden
        (lo que el panel enseña en log_tail), con prefijo [vpn] / [suricata] y sin las líneas con
        password o key (el filtro de logs()). Una vez por orden y punto: va ANTES de deshacer, que
        borra los contenedores y sus logs."""
        if pid in ctx.logs_volcados:
            return
        ctx.logs_volcados.add(pid)
        lineas = LINEAS_LOG_FALLO if lineas is None else lineas
        filtro = re.compile(r"password|key", re.I)
        for parte, nombre in nombres_contenedores(pid).items():
            r = ejecutar(["docker", "logs", "--tail", str(lineas), nombre], timeout=60)
            if r.rc != 0:
                motivo = ((r.err or r.out).strip().splitlines() or ["sin salida"])[-1]
                ctx.registrar("[%s] sin logs (docker logs salió con %s: %s)" % (parte, r.rc, motivo[:200]))
                continue
            for linea in [x for x in (r.out + r.err).splitlines() if not filtro.search(x)][-lineas:]:
                ctx.registrar("[%s] %s" % (parte, linea))

    @contextmanager
    def _logs_si_falla(self, ctx, pid):
        """Para «compose up» y «esperar salud»: si fallan, los logs de los contenedores al log de
        la orden antes de que el deshacer (o el siguiente intento) los borre."""
        try:
            yield
        except ErrorOrden:
            self._volcar_logs(ctx, pid)
            raise

    def validar_T(self, imagen, rule_path, perfil, hs_tmpl, reserva, etiqueta):
        """`suricata -T` efímero (§5.9) con un yaml de validación."""
        tmpl, manifiesto, hs = hs_tmpl
        yaml = render_suricata(tmpl, manifiesto, valores_suricata(
            "validacion", "[10.0.0.0/8]", rule_path, 1, 1, perfil, hs))
        base = asegurar_dir(ruta("/srv/ids/estado/validacion"), 0o700)
        d = base / ("%s-%s" % (etiqueta, secrets.token_hex(3)))
        asegurar_dir(d, 0o755)
        try:
            escribir_atomico(d / "suricata.yaml", yaml, modo=0o644)
            escribir_atomico(d / "threshold.config", "", modo=0o644)
            ejecutar_ok(["docker", "run", "--pull", "never", "--rm", "--network", "none", "--read-only",
                         "--tmpfs", "/tmp:size=64m", "--tmpfs", "/run:size=8m", "--cap-drop", "ALL",
                         "--security-opt", "no-new-privileges:true", "--memory", "%dm" % reserva,
                         "--memory-swap", "%dm" % reserva,
                         "-v", "%s:/reglas:ro" % host_str("/srv/ids/reglas"),
                         "-v", "%s:/etc/ids/suricata:ro" % str(d).replace("\\", "/"),
                         "--entrypoint", "/usr/bin/suricata", imagen,
                         "-T", "-c", "/etc/ids/suricata/suricata.yaml", "-l", "/tmp"], timeout=900)
        finally:
            borrar_arbol(d)

    def crear_dirs(self, pid):
        asegurar_dir(ruta("/srv/ids/puntos/%s" % pid), 0o700)
        asegurar_dir(ruta("/srv/ids/puntos/%s/vpn" % pid), 0o700)
        asegurar_dir(ruta("/srv/ids/puntos/%s/vpn/ccd" % pid), 0o700)
        asegurar_dir(ruta("/srv/ids/puntos/%s/suricata" % pid), 0o755)
        asegurar_dir(ruta("/srv/ids/datos"), 0o750, 0, GID_PANEL)
        asegurar_dir(ruta("/srv/ids/datos/%s" % pid), 0o2750, 0, GID_PANEL)
        asegurar_dir(ruta("/srv/ids/run"), 0o750, 0, GID_PANEL)
        asegurar_dir(ruta("/srv/ids/run/%s" % pid), 0o2770, 0, GID_PANEL)
        asegurar_dir(ruta("/srv/ids/ctl"), 0o700)
        asegurar_dir(ruta("/srv/ids/ctl/%s/vpn" % pid), 0o700)
        asegurar_dir(ruta("/srv/ids/ctl/%s/suricata" % pid), 0o700)

    def limpiar_punto(self, p, enfriar=True, op_actual=None):
        """Borrado total del lado del host (DATOS §8). Idempotente."""
        pid = p["pid"]
        compose = ruta("/srv/ids/puntos/%s/compose.yml" % pid)
        if compose.exists():
            ejecutar(compose_args(pid, "down", "--remove-orphans", "--timeout", "30"), timeout=300)
        n = nombres_contenedores(pid)
        ejecutar(["docker", "rm", "-f", n["suricata"], n["vpn"]], timeout=120)
        ejecutar(["docker", "network", "rm", "ids-%s" % pid], timeout=60)
        for d in ("puntos", "datos", "run", "ctl"):
            borrar_arbol(ruta("/srv/ids/%s/%s" % (d, pid)))
        borrar_cert(pid)
        with self.tx() as db:
            db.execute("DELETE FROM punto WHERE pid=?", (pid,))
            db.execute("DELETE FROM reinicio WHERE pid=?", (pid,))
            db.execute("DELETE FROM clave_vpn WHERE pid=?", (pid,))
            cancelar = []
            if enfriar:
                db.execute("INSERT OR REPLACE INTO enfriamiento (n, hasta) VALUES (?,?)",
                           (p["n"], ahora() + ENFRIAMIENTO_S))
                # órdenes de este punto que esperaban en la cola: se cancelan (op.estado lo dice)
                # y no se ejecutan nunca; los pid no se reutilizan, así que no alcanzan a otro
                cancelar = db.execute("SELECT * FROM op WHERE pid=? AND estado='pendiente' AND op_id IS NOT ?",
                                      (pid, op_actual)).fetchall()
                for f in cancelar:
                    db.execute("UPDATE op SET estado='terminada', codigo='CANCELADA', mensaje=?, params=NULL, "
                               "fin=? WHERE op_id=?", ("cancelada: %s se dio de baja" % pid, ahora(), f["op_id"]))
                db.execute("DELETE FROM op WHERE pid=? AND op_id IS NOT ? AND estado='terminada' "
                           "AND codigo IS NOT 'CANCELADA'", (pid, op_actual))
        for f in cancelar:
            self._diario_linea({"ts": ahora(), "op_id": f["op_id"], "quien": f["quien"], "orden": f["orden"],
                                "pid": pid, "params_sha256": f["params_sha256"], "pasos": [],
                                "codigo": "CANCELADA", "mensaje": "cancelada por la baja del punto"})
        if self._retencion().pop(pid, None) is not None:
            self._retencion_guardar()
        self._threshold_fallido.pop(pid, None)
        self._netns.pop(pid, None)
        self._espejo.pop(pid, None)
        for k in [k for k in self._programados if k[0] == pid]:
            del self._programados[k]
        self._sano_desde.pop(pid, None)
        try:
            self.regenerar_fw(excluir=pid)
        except ErrorOrden as e:
            log("%s: firewall no regenerado tras la limpieza: %s" % (pid, e.mensaje))
            raise

    def _ocupadas(self, excluir=None):
        nc = ncpu()
        out = set()
        for p in self.puntos():
            if p["pid"] == excluir or not p.get("cpuset_suricata"):
                continue
            cpus = leer_cpus(p["cpuset_suricata"])
            if len(cpus) == p["hilos"] and max(cpus) < nc:      # exclusivas (no el 2-<nc-1> compartido)
                out |= cpus
        return out

    def asignar_n(self, pedido=None, n_max=N_MAX):
        t = ahora()
        usados = {f[0] for f in self.q("SELECT n FROM punto")}
        frios = {f[0] for f in self.q("SELECT n FROM enfriamiento WHERE hasta>?", (t,))}
        if pedido is not None:
            if pedido in usados:
                raise ErrorOrden("CONFLICTO", "N=%d está en uso" % pedido)
            if pedido in frios:
                raise ErrorOrden("CONFLICTO", "N=%d está en enfriamiento" % pedido)
            return pedido
        for n in range(1, n_max + 1):
            if n not in usados and n not in frios:
                return n
        raise ErrorOrden("CONFLICTO", "no quedan N libres (1-%d)" % n_max)

    def asignar_pid(self, db, pedido=None):
        f = db.execute("SELECT valor FROM secuencia WHERE nombre='pid'").fetchone()
        siguiente = f[0] if f else 1
        # sin la fila (orq.db perdida o restaurada vieja) no se vuelve a p001: nunca por debajo de
        # un pid que ya se ve en los puntos o en el historial de órdenes (A-22)
        vistos = [r[0] for r in db.execute("SELECT pid FROM punto UNION SELECT pid FROM op "
                                           "WHERE pid IS NOT NULL").fetchall()]
        maximo = max((int(x[1:]) for x in vistos if isinstance(x, str) and RE_PID.match(x)), default=0)
        siguiente = max(siguiente, maximo + 1)
        if pedido is not None:
            num = int(pedido[1:])
            if num < siguiente or num < 1:
                raise ErrorOrden("CONFLICTO", "%s ya se usó: los pid no se reutilizan" % pedido)
            siguiente = num
        if siguiente > 999:
            raise ErrorOrden("CONFLICTO", "se agotaron los pid (p999)")
        db.execute("INSERT OR REPLACE INTO secuencia (nombre, valor) VALUES ('pid', ?)", (siguiente + 1,))
        return "p%03d" % siguiente

    def escribir_compose(self, p, imgs, version):
        texto = render_compose(p, imgs, version, ncpu(), raiz_host=raiz())
        escribir_atomico(ruta("/srv/ids/puntos/%s/compose.yml" % p["pid"]), texto, modo=0o600)

    def render_yaml(self, p, imagen, tmpl_info=None):
        tmpl, manifiesto, hs = tmpl_info or plantilla_suricata(imagen)
        return render_suricata(tmpl, manifiesto, valores_suricata(
            p["pid"], home_net(p["redes"]), "/reglas/current/%s" % PERFILES[p["perfil"]]["reglas"],
            p["n"], p["hilos"], p["perfil"], hs))

    def escribir_yaml(self, p, imagen, tmpl_info=None):
        escribir_atomico(ruta("/srv/ids/puntos/%s/suricata/suricata.yaml" % p["pid"]),
                         self.render_yaml(p, imagen, tmpl_info), modo=0o644)

    def escribir_usuarios(self, p, usuario, clave):
        escribir_atomico(ruta("/srv/ids/puntos/%s/vpn/usuarios" % p["pid"]),
                         render_usuarios(p["pid"], usuario, hash_clave(clave)), modo=0o600)

    def guardar_clave_vpn(self, pid, clave):
        """La clave VPN del punto, CIFRADA, para que sus comandos salgan siempre completos. Sin
        python3-cryptography o sin clave maestra no se guarda nada (nunca en claro) y la orden sigue:
        la clave se entrega igual, como antes. True si quedó guardada."""
        try:
            valor = cifrar_clave_vpn(pid, clave)
        except ClaveNoDisponible as e:
            log("clave VPN de %s sin guardar: %s" % (pid, e))
            return False
        self.x("INSERT OR REPLACE INTO clave_vpn (pid, cifrada, actualizado) VALUES (?,?,?)", (pid, valor, ahora()))
        return True

    def clave_vpn_vigente(self, p):
        """La clave VPN del punto `p` en claro si es la vigente (clave_es_vigente); si no, None. Primero
        la guardada aquí; si no está (puntos de antes) o ya no vale, la copia del panel
        (vpn-claves.json, mismo cifrado), que se adopta si es la vigente. Nunca lanza: sin clave, los
        comandos salen con <CLAVE-VPN> como antes."""
        pid, usuario = p["pid"], p.get("usuario")
        if not usuario:
            return None
        try:
            f = self.q1("SELECT cifrada FROM clave_vpn WHERE pid=?", (pid,))
            if f is not None:
                clave = descifrar_clave_vpn(pid, f[0])
                if clave_es_vigente(pid, usuario, clave):
                    return clave
        except (ClaveNoDisponible, sqlite3.Error):
            pass
        try:
            todo = json.loads(ruta(PANEL_VPN_CLAVES).read_text(encoding="utf-8"))
            g = (todo.get("puntos") or {}).get(pid) if isinstance(todo, dict) else None
            if not isinstance(g, dict) or g.get("usuario") != usuario:
                return None
            clave = descifrar_clave_vpn(pid, g.get("clave"))
        except (OSError, ValueError, AttributeError, ClaveNoDisponible):
            return None
        if not clave_es_vigente(pid, usuario, clave):
            return None
        try:
            if self.guardar_clave_vpn(pid, clave):
                log("clave VPN de %s tomada de la copia del panel (comprobada con su hash)" % pid)
        except sqlite3.Error as e:
            log("clave VPN de %s sin guardar: %s" % (pid, e))
        return clave

    def reserva_T(self, perfiles_extra=()):
        usados = [p["perfil"] for p in self.puntos()] + list(perfiles_extra)
        return max([PERFILES[x]["reserva_mb"] for x in usados] or [PERFILES[PERFIL_DEFECTO]["reserva_mb"]])

    def instalar_cert(self, pid, nombre_dns):
        """Certificado de servidor nuevo del punto (con NOMBRE_DNS en CN y SAN) y copia al
        directorio que monta su `vpn` (ca.crt, server.crt, server.key, dh.pem)."""
        key, crt = cert_servidor(pid, nombre_dns)
        vpn = ruta("/srv/ids/puntos/%s/vpn" % pid)
        pki = ruta("/srv/ids/pki")
        for origen, destino, modo in ((pki / "ca.crt", "ca.crt", 0o644), (crt, "server.crt", 0o644),
                                      (key, "server.key", 0o600), (pki / "dh.pem", "dh.pem", 0o644)):
            escribir_atomico(vpn / destino, Path(origen).read_bytes(), modo=modo)

    def _validar_ca(self, si_existe=False):
        """La CA del VPS tiene que poder ir en el script del MikroTik (leer_ca_pem). Con
        `si_existe`, una CA que aún no existe no es un fallo (la crea asegurar_ca)."""
        if si_existe and not ruta("/srv/ids/pki/ca.crt").exists():
            return None
        return leer_ca_pem()

    def comandos(self, p, nombre_dns, clave=None):
        """comandos_mikrotik con la CA del VPS y, si el MikroTik rechazaría el certificado que usa
        el `vpn` del punto (sin NOMBRE_DNS, de antes de VPN-01, o no firmado por la CA actual), el
        aviso de regenerar en la cabecera. Un punto directo no lleva VPN: comandos_directo."""
        if es_directo(p):
            return comandos_directo(p, ip_host_hacia(p["mk_ip"]))
        crt = ruta("/srv/ids/puntos/%s/vpn/server.crt" % p["pid"])
        motivo = problema_cert(crt, nombre_dns)
        aviso = {None: None, "nombre": AVISO_CERT_VIEJO, "ca": AVISO_CERT_OTRA_CA}[motivo]
        return comandos_mikrotik(p, nombre_dns, clave, ca_pem=leer_ca_pem(),
                                 aviso_cert=aviso.replace("<pid>", p["pid"]) if aviso else None)

    def _datos_punto(self, p, clave=None, ya=False):
        cfg = config()
        d = {"pid": p["pid"], "n": p["n"], "puerto": p["puerto"], "tun_net": p["tun_net"],
             "modo": p["modo"], "mk_ip": p.get("mk_ip"),
             "usuario": p["usuario"], "nombre": p["nombre"], "perfil": p["perfil"],
             "hilos": p["hilos"], "cpuset": p.get("cpuset_suricata"),
             "reserva": "%dm" % PERFILES[p["perfil"]]["reserva_mb"],
             "comandos": self.comandos(p, cfg.nombre_dns), "clave_id": huella_clave_vpn(p["pid"])}
        if ya:
            d["ya_entregada"] = True
            # el alta repetida también da los comandos completos (con la clave guardada, si es la vigente)
            clave = clave or self.clave_vpn_vigente(p)
        sec = None
        if clave:
            sec = {"clave": clave, "comandos": self.comandos(p, cfg.nombre_dns, clave)}
        return d, sec

    # ---- órdenes que encolan ------------------------------------------------------------------
    def o_crear(self, ctx, prm):
        ctx.total = len(PASOS_CREAR)
        with ctx.paso("validar"):
            cfg = config()
            imgs = imagenes()
            existente = self.q1("SELECT * FROM punto WHERE nombre=?", (prm["nombre"],))
            if existente is not None:
                p = fila_a_punto(existente, cfg.tun_base)
                igual = (p["redes"] == prm["redes_abonados"] and p["perfil"] == prm["perfil"]
                         and p["hilos"] == prm["hilos"] and p["ros_version"] == prm["ros_version"]
                         and p["compat_v6"] == prm["compat_v6"] and p["api_puerto"] == prm["api_puerto"]
                         and (p["origen_ip"] or None) == prm["origen_ip"]
                         and p["modo"] == prm["modo"] and (p.get("mk_ip") or None) == prm["mk_ip"]
                         and prm["pid"] in (None, p["pid"]) and prm["n"] in (None, p["n"]))
                if not igual or p["estado"] == "creando":
                    raise ErrorOrden("CONFLICTO", "ya existe un punto %s con otros datos (%s)"
                                     % (prm["nombre"], p["pid"]))
                ctx.pid = p["pid"]
                ctx.mensaje = "ya existe"
                return self._datos_punto(p, ya=True)
            cur = ruta("/srv/ids/reglas/current")
            if not cur.exists():
                raise ErrorOrden("FALLO", "no hay reglas (reglas/current): ejecuta «ids-orq reglas actualizar»")
            if prm["pid"] and self.q1("SELECT 1 FROM punto WHERE pid=?", (prm["pid"],)):
                raise ErrorOrden("CONFLICTO", "%s ya existe" % prm["pid"])
            # D7: sin las dos imágenes no se empieza (y nada las descarga a escondidas: todo va
            # con --pull never)
            faltan = imagenes_ausentes(imgs)
            if faltan:
                como = ("scripts/lab-actualizar.sh en el laboratorio o «docker pull %s»" % faltan[0]
                        if imgs["dev"] else "«docker pull %s» (o vuelve a ejecutar install.sh)" % faltan[0])
                raise ErrorOrden("FALLO", "falta la imagen %s: ejecuta %s" % (", ".join(faltan), como))
            # C4: la CA va en el script del MikroTik; si no sirve, el alta fallaría al final con la
            # clave ya generada y perdida. Si aún no existe la crea el paso «certificado». Un punto
            # directo no lleva VPN ni CA.
            directo = prm["modo"] == "directo"
            if estado_dns("") and not directo and not imgs.get("dns"):
                raise ErrorOrden("FALLO", "imagenes.json no trae la imagen dns")
            if not directo:
                self._validar_ca(si_existe=True)
            elif not imagen_admite_directo(imgs["vpn"]):
                raise ErrorOrden("CONFLICTO", "la imagen vpn de este servidor no sabe hacer puntos directos (es "
                                              "anterior): actualiza el IDS a la versión que los trae o crea el "
                                              "punto por VPN")
            if prm["api_puerto"] not in PUERTOS_API_FIJOS and not imagen_admite_api_libre(imgs["vpn"]):
                raise ErrorOrden("CONFLICTO", "la imagen vpn de este servidor solo admite la API en 8729 u 8728 "
                                              "(es anterior): vuelve a ejecutar install.sh para traer la nueva")
            # D11: la admisión de RAM también ANTES de reservar el pid (los pid no se reutilizan:
            # un alta que no cabe no debe gastar uno). Se repite tras asignar, como siempre.
            mem = meminfo()
            dns = estado_dns("")
            vivos = [(x["perfil"], x["hilos"], estado_dns(x["pid"]) and not es_directo(x)) for x in self.puntos()]
            if not cabe(vivos, (prm["perfil"], prm["hilos"], dns and not directo), mem):
                raise ErrorOrden("CONFLICTO", "no cabe un punto %s con %d hilo(s)" % (prm["perfil"], prm["hilos"]),
                                 {"caben": caben(vivos, mem, dns, disposicion(cfg.pool)["n_max"])})
        with ctx.paso("asignar"):
            n = self.asignar_n(prm["n"], disposicion(cfg.pool)["n_max"])
            der = derivar(n, cfg.tun_base, cfg.pool)
            # el puerto publicado: OpenVPN por TCP o, en un punto directo, el del espejo por UDP
            proto = "udp" if directo else "tcp"
            if directo:
                der["puerto"] = puerto_espejo(n)
            if self.puerto_ocupado(der["puerto"], proto):
                raise ErrorOrden("CONFLICTO_PUERTO", "el puerto %d/%s está ocupado en el host" % (der["puerto"], proto),
                                 {"n": n, "puerto": der["puerto"]})
            nc = ncpu()
            cpuset = cpuset_suricata(nc, prm["hilos"], self._ocupadas())
            t = ahora()
            with self.tx() as db:
                pid = self.asignar_pid(db, prm["pid"])
                db.execute(
                    "INSERT INTO punto (pid, nombre, n, puerto, subred, cluster_id, perfil, hilos, "
                    "ros_version, compat_v6, api_puerto, origen_ip, redes, usuario, cpuset_suricata, "
                    "imagen_vpn, imagen_suricata, deseado, estado, creado, actualizado, modo, mk_ip) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,'activo','creando',?,?,?,?)",
                    (pid, prm["nombre"], n, der["puerto"], der["subred"], der["cluster_id"],
                     prm["perfil"], prm["hilos"], prm["ros_version"], prm["compat_v6"],
                     prm["api_puerto"], prm["origen_ip"], json.dumps(prm["redes_abonados"]), None,
                     cpuset, imgs["vpn"], imgs["suricata"], t, t, prm["modo"], prm["mk_ip"]))
            ctx.pid = pid
            p = self.punto(pid)
            ctx.deshacer = lambda: self.limpiar_punto(self.punto(pid) or p, enfriar=False)
            ctx.registrar("%s N=%d puerto %d/%s subred %s%s" % (pid, n, der["puerto"], proto, der["subred"],
                                                               " (directo, MikroTik %s)" % prm["mk_ip"] if directo else ""))
        with ctx.paso("admisión de RAM"):
            mem = meminfo()
            dns = estado_dns(pid)
            otros = [(x["perfil"], x["hilos"], estado_dns(x["pid"]) and not es_directo(x)) for x in self.puntos() if x["pid"] != pid]
            if not cabe(otros, (prm["perfil"], prm["hilos"], dns and not directo), mem):
                raise ErrorOrden("CONFLICTO", "no cabe un punto %s con %d hilo(s)" % (prm["perfil"], prm["hilos"]),
                                 {"caben": caben(otros, mem, dns, disposicion(cfg.pool)["n_max"])})
        with ctx.paso("directorios"):
            self.crear_dirs(pid)
        # los tres pasos de la VPN no hacen nada en un punto directo (se quedan en la lista para
        # que el progreso del alta sea el mismo en los dos modos)
        clave = None
        with ctx.paso("certificado"):
            if directo:
                ctx.registrar("punto directo: sin certificado")
            else:
                self.instalar_cert(pid, cfg.nombre_dns)
                self._validar_ca()
        with ctx.paso("usuario VPN"):
            if directo:
                ctx.registrar("punto directo: sin usuario VPN")
            else:
                usuario = nuevo_usuario()
                clave = nueva_clave()
                self.escribir_usuarios(p, usuario, clave)
                escribir_atomico(ruta("/srv/ids/puntos/%s/vpn/ccd/%s" % (pid, usuario)), render_ccd(der["mk"], redes_por_defecto(cfg)),
                                 modo=0o644)
                self.x("UPDATE punto SET usuario=? WHERE pid=?", (usuario, pid))
                self.guardar_clave_vpn(pid, clave)
                p = self.punto(pid)
        with ctx.paso("server.conf"):
            if directo:
                ctx.registrar("punto directo: sin OpenVPN")
            else:
                escribir_atomico(ruta("/srv/ids/puntos/%s/vpn/server.conf" % pid),
                                 render_server_conf(pid, der["tun_red"], prm["ros_version"], prm["compat_v6"], redes_por_defecto(cfg)),
                                 modo=0o644)
        with ctx.paso("suricata.yaml"):
            info_tmpl = plantilla_suricata(imgs["suricata"])
            self.escribir_yaml(p, imgs["suricata"], info_tmpl)
        with ctx.paso("suricata -T"):
            regla = PERFILES[prm["perfil"]]["reglas"]
            t0 = time.monotonic()
            self.validar_T(imgs["suricata"], "/reglas/current/%s" % regla, prm["perfil"], info_tmpl,
                           self.reserva_T([prm["perfil"]]), pid)
            dur_T = time.monotonic() - t0
        with ctx.paso("threshold.config"):
            escribir_atomico(ruta("/srv/ids/puntos/%s/suricata/threshold.config" % pid), render_threshold(pid),
                             modo=0o644)
        with ctx.paso("compose.yml"):
            self.escribir_compose(p, imgs, cfg.version)
        with ctx.paso("firewall"):
            self.regenerar_fw()
        with ctx.paso("compose up"), self._logs_si_falla(ctx, pid):
            ejecutar_ok(compose_args(pid, "up", "-d", "--pull", "never"), timeout=600)
        with ctx.paso("esperar salud"), self._logs_si_falla(ctx, pid):
            # D1: Suricata sigue en starting al vencer la espera = alta buena con aviso, no se deshace
            self._esperar_tolerante(ctx, list(nombres_contenedores(pid).values()), limite_salud(dur_T))
        self._marcar_activo(pid)
        ctx.deshacer = None
        ctx.mensaje = "punto %s creado" % pid
        return self._datos_punto(self.punto(pid), clave=clave)

    def o_borrar(self, ctx, prm):
        p = self.punto(prm["pid"])
        if p is None:
            with ctx.paso("comprobar"):
                for d in ("puntos", "datos", "run", "ctl"):
                    borrar_arbol(ruta("/srv/ids/%s/%s" % (d, prm["pid"])))
            ctx.mensaje = "no existía"
            return {}
        if prm["confirmar"] != p["nombre"]:
            raise ErrorOrden("INVALIDO", "confirmar no coincide con el nombre del punto")
        ctx.total = 2
        with ctx.paso("marcar borrando"):
            self.x("UPDATE punto SET estado='borrando', actualizado=? WHERE pid=?", (ahora(), p["pid"]))
        with ctx.paso("borrado total"):
            self.limpiar_punto(p, enfriar=True, op_actual=ctx.op_id)
        ctx.mensaje = "punto %s eliminado" % p["pid"]
        return {}

    def _p_o_noexiste(self, pid):
        p = self.punto(pid)
        if p is None:
            raise ErrorOrden("NO_EXISTE", "no existe %s" % pid)
        return p

    def _observado(self, pid):
        info = docker_inspect(list(nombres_contenedores(pid).values()))
        return {parte: {"estado": (info.get(n) or {}).get("estado", "ausente"),
                        "salud": (info.get(n) or {}).get("salud", "none")}
                for parte, n in nombres_contenedores(pid).items()}

    def _reiniciar_suricata(self, pid):
        n = nombres_contenedores(pid)["suricata"]
        r = ejecutar(["docker", "restart", "--time", "30", n], timeout=180)
        if r.rc != 0:
            ejecutar_ok(compose_args(pid, "up", "-d", "--pull", "never", "--no-deps", "--force-recreate",
                                     "suricata"), timeout=600)

    def _reiniciar_enfermos(self, ctx, pid, parte="todo"):
        """A1 («Reintentar arranque» = punto.arrancar): `compose up -d` no toca un contenedor que
        está en marcha, aunque esté `unhealthy` o en bucle (`restarting`), y la espera de salud
        vencería sin que nada cambie. Esos se reinician de verdad: la vpn con `docker restart` y,
        detrás, siempre suricata (comparte su netns: network_mode service:vpn); suricata solo, con
        el reinicio de siempre (restart o, si falla, force-recreate). Devuelve las partes
        reiniciadas."""
        n = nombres_contenedores(pid)
        info = docker_inspect(list(n.values()))
        enfermos = [x for x in (("vpn", "suricata") if parte == "todo" else (parte,))
                    if (info.get(n[x]) or {}).get("estado") == "restarting"
                    or ((info.get(n[x]) or {}).get("estado") == "running"
                        and (info.get(n[x]) or {}).get("salud") == "unhealthy")]
        for x in enfermos:
            i = info.get(n[x]) or {}
            ctx.registrar("%s estaba %s/%s: se reinicia" % (x, i.get("estado"), i.get("salud")))
        hechos = []
        if "vpn" in enfermos:
            ejecutar_ok(["docker", "restart", "--time", "30", n["vpn"]], timeout=180)
            hechos.append("vpn")
        if hechos or "suricata" in enfermos:
            self._reiniciar_suricata(pid)
            hechos.append("suricata")
        return hechos

    def _salud_o_error(self, ctx, pid, nombres, limite=None):
        """Espera la salud (límite de limite_salud(); `starting` al vencer = aviso, no fallo). Si
        falla: logs de los contenedores al log de la orden y, si la pidió una persona, el punto a
        `error` con el paso y el motivo."""
        try:
            return self._esperar_tolerante(ctx, nombres, limite_salud(None) if limite is None else limite)
        except ErrorOrden as e:
            self._volcar_logs(ctx, pid)
            # un reinicio de la supervisión no pasa el punto a error: eso lo decide la regla de
            # 3 reinicios en 1 h (programar_reinicio); uno pedido por una persona, sí
            if not ctx.quien.startswith("orq:"):
                self._marcar_error(pid, "%s: %s" % (ctx.paso_actual or "esperar salud", e.mensaje))
            raise

    def o_arrancar(self, ctx, prm):
        p = self._p_o_noexiste(prm["pid"])
        pid, parte = p["pid"], prm["parte"]
        ctx.total = 2
        with ctx.paso("arrancar"), self._logs_si_falla(ctx, pid):
            servicios = [] if parte == "todo" else [parte]
            ejecutar_ok(compose_args(pid, "up", "-d", "--pull", "never", *servicios), timeout=600)
            if parte == "todo":
                self.x("UPDATE punto SET deseado='activo', actualizado=? WHERE pid=?", (ahora(), pid))
            self._reiniciar_enfermos(ctx, pid, parte)
        with ctx.paso("esperar salud"):
            nombres = list(nombres_contenedores(pid).values())
            self._salud_o_error(ctx, pid, nombres)
            self._marcar_activo(pid)
        self.comprobar_netns(pid)
        return {"observado": self._observado(pid)}

    def o_parar(self, ctx, prm):
        p = self._p_o_noexiste(prm["pid"])
        pid, parte = p["pid"], prm["parte"]
        ctx.total = 1
        with ctx.paso("parar"):
            if parte == "todo":
                ejecutar_ok(compose_args(pid, "stop"), timeout=300)
                self.x("UPDATE punto SET deseado='parado', estado='parado', actualizado=? WHERE pid=?",
                       (ahora(), pid))
            else:
                ejecutar(["docker", "stop", "--time", "30", nombres_contenedores(pid)[parte]], timeout=120)
        for k in [k for k in self._programados if k[0] == pid]:
            del self._programados[k]
        return {"observado": self._observado(pid)}

    def o_reiniciar(self, ctx, prm):
        p = self._p_o_noexiste(prm["pid"])
        pid, parte = p["pid"], prm["parte"]
        n = nombres_contenedores(pid)
        ctx.total = 4 if parte in ("vpn", "todo") else 2
        if parte in ("vpn", "todo"):
            with ctx.paso("reiniciar vpn"), self._logs_si_falla(ctx, pid):
                ejecutar_ok(["docker", "restart", "--time", "30", n["vpn"]], timeout=180)
            with ctx.paso("esperar vpn"):
                self._salud_o_error(ctx, pid, [n["vpn"]])
        with ctx.paso("reiniciar suricata"), self._logs_si_falla(ctx, pid):
            self._reiniciar_suricata(pid)
        with ctx.paso("esperar salud"):
            self._salud_o_error(ctx, pid, [n["vpn"], n["suricata"]])
        if p["deseado"] == "activo":
            self._marcar_activo(pid)
        self.comprobar_netns(pid)
        return {"observado": self._observado(pid)}

    def o_ajustar(self, ctx, prm):
        p = self._p_o_noexiste(prm["pid"])
        pid = p["pid"]
        # Varios ajustes seguidos del mismo punto (el panel manda la lista entera de prefijos en
        # cada guardado): si detrás espera otro que fija EXACTAMENTE los mismos campos, este no
        # cambia el resultado final y solo costaría un reinicio de Suricata más. Con campos
        # distintos (p. ej. perfil y después prefijos) no se junta nada: se perdería el primero.
        campos = sorted(set(prm) - {"pid"})
        for f in self.q("SELECT op_id, params FROM op WHERE estado='pendiente' AND orden='punto.ajustar' "
                        "AND pid=? AND op_id IS NOT ? ORDER BY seq", (pid, ctx.op_id)):
            try:
                otros = sorted(set(json.loads(f["params"] or "{}")) - {"pid"})
            except (ValueError, TypeError):
                continue
            if otros == campos:
                # A4: esta orden no aplica nada; si la posterior falla (p. ej. no cabe en RAM),
                # el punto queda como estaba: el resultado de esta depende de aquella
                ctx.mensaje = ("sustituida por la orden posterior %s: no aplica nada y el resultado "
                               "depende de esa orden" % f["op_id"])
                return {"recreado": [], "sustituida_por": f["op_id"], "depende_de": f["op_id"]}
        if "api_puerto" in prm:
            return self._ajustar_api_puerto(ctx, p, prm["api_puerto"])
        if "retencion_dias" in prm:
            antes = dias_retencion(p)
            self.x("UPDATE punto SET retencion_dias=?, actualizado=? WHERE pid=?",
                   (prm["retencion_dias"], ahora(), pid))
            ctx.mensaje = ("retención de %s: %d días (antes %d); la poda la aplica en su siguiente pasada"
                           % (pid, prm["retencion_dias"], antes))
            return {"recreado": [], "retencion_dias": prm["retencion_dias"]}
        cfg = config()
        directo = es_directo(p)
        if directo and prm.get("origen_ip"):
            raise ErrorOrden("INVALIDO", "%s es un punto directo: no lleva VPN, así que no tiene origen de "
                                         "VPN que fijar" % pid)
        nuevo = dict(p)
        if "redes_abonados" in prm:
            nuevo["redes"] = prm["redes_abonados"]
        for k in ("perfil", "hilos", "compat_v6", "ros_version"):
            if k in prm:
                nuevo[k] = prm[k]
        if "origen_ip" in prm:
            nuevo["origen_ip"] = prm["origen_ip"]
        # perfil/hilos cambian el compose (memoria, CPU) y las reglas: -T y recrear el contenedor.
        # Los prefijos solo tocan Suricata si cambian su HOME_NET (home_net: un prefijo público que
        # entra o sale); los privados ya están todos y solo se guardan (espejo del MikroTik y panel).
        # El HOME_NET va en el suricata.yaml montado, fuera del compose: `compose up -d` no
        # recrearía nada y Suricata seguiría con el viejo, por eso se reinicia.
        cambia_motor = any(nuevo[k] != p[k] for k in ("perfil", "hilos"))
        cambia_redes = nuevo["redes"] != p["redes"]
        cambia_home = home_net(nuevo["redes"]) != home_net(p["redes"])
        cambia_sur = cambia_motor or cambia_home
        # en un punto directo no hay OpenVPN que reconfigurar: la versión de RouterOS solo se guarda
        cambia_ros = any(nuevo[k] != p[k] for k in ("compat_v6", "ros_version"))
        cambia_vpn = cambia_ros and not directo
        cambia_fw = (nuevo.get("origen_ip") or None) != (p.get("origen_ip") or None)
        solo_prefijos = (cambia_redes or (cambia_ros and directo)) and not (cambia_sur or cambia_vpn or cambia_fw)
        recreado = []
        if not (cambia_sur or cambia_vpn or cambia_fw or cambia_redes or cambia_ros):
            ctx.mensaje = "sin cambios"
            return {"recreado": []}
        imgs = imagenes()
        sube = (PERFILES[nuevo["perfil"]]["reserva_mb"] > PERFILES[p["perfil"]]["reserva_mb"]
                or nuevo["hilos"] > p["hilos"])
        activo = p["deseado"] == "activo"
        ctx.total = ((1 if sube else 0) + (2 if cambia_motor else 1 if cambia_home else 0)
                     + (2 if cambia_vpn else 0) + (1 if cambia_fw else 0) + (2 if cambia_sur and activo else 0)
                     + (1 if solo_prefijos else 0))
        dur_T = None
        if sube:
            with ctx.paso("admisión de RAM"):
                mem = meminfo()
                dns = estado_dns(pid)
                otros = [(x["perfil"], x["hilos"], estado_dns(x["pid"]) and not es_directo(x)) for x in self.puntos() if x["pid"] != pid]
                if not cabe(otros, (nuevo["perfil"], nuevo["hilos"], dns and not es_directo(nuevo)), mem):
                    raise ErrorOrden("CONFLICTO", "no cabe el perfil %s" % nuevo["perfil"],
                                     {"caben": caben(otros, mem, dns, disposicion(cfg.pool)["n_max"])})
        if nuevo["hilos"] != p["hilos"]:
            nuevo["cpuset_suricata"] = cpuset_suricata(ncpu(), nuevo["hilos"], self._ocupadas(excluir=pid))
        imagen = p.get("imagen_suricata") or imgs["suricata"]
        # QA O-02 (2026-11-14): vuelta atrás como en o_reconfigurar. Antes, si fallaba algo despues de
        # escribir (recrear Suricata, salud, openvpn, firewall), el punto se quedaba con los ficheros y
        # los datos nuevos a medias y sin servicio. Se guarda lo de antes y `hecho` dice que se llegó
        # a tocar: deshacer solo repone y reinicia eso (un -T fallido no reinicia nada).
        base = ruta("/srv/ids/puntos/%s" % pid)
        actuales = {}
        for nombre, rel, _ in self.FICHEROS_RECONFIGURAR:
            try:
                actuales[nombre] = (base / rel).read_text(encoding="utf-8")
            except OSError:
                actuales[nombre] = None
        hecho = set()

        def deshacer():
            if hecho & {"ficheros", "datos"}:
                for nombre, rel, modo in self.FICHEROS_RECONFIGURAR:
                    if actuales[nombre] is None:
                        if (base / rel).exists():
                            (base / rel).unlink()
                    else:
                        escribir_atomico(base / rel, actuales[nombre], modo=modo)
                with self.tx() as db:
                    db.execute("UPDATE punto SET perfil=?, hilos=?, redes=?, compat_v6=?, ros_version=?, "
                               "origen_ip=?, cpuset_suricata=?, actualizado=? WHERE pid=?",
                               (p["perfil"], p["hilos"], json.dumps(p["redes"]), p["compat_v6"],
                                p["ros_version"], p.get("origen_ip"), p.get("cpuset_suricata"), ahora(), pid))
                ctx.registrar("vuelta atrás: ficheros y datos del punto de antes")
            if "firewall" in hecho:
                self.regenerar_fw()
                ctx.registrar("vuelta atrás: firewall de antes")
            if not activo or not hecho & {"openvpn", "suricata"}:
                return
            try:
                if "openvpn" in hecho:
                    ejecutar_ok(["docker", "exec", nombres_contenedores(pid)["vpn"], "/command/s6-svc", "-r",
                                 "/run/service/openvpn"], timeout=60)
                if "suricata" in hecho:
                    if cambia_motor:
                        ejecutar_ok(compose_args(pid, "up", "-d", "--pull", "never", "--force-recreate",
                                                 "suricata"), timeout=600)
                    else:
                        self._reiniciar_suricata(pid)
                self._esperar_tolerante(ctx, list(nombres_contenedores(pid).values()), limite_salud(None))
            except ErrorOrden as e:
                self._volcar_logs(ctx, pid)
                self._marcar_error(pid, "ajustar: falló y lo anterior tampoco quedó sano: %s" % e.mensaje)
                raise
            ctx.registrar("lo anterior vuelve a estar en marcha")
        ctx.deshacer = deshacer
        if cambia_motor:
            with ctx.paso("suricata.yaml + -T"):
                info_tmpl = plantilla_suricata(imagen)
                t0 = time.monotonic()
                self.validar_T(imagen, "/reglas/current/%s" % PERFILES[nuevo["perfil"]]["reglas"],
                               nuevo["perfil"], info_tmpl, self.reserva_T([nuevo["perfil"]]), pid)
                dur_T = time.monotonic() - t0
                hecho.add("ficheros")
                self.escribir_yaml(nuevo, imagen, info_tmpl)
            with ctx.paso("compose.yml"):
                self.escribir_compose(nuevo, {"vpn": p.get("imagen_vpn") or imgs["vpn"], "suricata": imagen, "dns": imgs.get("dns")},
                                      cfg.version)
        elif cambia_home:
            # sin -T: valida con un HOME_NET fijo (validar_T) y no probaría las redes nuevas
            with ctx.paso("suricata.yaml"):
                hecho.add("ficheros")
                self.escribir_yaml(nuevo, imagen)

        def guardar():
            hecho.add("datos")
            with self.tx() as db:
                db.execute("UPDATE punto SET perfil=?, hilos=?, redes=?, compat_v6=?, ros_version=?, origen_ip=?, "
                           "cpuset_suricata=?, actualizado=? WHERE pid=?",
                           (nuevo["perfil"], nuevo["hilos"], json.dumps(nuevo["redes"]), nuevo["compat_v6"],
                            nuevo["ros_version"], nuevo.get("origen_ip"), nuevo.get("cpuset_suricata"),
                            ahora(), pid))
        if solo_prefijos:
            with ctx.paso("guardar prefijos (Suricata sin reiniciar)" if cambia_redes else "guardar"):
                guardar()
            ctx.mensaje = ("prefijos guardados; Suricata no se reinicia: ya analiza todas las redes "
                           "privadas y CGNAT" if cambia_redes else
                           "guardado; un punto directo no tiene VPN que reiniciar")
            return {"recreado": []}
        guardar()
        if cambia_vpn:
            with ctx.paso("server.conf"):
                hecho.add("ficheros")
                escribir_atomico(ruta("/srv/ids/puntos/%s/vpn/server.conf" % pid),
                                 render_server_conf(pid, p["tun_red"], nuevo["ros_version"], nuevo["compat_v6"], redes_por_defecto(cfg)),
                                 modo=0o644)
            with ctx.paso("reiniciar openvpn"):
                if p["deseado"] == "activo":
                    hecho.add("openvpn")
                    ejecutar_ok(["docker", "exec", nombres_contenedores(pid)["vpn"], "/command/s6-svc", "-r",
                                 "/run/service/openvpn"], timeout=60)
            recreado.append("openvpn")
        if cambia_fw:
            with ctx.paso("firewall"):
                hecho.add("firewall")
                self.regenerar_fw()
            recreado.append("firewall")
        if cambia_sur and activo:
            hecho.add("suricata")
            if cambia_motor:
                # --force-recreate: recreado de verdad aunque Docker no viera diferencias (el yaml
                # montado no cuenta); la vpn no se toca (solo se levanta si no estuviera)
                with ctx.paso("recrear suricata"), self._logs_si_falla(ctx, pid):
                    ejecutar_ok(compose_args(pid, "up", "-d", "--pull", "never", "--force-recreate", "suricata"),
                                timeout=600)
            else:
                # el mismo reinicio que reglas y punto.reiniciar: Suricata relee el yaml al arrancar.
                # reload-rules no vale: no está comprobado que relea las variables (HOME_NET)
                with ctx.paso("reiniciar suricata"), self._logs_si_falla(ctx, pid):
                    self._reiniciar_suricata(pid)
            with ctx.paso("esperar salud"):
                self._salud_o_error(ctx, pid, list(nombres_contenedores(pid).values()), limite_salud(dur_T))
            recreado.append("suricata")
        ctx.deshacer = None          # todo sano: lo de después (comandos) ya no deshace el ajuste
        datos = {"recreado": recreado}
        if cambia_vpn:
            datos["comandos"] = self.comandos(self.punto(pid), cfg.nombre_dns)
        ctx.mensaje = "ajustado: " + (", ".join(recreado) or "solo configuración")
        return datos

    # ficheros que reescribe punto.reconfigurar: (ruta dentro de puntos/<pid>, modo)
    FICHEROS_RECONFIGURAR = (("server.conf", "vpn/server.conf", 0o644),
                             ("suricata.yaml", "suricata/suricata.yaml", 0o644),
                             ("compose.yml", "compose.yml", 0o600))

    def _ajustar_api_puerto(self, ctx, p, puerto):
        """punto.ajustar con api_puerto (2026-10-20): 8729 (API-SSL) u 8728 (API sin SSL). El puerto
        va en el compose (API_PUERTO: el relé y la tabla ids_punto del contenedor vpn), así que se
        guarda y se hace un reconfigurar, que reescribe el compose, recrea los dos contenedores y, si
        algo falla, vuelve a los ficheros de antes; aquí se devuelve también el puerto de antes."""
        pid = p["pid"]
        anterior = int(p.get("api_puerto") or 8729)
        if anterior == puerto:
            ctx.mensaje = "sin cambios: la API ya va por el %d" % puerto
            return {"recreado": [], "api_puerto": puerto}
        if puerto not in PUERTOS_API_FIJOS and not imagen_admite_api_libre(imagenes()["vpn"]):
            raise ErrorOrden("CONFLICTO", "la imagen vpn de este servidor solo admite la API en 8729 u 8728 (es "
                                          "anterior): vuelve a ejecutar install.sh para traer la nueva y repite")
        self.x("UPDATE punto SET api_puerto=?, actualizado=? WHERE pid=?", (puerto, ahora(), pid))
        try:
            r = self.o_reconfigurar(ctx, {"pid": pid})
        except BaseException:
            self.x("UPDATE punto SET api_puerto=?, actualizado=? WHERE pid=?", (anterior, ahora(), pid))
            raise
        ctx.mensaje = "API del MikroTik por el puerto %d; %s" % (puerto, ctx.mensaje)
        return dict(r, api_puerto=puerto)

    def o_reconfigurar(self, ctx, prm):
        """punto.reconfigurar (revisión O3/R1): lleva un punto creado con plantillas o imágenes
        anteriores a lo de ahora. Reescribe server.conf, suricata.yaml y compose.yml con las
        plantillas ACTUALES (los datos del punto no cambian), lo pasa a las imágenes vpn y
        suricata de imagenes.json, recrea los dos contenedores y espera la salud (la tolerante del
        apartado A). Antes guarda lo que había (en puntos/<pid>/reconfigurar.anterior/ y en
        memoria); si algo falla, vuelve a esos ficheros e imágenes, recrea y deja el motivo en el
        mensaje (REVERTIDA). Si todo está ya al día no toca nada y lo dice. Un punto parado solo
        recibe los ficheros: se aplican al arrancar."""
        p = self._p_o_noexiste(prm["pid"])
        pid = p["pid"]
        if p["estado"] in ("creando", "borrando"):
            raise ErrorOrden("CONFLICTO", "%s está en %s" % (pid, p["estado"]))
        cfg = config()
        imgs = imagenes()
        base = ruta("/srv/ids/puntos/%s" % pid)
        nombres = list(nombres_contenedores(pid).values())
        activo = p["deseado"] == "activo"
        ctx.total = 1
        with ctx.paso("comparar"):
            faltan = imagenes_ausentes(imgs)
            if faltan:
                raise ErrorOrden("FALLO", "falta la imagen %s: «docker pull %s» (o vuelve a ejecutar install.sh)"
                                 % (", ".join(faltan), faltan[0]))
            nuevo = dict(p, imagen_vpn=imgs["vpn"], imagen_suricata=imgs["suricata"])
            info_tmpl = plantilla_suricata(imgs["suricata"])
            # un punto directo no tiene server.conf (None: ni se compara ni se escribe)
            textos = {"server.conf": None if es_directo(p) else
                      render_server_conf(pid, p["tun_red"], p["ros_version"], p["compat_v6"], redes_por_defecto(cfg)),
                      "suricata.yaml": self.render_yaml(nuevo, imgs["suricata"], info_tmpl),
                      "compose.yml": render_compose(nuevo, imgs, cfg.version, ncpu(), raiz_host=raiz())}
            actuales = {}
            for nombre, rel, _ in self.FICHEROS_RECONFIGURAR:
                try:
                    actuales[nombre] = (base / rel).read_text(encoding="utf-8")
                except OSError:
                    actuales[nombre] = None
            cambios = [nombre for nombre, _, _ in self.FICHEROS_RECONFIGURAR
                       if textos[nombre] is not None and textos[nombre] != actuales[nombre]]
            cambios += ["imagen %s" % parte for parte in ("vpn", "suricata")
                        if (p.get("imagen_%s" % parte) or "") != imgs[parte]]
        if not cambios:
            ctx.mensaje = "ya al día: la configuración y las imágenes del punto son las actuales"
            return {"recreado": [], "cambios": []}
        validar = "suricata.yaml" in cambios or "imagen suricata" in cambios
        ctx.total = 1 + (1 if validar else 0) + 2 + (2 if activo else 0)
        ctx.registrar("cambia: " + ", ".join(cambios))
        dur_T = None
        if validar:
            # la imagen nueva con las reglas actuales, antes de tocar nada
            with ctx.paso("suricata -T"):
                t0 = time.monotonic()
                self.validar_T(imgs["suricata"], "/reglas/current/%s" % PERFILES[p["perfil"]]["reglas"],
                               p["perfil"], info_tmpl, self.reserva_T(), pid)
                dur_T = time.monotonic() - t0
        anteriores = {"vpn": p.get("imagen_vpn"), "suricata": p.get("imagen_suricata")}
        with ctx.paso("respaldo"):
            guarda = base / "reconfigurar.anterior"
            if guarda.exists():
                borrar_arbol(guarda)
            asegurar_dir(guarda, 0o700)
            for nombre, txt in actuales.items():
                if txt is not None:
                    escribir_atomico(guarda / nombre, txt, modo=0o600)
            escribir_atomico(guarda / "imagenes.json", canon(anteriores) + "\n", modo=0o600)
            ctx.registrar("respaldo de lo anterior en %s" % guarda)

        def deshacer():
            for nombre, rel, modo in self.FICHEROS_RECONFIGURAR:
                if actuales[nombre] is None:
                    if (base / rel).exists():
                        (base / rel).unlink()
                else:
                    escribir_atomico(base / rel, actuales[nombre], modo=modo)
            self.x("UPDATE punto SET imagen_vpn=?, imagen_suricata=?, actualizado=? WHERE pid=?",
                   (anteriores["vpn"], anteriores["suricata"], ahora(), pid))
            ctx.registrar("vuelta atrás: ficheros e imágenes de antes")
            if not activo:
                return
            try:
                ejecutar_ok(compose_args(pid, "up", "-d", "--pull", "never", "--force-recreate"), timeout=600)
                self._esperar_tolerante(ctx, nombres, limite_salud(None))
            except ErrorOrden as e:
                self._volcar_logs(ctx, pid)
                self._marcar_error(pid, "reconfigurar: falló y lo anterior tampoco quedó sano: %s" % e.mensaje)
                raise
            ctx.registrar("lo anterior vuelve a estar en marcha")
        ctx.deshacer = deshacer
        with ctx.paso("escribir"):
            for nombre, rel, modo in self.FICHEROS_RECONFIGURAR:
                if nombre in cambios:
                    escribir_atomico(base / rel, textos[nombre], modo=modo)
            self.x("UPDATE punto SET imagen_vpn=?, imagen_suricata=?, actualizado=? WHERE pid=?",
                   (imgs["vpn"], imgs["suricata"], ahora(), pid))
        recreado = []
        if activo:
            # --force-recreate: server.conf y suricata.yaml van montados y un `up -d` sin cambios en
            # el compose no reiniciaría nada; la vpn y suricata juntos (comparten netns)
            with ctx.paso("recrear"), self._logs_si_falla(ctx, pid):
                ejecutar_ok(compose_args(pid, "up", "-d", "--pull", "never", "--force-recreate"), timeout=600)
            with ctx.paso("esperar salud"), self._logs_si_falla(ctx, pid):
                self._esperar_tolerante(ctx, nombres, limite_salud(dur_T))
            recreado = ["vpn", "suricata"]
            self._marcar_activo(pid)
        ctx.deshacer = None
        if activo:
            self.comprobar_netns(pid)
        ctx.mensaje = "reconfigurado (%s)%s" % (", ".join(cambios), "" if activo else
                                                 "; el punto está parado: se aplica al arrancar")
        return {"recreado": recreado, "cambios": cambios}

    def o_redes_migrar(self, ctx, prm):
        cfg = config()
        if cfg.pool.prefixlen != 24:
            raise ErrorOrden("INVALIDO", "POOL_DOCKER sigue siendo el heredado: ejecuta install.sh")
        redes = disposicion(cfg.pool)
        puntos = self.puntos()
        excedidos = ["%s (N=%d)" % (p["pid"], p["n"]) for p in puntos if p["n"] > redes["n_max"]]
        if excedidos:
            raise ErrorOrden("CONFLICTO", "puntos fuera del reparto: " + ", ".join(excedidos))
        pendientes = [p for p in puntos if p["subred"] != redes["subred"](p["n"])]
        core = ruta(CORE_COMPOSE)
        inspeccion = ejecutar(["docker", "network", "inspect", CORE_PROYECTO], timeout=60)
        if inspeccion.rc:
            if "no such network" not in inspeccion.err.lower():
                raise ErrorOrden("FALLO", "no se pudo consultar la red del núcleo: " + inspeccion.err.strip())
            core_cambiar = core.exists()
        else:
            try:
                datos = json.loads(inspeccion.out)
                subredes = [x.get("Subnet") for x in datos[0]["IPAM"]["Config"]]
            except (ValueError, KeyError, IndexError, TypeError) as e:
                raise ErrorOrden("FALLO", "respuesta inválida al consultar la red del núcleo") from e
            core_cambiar = redes["panel_red"] not in subredes
        if not pendientes and not core_cambiar:
            ctx.mensaje = "nada que migrar"
            return {"migrados": []}
        imgs = imagenes()
        copia_db = ruta("/srv/ids/estado/orq.db.antes-redes")
        with self._db_lock:
            with sqlite3.connect(str(copia_db)) as respaldo:
                self.db.backup(respaldo)
        ctx.total = len(pendientes) + int(core_cambiar)
        migrados = []
        for p in pendientes:
            pid = p["pid"]
            with ctx.paso("Red de %s" % pid):
                path = ruta("/srv/ids/puntos/%s/compose.yml" % pid)
                copia = path.with_name(path.name + ".antes-redes")
                shutil.copy2(path, copia)
                nuevo = dict(p, subred=redes["subred"](p["n"]))
                activo = p.get("deseado") == "activo"
                propias = dict(imgs, vpn=p.get("imagen_vpn") or imgs["vpn"],
                               suricata=p.get("imagen_suricata") or imgs["suricata"])
                try:
                    ejecutar_ok(compose_args(pid, "down"), timeout=300)
                    self.escribir_compose(nuevo, propias, cfg.version)
                    self.x("UPDATE punto SET subred=? WHERE pid=?", (nuevo["subred"], pid))
                    # un punto parado se queda parado: su red se crea al arrancarlo
                    if activo:
                        ejecutar_ok(compose_args(pid, "up", "-d", "--pull", "never"), timeout=300)
                except (OSError, ErrorOrden, sqlite3.Error) as e:
                    try:
                        ejecutar_ok(compose_args(pid, "down"), timeout=300)
                    except (OSError, ErrorOrden) as restauracion:
                        ctx.registrar("%s: no se pudo parar la red nueva: %s" % (pid, restauracion))
                    try:
                        shutil.copy2(copia, path)
                        self.x("UPDATE punto SET subred=? WHERE pid=?", (p["subred"], pid))
                        if activo:
                            ejecutar_ok(compose_args(pid, "up", "-d", "--pull", "never"), timeout=300)
                    except (OSError, ErrorOrden, sqlite3.Error) as restauracion:
                        ctx.registrar("%s: falló la restauración: %s" % (pid, restauracion))
                    raise ErrorOrden("FALLO", "%s: no se pudo migrar la red: %s" % (pid, e)) from e
                migrados.append(pid)
        if core_cambiar:
            with ctx.paso("Red del núcleo"):
                copia = core.with_name(core.name + ".antes-redes")
                shutil.copy2(core, copia)
                try:
                    texto = render_core(cfg, imgs["panel"], cfg.version, raiz_host=raiz(), imagen_web=imgs.get("web"))
                    ejecutar_ok(core_compose_args("down"), timeout=300)
                    escribir_atomico(core, texto, modo=0o600)
                    ejecutar_ok(core_compose_args("up", "-d", "--pull", "never"), timeout=300)
                except (OSError, ErrorOrden) as e:
                    try:
                        ejecutar_ok(core_compose_args("down"), timeout=300)
                    except (OSError, ErrorOrden) as restauracion:
                        ctx.registrar("núcleo: no se pudo parar la red nueva: %s" % restauracion)
                    try:
                        shutil.copy2(copia, core)
                        ejecutar_ok(core_compose_args("up", "-d", "--pull", "never"), timeout=300)
                    except (OSError, ErrorOrden) as restauracion:
                        ctx.registrar("núcleo: falló la restauración: %s" % restauracion)
                    raise ErrorOrden("FALLO", "no se pudo migrar la red del núcleo: %s" % e) from e
                migrados.append(CORE_PROYECTO)
        ctx.mensaje = "redes migradas: " + ", ".join(migrados)
        return {"migrados": migrados}

    def o_dns_clientes(self, ctx, prm):
        cfg = config()
        redes = redes_por_defecto(cfg)
        imgs = imagenes()
        puntos = self.puntos() if prm.get("todos") else [self._p_o_noexiste(prm["pid"])]
        if not prm.get("todos") and es_directo(puntos[0]):
            raise ErrorOrden("INVALIDO", "%s es un punto directo: no tiene VPN" % puntos[0]["pid"])
        puntos = [p for p in puntos if not es_directo(p)]
        ctx.total = len(puntos)
        cambiados = []
        for p in puntos:
            pid = p["pid"]
            with ctx.paso("DNS de clientes en %s" % pid):
                if p["estado"] in ("creando", "borrando"):
                    raise ErrorOrden("CONFLICTO", "%s está en %s" % (pid, p["estado"]))
                usuario = p.get("usuario") or ""
                if not RE_USUARIO.fullmatch(usuario):
                    raise ErrorOrden("FALLO", "%s no tiene un usuario VPN válido" % pid)
                base = ruta("/srv/ids/puntos/%s" % pid)
                imagen_anterior = p.get("imagen_vpn")
                propias = dict(imgs, vpn=imgs["vpn"],
                               suricata=p.get("imagen_suricata") or imgs["suricata"])
                dns = estado_dns(pid)
                textos = {
                    base / "vpn" / "ccd" / usuario: render_ccd(p["mk"], redes),
                    base / "vpn" / "server.conf": render_server_conf(
                        pid, p["tun_red"], p["ros_version"], p["compat_v6"], redes),
                    base / "compose.yml": render_compose(p, propias, cfg.version, ncpu(),
                                                        raiz_host=raiz(), dns_activo=dns),
                }
                escritos = []
                vpn_reiniciada = False
                recreacion_iniciada = False
                imagen_guardada = False
                partes = list(nombres_contenedores(pid).values())
                if dns:
                    partes.append("ids-%s-dns" % pid)
                try:
                    anteriores = {path: path.read_bytes() for path in textos}
                    cambios = [path for path, texto in textos.items()
                               if anteriores[path] != texto.encode("utf-8")]
                    imagen_cambia = imagen_anterior != imgs["vpn"]
                    recrear = base / "compose.yml" in cambios or imagen_cambia
                    if not cambios and not imagen_cambia:
                        ctx.registrar("%s: ya al día" % pid)
                        continue
                    for path in cambios:
                        shutil.copy2(path, path.with_name(path.name + ".antes-dns-clientes"))
                    for path in cambios:
                        info = path.stat()
                        escribir_atomico(path, textos[path], modo=stat.S_IMODE(info.st_mode),
                                         uid=info.st_uid, gid=info.st_gid)
                        escritos.append(path)
                    if imagen_cambia:
                        self.x("UPDATE punto SET imagen_vpn=?, actualizado=? WHERE pid=?",
                               (imgs["vpn"], ahora(), pid))
                        imagen_guardada = True
                    if p["deseado"] == "activo":
                        if recrear:
                            recreacion_iniciada = True
                            ejecutar_ok(compose_args(pid, "up", "-d", "--pull", "never", "--force-recreate"),
                                        timeout=600)
                            self._esperar_tolerante(ctx, partes, limite_salud(None))
                        else:
                            vpn_reiniciada = True
                            ejecutar_ok(["docker", "exec", nombres_contenedores(pid)["vpn"],
                                         "/command/s6-svc", "-r", "/run/service/openvpn"], timeout=60)
                except (OSError, ErrorOrden) as e:
                    # Restaurar permite reintentar también si falló la aplicación en Docker.
                    for path in escritos:
                        copia = path.with_name(path.name + ".antes-dns-clientes")
                        if copia.exists():
                            shutil.copy2(copia, path)
                    if imagen_guardada:
                        self.x("UPDATE punto SET imagen_vpn=?, actualizado=? WHERE pid=?",
                               (imagen_anterior, ahora(), pid))
                    if recreacion_iniciada:
                        try:
                            ejecutar_ok(compose_args(pid, "up", "-d", "--pull", "never", "--force-recreate"),
                                        timeout=600)
                            self._esperar_tolerante(ctx, partes, limite_salud(None))
                        except (OSError, ErrorOrden) as restauracion:
                            self._marcar_error(pid, "dns-clientes: no se pudo restaurar el punto: %s" % restauracion)
                            ctx.registrar("%s: no se pudo restaurar el punto: %s" % (pid, restauracion))
                    if vpn_reiniciada:
                        try:
                            ejecutar_ok(["docker", "exec", nombres_contenedores(pid)["vpn"],
                                         "/command/s6-svc", "-r", "/run/service/openvpn"], timeout=60)
                        except (OSError, ErrorOrden) as restauracion:
                            ctx.registrar("%s: no se pudo recargar OpenVPN restaurado: %s" %
                                          (pid, restauracion))
                    raise ErrorOrden("FALLO", "%s: no se pudo aplicar DNS de clientes: %s" % (pid, e)) from e
                cambiados.append(pid)
                ctx.registrar("%s: archivos actualizados%s" %
                              (pid, "" if p["deseado"] == "activo" else "; se aplican al arrancar"))
        ctx.mensaje = ("DNS de clientes actualizado: " + ", ".join(cambiados) if cambiados
                       else "DNS de clientes: ya al día")
        return {"actualizados": cambiados}

    def o_regenerar(self, ctx, prm):
        """Clave VPN nueva. Si el certificado de servidor del punto es de antes de VPN-01 (sin
        NOMBRE_DNS), se renueva también y se reinicia OpenVPN para que lo cargue: el script nuevo
        lleva verify-server-certificate=yes y el MikroTik rechazaría el viejo."""
        p = self._p_o_noexiste(prm["pid"])
        pid = p["pid"]
        if es_directo(p):
            raise ErrorOrden("INVALIDO", "%s es un punto directo: no tiene VPN ni clave que regenerar" % pid)
        cfg = config()
        # C4: antes de tocar el certificado o la clave: con una CA que no sirve para el script, la
        # orden fallaba al final con la clave nueva ya escrita y sin entregar
        self._validar_ca(si_existe=True)
        clave = nueva_clave()
        renovar = not cert_lleva_nombre(ruta("/srv/ids/puntos/%s/vpn/server.crt" % pid), cfg.nombre_dns)
        ctx.total = 3 if renovar else 2
        if renovar:
            with ctx.paso("certificado"):
                self.instalar_cert(pid, cfg.nombre_dns)
                self._validar_ca()
        with ctx.paso("usuarios"):
            usuario = p["usuario"] or nuevo_usuario()
            self.escribir_usuarios(p, usuario, clave)
            ccd = ruta("/srv/ids/puntos/%s/vpn/ccd/%s" % (pid, usuario))
            if not ccd.exists():
                escribir_atomico(ccd, render_ccd(p["mk"], redes_por_defecto(cfg)), modo=0o644)
            self.x("UPDATE punto SET usuario=?, actualizado=? WHERE pid=?", (usuario, ahora(), pid))
            self.guardar_clave_vpn(pid, clave)
        if renovar:
            # reiniciar OpenVPN corta también la sesión (lo que hace el `kill` de abajo); un punto
            # parado carga el certificado nuevo al arrancar
            with ctx.paso("reiniciar openvpn"):
                if p["deseado"] == "activo":
                    try:
                        ejecutar_ok(["docker", "exec", nombres_contenedores(pid)["vpn"], "/command/s6-svc",
                                     "-r", "/run/service/openvpn"], timeout=60)
                        ctx.registrar("certificado renovado: openvpn reiniciado")
                    except ErrorOrden as e:
                        # la clave nueva ya está escrita: no se pierde por esto (se entrega igual)
                        ctx.registrar("no se pudo reiniciar openvpn: %s" % e.mensaje)
                        ctx.aviso = ("certificado renovado, pero OpenVPN no se reinició: "
                                     "ids-orq punto reiniciar %s --parte vpn" % pid)
                else:
                    ctx.registrar("certificado renovado: el punto está parado, se carga al arrancar")
        else:
            with ctx.paso("desconectar sesión"):
                try:
                    ctx.registrar(openvpn_kill(pid, usuario))
                except Exception as e:  # noqa: BLE001 - sin sesión o sin socket: no es un fallo
                    ctx.registrar("management: %s" % e)
        p = self.punto(pid)
        ctx.mensaje = "credencial regenerada" + (" y certificado del servidor renovado" if renovar else "")
        return self._datos_punto(p, clave=clave)

    def o_threshold(self, ctx, prm):
        """punto.threshold (CONTRATO-F2 §6): escribe el threshold.config del punto (ya validado
        línea a línea) y recarga Suricata sin cortar el espejo (`reload-rules` por el socket de
        control); si la recarga falla, reinicia el contenedor `suricata`. Si tampoco queda sano,
        se vuelve al threshold anterior (que estaba en marcha), se reinicia otra vez y la orden
        acaba REVERTIDA con el aviso THRESHOLD-FALLIDO en estado.json."""
        p = self._p_o_noexiste(prm["pid"])
        pid = p["pid"]
        if p["estado"] == "borrando":
            raise ErrorOrden("CONFLICTO", "%s se está dando de baja" % pid)
        # varias exclusiones seguidas: solo cuenta la última (las anteriores no recargan nada)
        siguiente = self.q1("SELECT op_id FROM op WHERE estado='pendiente' AND orden='punto.threshold' "
                            "AND pid=? ORDER BY seq LIMIT 1", (pid,))
        if siguiente is not None:
            ctx.mensaje = "sustituida por una orden posterior (%s)" % siguiente["op_id"]
            return {"aplicado": False, "sustituida_por": siguiente["op_id"]}
        dest = ruta("/srv/ids/puntos/%s/suricata/threshold.config" % pid)
        guardado = ruta("/srv/ids/puntos/%s/threshold.anterior" % pid)
        contenido = prm["contenido"]
        ctx.total = 3
        with ctx.paso("escribir threshold.config"):
            try:
                previo = dest.read_text(encoding="utf-8")
            except OSError:
                previo = render_threshold(pid)
            if previo == contenido:
                ctx.mensaje = "sin cambios"
                return {"aplicado": False, "sha256": sha256_txt(contenido)}
            escribir_atomico(guardado, previo, modo=0o600)
            escribir_atomico(dest, contenido, modo=0o644)
        sur = nombres_contenedores(pid)["suricata"]
        if p["deseado"] != "activo" or (docker_inspect([sur]).get(sur) or {}).get("estado") != "running":
            # parado o pausado: no se levanta por esto; Suricata lo leerá al arrancar
            ctx.mensaje = "escrito; se aplicará cuando arranque suricata"
            self._threshold_fallido.pop(pid, None)
            return {"aplicado": True, "recarga": "al arrancar", "sha256": sha256_txt(contenido)}

        def deshacer():
            escribir_atomico(dest, previo, modo=0o644)
            self._threshold_fallido[pid] = {"ts": ahora(), "mensaje": "threshold rechazado: sigue el anterior"}
            self._reiniciar_suricata(pid)
            self.esperar_salud([sur])
            if p["deseado"] == "activo":
                self._marcar_activo(pid)
        ctx.deshacer = deshacer
        recarga = "reload-rules"
        with ctx.paso("recargar reglas"):
            try:
                # responde al terminar de cargar las reglas: con ET Open entero son decenas de segundos, y
                # con el plazo normal se daba por fallida y se reiniciaba (cortando el espejo)
                suricata_comando(pid, "reload-rules", timeout=RECARGA_REGLAS_S)
            except Exception as e:  # noqa: BLE001 - socket ausente, NOK o timeout: se reinicia
                ctx.registrar("reload-rules falló: %s; se reinicia suricata" % getattr(e, "mensaje", e))
                recarga = "reinicio"
        if recarga == "reinicio":
            with ctx.paso("reiniciar suricata"):
                self._reiniciar_suricata(pid)
            with ctx.paso("esperar salud"):
                self._salud_o_error(ctx, pid, [sur])
        ctx.deshacer = None
        self._threshold_fallido.pop(pid, None)
        ctx.mensaje = "threshold aplicado (%s)" % recarga
        return {"aplicado": True, "recarga": recarga, "sha256": sha256_txt(contenido)}

    @staticmethod
    def _release_comercial(carpeta):
        try:
            return json.loads((carpeta / "MANIFEST.json").read_text(encoding="utf-8")).get("edicion") == EDICIONES[1]
        except (OSError, ValueError, AttributeError):
            return False

    def o_reglas(self, ctx, prm):
        imgs = imagenes()
        imagen = imgs["suricata"]
        base = ruta("/srv/ids/reglas")
        asegurar_dir(base, 0o755)
        asegurar_dir(base / "releases", 0o755)
        asegurar_dir(base / "cache", 0o755)
        edicion = config().entorno_edicion()
        creada = None
        if prm.get("sin_descarga"):
            ts = leer_reglas()["current"]
            if not ts:
                raise ErrorOrden("FALLO", "no hay release actual que revalidar")
            if edicion and not self._release_comercial(base / "releases" / ts):
                raise ErrorOrden("FALLO", "la release actual no es de la edición comercial: actualiza con descarga")
        else:
            ts = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
            with ctx.paso("descargar"):
                creada = base / "releases" / ts
                contenedor = "ids-reglas-%s" % ts
                # --imagen: la referencia por digest de imagenes.json queda en el MANIFEST.json
                r = ejecutar(["docker", "run", "--pull", "never", "--rm", "--name", contenedor,
                              "--network", "bridge", "--read-only", "--tmpfs", "/tmp:size=512m",
                              "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
                              "--memory", "1g", "--memory-swap", "1g",
                              "-v", "%s:/reglas" % host_str("/srv/ids/reglas"),
                              *[x for k, v in edicion.items() for x in ("-e", "%s=%s" % (k, v))],
                              "--entrypoint", "/usr/local/bin/ids-reglas", imagen,
                              "descargar", "--ts", ts, "--imagen", imagen], timeout=3600)
                if r.rc == 124:
                    # El timeout mata el cliente docker, no el contenedor: seguiría escribiendo
                    # en la release mientras se borra.
                    ctx.registrar("tiempo agotado: docker rm -f %s" % contenedor)
                    ejecutar(["docker", "rm", "-f", contenedor], timeout=60)
                ultima = (r.out.strip().splitlines() or [""])[-1]
                try:
                    resumen = json.loads(ultima)
                except ValueError:
                    resumen = {}
                if r.rc != 0 or resumen.get("ok") is not True or not (creada / "LISTO").exists():
                    if creada.exists():
                        borrar_arbol(creada)
                    raise FalloCmd(["ids-reglas"], r.rc, r.out, r.err)
                ctx.registrar("release %s" % ts)
        info_tmpl = None
        perfiles = sorted({x["perfil"] for x in self.puntos()} | {"reducido", "completo"})
        reserva = max(PERFILES[x]["reserva_mb"] for x in perfiles)
        try:
            with ctx.paso("plantilla"):
                info_tmpl = plantilla_suricata(imagen)
            for pf in perfiles:
                with ctx.paso("suricata -T %s" % pf):
                    self.validar_T(imagen, "/reglas/releases/%s/%s" % (ts, PERFILES[pf]["reglas"]), pf,
                                   info_tmpl, reserva, "reglas-%s" % pf)
        except ErrorOrden:
            if creada is not None and creada.exists():
                borrar_arbol(creada)
            raise
        with ctx.paso("cambiar current"):
            tmp = base / "current.tmp"
            if tmp.is_symlink() or tmp.exists():
                tmp.unlink()
            os.symlink("releases/%s" % ts, tmp)
            os.replace(tmp, base / "current")
        fallos = []
        for p in self.puntos():
            if p["deseado"] != "activo" or p["estado"] not in ("activo", "error"):
                continue
            try:
                with ctx.paso("reiniciar %s" % p["pid"]):
                    self._reiniciar_suricata(p["pid"])
                    self.esperar_salud(list(nombres_contenedores(p["pid"]).values()))
            except ErrorOrden as e:
                fallos.append(p["pid"])
                ctx.registrar("%s: %s" % (p["pid"], e.mensaje))
        with ctx.paso("podar releases"):
            for viejo in podar_releases(base / "releases", ts):
                ctx.registrar("podada %s" % viejo)
        conteos = {}
        try:
            conteos = json.loads((base / "releases" / ts / "MANIFEST.json").read_text(encoding="utf-8")).get("reglas", {})
        except (OSError, ValueError):
            pass
        if fallos:
            raise ErrorOrden("FALLO", "reglas %s activas, pero no quedaron sanos: %s" % (ts, ", ".join(fallos)),
                             {"ts": ts, "reglas": conteos})
        ctx.mensaje = "reglas %s" % ts
        return {"ts": ts, "reglas": conteos}

    def estado_reglas(self):
        """Lo que enseña la tarjeta «Actualizaciones automáticas»: programación, próxima, última
        actualización (la última reglas.actualizar terminada, sea del timer o del panel), la
        release en uso con sus firmas y las releases guardadas."""
        prog = leer_programa_reglas()
        r = ejecutar(["systemctl", "is-enabled", REGLAS_TIMER], timeout=15)
        habilitado = (r.out or "").strip()
        if habilitado in ("enabled", "disabled"):
            prog["activo"] = habilitado == "enabled"
        rel = leer_reglas()
        ultima = None
        fila = self.q1("SELECT codigo, mensaje, fin, quien FROM op WHERE orden='reglas.actualizar' "
                       "AND estado='terminada' ORDER BY seq DESC LIMIT 1")
        if fila is not None:
            ultima = {"codigo": fila[0], "mensaje": fila[1] or "", "fin": fila[2], "quien": fila[3] or ""}
        return {"programa": dict(prog, margen_min=REGLAS_MARGEN_MIN,
                                 proxima=proxima_reglas(prog["hora"], prog["zona"]) if prog["activo"] else None),
                "current": rel["current"], "firmas": firmas_release(rel["current"]),
                "releases": list(reversed(rel["releases"]))[:5], "ultima": ultima}

    def programar_reglas(self, activo, hora):
        """reglas.programar: escribe el drop-in con la hora y enciende o apaga el timer. `enable
        --now` no reinicia un timer que ya corre: tras cambiar la hora va restart."""
        zona = _zona_reglas()
        asegurar_dir(ruta(REGLAS_DROPIN).parent, 0o755)
        escribir_atomico(ruta(REGLAS_DROPIN), dropin_reglas(hora, zona), 0o644)
        asegurar_dir(ruta(REGLAS_PROGRAMA).parent, 0o700)
        escribir_atomico(ruta(REGLAS_PROGRAMA), json.dumps({"v": 1, "activo": activo, "hora": hora,
                                                            "zona": zona, "ts": ahora()}) + "\n", 0o644)
        pasos = [["systemctl", "daemon-reload"]]
        pasos += ([["systemctl", "enable", REGLAS_TIMER], ["systemctl", "restart", REGLAS_TIMER]] if activo
                  else [["systemctl", "disable", "--now", REGLAS_TIMER]])
        for args in pasos:
            r = ejecutar(args, timeout=60)
            if r.rc != 0:
                raise ErrorOrden("FALLO", "%s: %s" % (" ".join(args[1:]), (r.err or r.out).strip()[:200]))
        return self.estado_reglas()

    def o_actualizar(self, ctx, prm):
        """sistema.actualizar (botón «Actualizar» del panel, ACTUALIZACIONES.md §4): deja el pedido
        en ACTUALIZAR_PEDIDO y arranca ids-actualizar.service, que trae esa versión firmada (o, en el
        canal de pruebas, ese commit de main) y reinicia solo lo que cambió (panel, web, DNS,
        orquestador), con respaldo y
        vuelta atrás. Los puntos no se tocan. La orden acaba al lanzar la unidad; el avance lo
        escribe la unidad en /srv/ids/run/actualizacion.json (con el op_id de esta orden) y,
        mientras corre, la cola no empieza nada (_cola_en_pausa)."""
        ctx.total = 2
        with ctx.paso("validar"):
            for f in (ACTUALIZAR_SCRIPT, "/etc/systemd/system/" + ACTUALIZAR_UNIDAD):
                if not ruta(f).is_file():
                    raise ErrorOrden("FALLO", "falta %s: este servidor no tiene el actualizador; "
                                     "instálalo desde la consola (install.sh)" % f)
            canal = config().canal
            if canal != "pruebas" and not RE_ETIQUETA.match(prm["commit"]):
                raise ErrorOrden("CONFLICTO", "este servidor es del canal %s y solo instala versiones firmadas "
                                 "(vX.Y.Z); se cambia en la consola con «ids-orq canal pruebas»" % canal)
            if unidad_en_marcha(ACTUALIZAR_UNIDAD):
                raise ErrorOrden("CONFLICTO", "ya hay una actualización en curso")
        with ctx.paso("lanzar la actualización"):
            asegurar_dir(ruta("/srv/ids/estado"), 0o700)
            escribir_atomico(ruta(ACTUALIZAR_PEDIDO),
                             json.dumps({"commit": prm["commit"], "quien": ctx.quien, "op_id": ctx.op_id,
                                         "ts": ahora()}) + "\n", modo=0o600)
            self._actualizando = ahora()
            try:
                ejecutar_ok(["systemctl", "start", "--no-block", ACTUALIZAR_UNIDAD], timeout=60)
            except FalloCmd:
                self._actualizando = None
                raise
            ctx.registrar("%s arrancada para %s" % (ACTUALIZAR_UNIDAD, prm["commit"]))
        ctx.mensaje = ("actualización lanzada: se construye y reinicia solo lo que cambió; "
                       "los puntos siguen igual")
        return {"commit": prm["commit"], "unidad": ACTUALIZAR_UNIDAD}

    def o_reconciliar(self, ctx, prm):
        levantados, huerfanos = [], []
        # el respaldo no trae datos/, run/ ni ctl/: al recuperar en un VPS nuevo las creaba Docker, de
        # root y sin el grupo del panel, y el panel no podía leer las alertas
        for p in self.puntos():
            if p["estado"] not in ("creando", "borrando"):
                self.crear_dirs(p["pid"])
        for p in self.puntos():
            if p["deseado"] != "activo" or p["estado"] in ("error", "creando", "borrando"):
                continue
            nombres = list(nombres_contenedores(p["pid"]).values())
            if estado_dns(p["pid"]) and not es_directo(p):
                nombres.append("ids-%s-dns" % p["pid"])
            info = docker_inspect(nombres)
            if all((info.get(n) or {}).get("estado") == "running" for n in nombres):
                self.comprobar_netns(p["pid"])
                continue
            try:
                with ctx.paso("levantar %s" % p["pid"]):
                    ejecutar_ok(compose_args(p["pid"], "up", "-d", "--pull", "never"), timeout=600)
                levantados.append(p["pid"])
            except ErrorOrden as e:
                ctx.registrar("%s: %s" % (p["pid"], e.mensaje))
        # el panel: Docker ya lo relanza al arrancar (unless-stopped); esto cubre un `docker stop`
        # o `docker rm` y un dockerd que no lo levantó. No se re-renderiza: eso es `panel aplicar`.
        if ruta(CORE_COMPOSE).exists():
            if (docker_inspect([PANEL_CONTENEDOR]).get(PANEL_CONTENEDOR) or {}).get("estado") != "running":
                try:
                    with ctx.paso("levantar panel"):
                        ejecutar_ok(core_compose_args("up", "-d", "--pull", "never"), timeout=300)
                    levantados.append("panel")
                except ErrorOrden as e:
                    ctx.registrar("panel: %s" % e.mensaje)
        conocidos = {p["pid"] for p in self.puntos()}
        r = ejecutar(["docker", "ps", "-a", "--filter", "label=ids-maat.punto", "--format",
                      '{{.Names}}\t{{.Label "ids-maat.punto"}}'], timeout=60)
        for linea in r.out.splitlines():
            c = linea.split("\t")
            if len(c) == 2 and c[1] not in conocidos:
                huerfanos.append(c[0])
        d = ruta("/srv/ids/puntos")
        if d.exists():
            for x in sorted(d.iterdir()):
                if x.is_dir() and RE_PID.match(x.name) and x.name not in conocidos:
                    huerfanos.append(str(x))
        ctx.mensaje = "levantados %d, huérfanos %d" % (len(levantados), len(huerfanos))
        return {"levantados": levantados, "huerfanos": huerfanos}

    def parar(self):
        self._parar.set()
        with self._cola_cv:
            self._cola_cv.notify_all()


# --------------------------------------------------------------------------------------------
# Socket del servicio
# --------------------------------------------------------------------------------------------

def uid_par(conn):
    import socket
    import struct
    cred = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    _, uid, _ = struct.unpack("3i", cred)
    return uid


def manejar_conexion(orq, conn, uids):
    try:
        try:
            uid = uid_par(conn)
        except OSError:
            uid = -1
        if uid not in uids:
            log("conexión rechazada: uid %s no autorizado" % uid)
            return
        ventana = int(time.time() // 60)
        clave = (uid, ventana)
        orq._peticiones = {k: v for k, v in orq._peticiones.items() if k[1] == ventana}
        orq._peticiones[clave] = orq._peticiones.get(clave, 0) + 1
        conn.settimeout(10)
        buf = b""
        while b"\n" not in buf and len(buf) <= MAX_MENSAJE:
            trozo = conn.recv(4096)
            if not trozo:
                break
            buf += trozo
        if orq._peticiones[clave] > MAX_PETICIONES_MIN:
            resp = {"op_id": None, "ok": False, "codigo": "INVALIDO", "mensaje": "demasiadas peticiones",
                    "datos": {}}
        elif len(buf) > MAX_MENSAJE:
            resp = {"op_id": None, "ok": False, "codigo": "INVALIDO", "mensaje": "mensaje demasiado grande",
                    "datos": {}}
        else:
            try:
                pet = json.loads(buf.split(b"\n", 1)[0].decode("utf-8"))
            except ValueError:
                pet = None
            try:
                resp = orq.atender(pet, uid)
            except Exception as e:  # noqa: BLE001 - siempre hay respuesta; nunca se cierra mudo (A-23)
                log("atender: %r" % e)
                resp = {"op_id": None, "ok": False, "codigo": "INVALIDO",
                        "mensaje": "petición no válida", "datos": {}}
        conn.sendall((json.dumps(resp, ensure_ascii=False) + "\n").encode("utf-8"))
    except OSError as e:
        log("conexión: %s" % e)
    finally:
        try:
            conn.close()
        except OSError:
            pass


def servir(orq, ruta_sock=None, uids=(0, UID_PANEL), detener=None, listo=None):
    import socket
    detener = detener or orq._parar
    path = Path(ruta_sock) if ruta_sock else ruta("/run/ids-orq/orq.sock")
    if not ruta_sock:
        asegurar_dir(path.parent, 0o750, 0, GID_PANEL)
    if path.exists() or path.is_symlink():
        path.unlink()
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.bind(str(path))
    _chmod(path, 0o660)
    _chown(path, 0, GID_PANEL)
    s.listen(16)
    s.settimeout(0.5)
    if listo is not None:
        listo.set()
    try:
        while not detener.is_set():
            try:
                conn, _ = s.accept()
            except socket.timeout:
                continue
            threading.Thread(target=manejar_conexion, args=(orq, conn, set(uids)), daemon=True).start()
    finally:
        s.close()
        try:
            path.unlink()
        except OSError:
            pass


class SinServicio(Exception):
    pass


def llamar(pet, ruta_sock=None, timeout=60):
    import socket
    if not hasattr(socket, "AF_UNIX"):
        raise SinServicio("AF_UNIX no disponible")
    path = Path(ruta_sock) if ruta_sock else ruta("/run/ids-orq/orq.sock")
    if not path.exists():
        raise SinServicio("no existe %s" % path)
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect(str(path))
        s.sendall((json.dumps(pet) + "\n").encode("utf-8"))
        buf = b""
        while b"\n" not in buf:
            trozo = s.recv(65536)
            if not trozo:
                break
            buf += trozo
    except OSError as e:
        raise SinServicio(str(e))
    finally:
        s.close()
    if not buf.strip():
        raise SinServicio("el servicio cerró la conexión (¿uid no autorizado?)")
    return json.loads(buf.decode("utf-8"))


def servicio():
    import signal
    orq = Orquestador()
    for d, modo, gid in (("/srv/ids/estado", 0o700, 0), ("/srv/ids/run", 0o750, GID_PANEL),
                         ("/srv/ids/fw", 0o700, 0), ("/srv/ids/ctl", 0o700, 0),
                         ("/srv/ids/puntos", 0o700, 0), ("/srv/ids/datos", 0o750, GID_PANEL)):
        asegurar_dir(ruta(d), modo, 0, gid)
    orq.arrancar()

    def _fin(*_):
        orq.parar()
    signal.signal(signal.SIGTERM, _fin)
    signal.signal(signal.SIGINT, _fin)
    for fn in (orq.trabajador, orq.bucle_supervision, orq.bucle_eventos, orq.bucle_compresion):
        threading.Thread(target=fn, daemon=True).start()
    log("servicio %s listo" % ORQ_VERSION)
    servir(orq)
    return 0


# --------------------------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------------------------

def _linea_paso(paso, total):
    izq = "  [%d/%s] %s " % (paso["n"], total or "?", paso["nombre"])
    res = "ok" if paso["estado"] == "ok" else "FALLO"
    extra = " (%d s)" % paso["dur_s"] if paso.get("dur_s", 0) >= 10 else ""
    det = " — %s" % paso["detalle"] if paso.get("detalle") else ""
    return izq.ljust(46, ".") + " " + res + extra + det


def _aplanar(d, prefijo=""):
    out = []
    for k, v in d.items():
        clave = "%s.%s" % (prefijo, k) if prefijo else k
        if isinstance(v, dict) and v:
            out += _aplanar(v, clave)
        elif isinstance(v, list):
            out.append((clave, ",".join(str(x) for x in v) if v else "-"))
        else:
            out.append((clave, "-" if v is None else v))
    return out


def _edad(segundos):
    if segundos is None:
        return "-"
    if segundos < 120:
        return "%d s" % segundos
    if segundos < 7200:
        return "%d min" % (segundos // 60)
    if segundos < 172800:
        return "%d h" % (segundos // 3600)
    return "%d d" % (segundos // 86400)


def formato_estado(sis, puntos, t=None):
    t = t if t is not None else ahora()
    reg = sis.get("reglas") or {}
    cap = sis.get("capacidad") or {}
    cola = sis.get("cola") or {}
    en = cola.get("en_curso")
    lineas = ["ids-orq %s · versión %s · base de túneles %s · reglas %s (%d releases)%s" % (
        sis.get("orq_version"), sis.get("version"), sis.get("tun_base"), reg.get("current") or "-",
        len(reg.get("releases") or []), " · DEV (sin firmas)" if sis.get("dev") else ""),
        "cola: %s · %d pendientes" % ("%s %s (%s)" % (en["orden"], en.get("pid") or "", en.get("paso") or "")
                                       if en else "libre", cola.get("pendientes", 0)),
        "memoria: total %s MB · comprometida %s MB · caben: %s" % (
            cap.get("mem_total_mb"), cap.get("mem_comprometida_mb"),
            ", ".join("%s %s" % (k, v) for k, v in (cap.get("caben") or {}).items()))]
    filas = [("PID", "NOMBRE", "N", "PUERTO", "PERFIL", "DESEADO", "ESTADO", "VPN", "ESPEJO", "NETNS", "AVISOS")]
    for pid, e in sorted(puntos.items()):
        vc = e.get("vpn_cliente") or {}
        vpn = "%s (%s)" % (vc.get("ip_real"), _edad(t - vc["desde"]) if vc.get("desde") else "-") \
            if vc.get("conectado") else "-"
        ns = (e.get("netns") or {}).get("coherente")
        filas.append((pid, e["nombre"], str(e["n"]), str(e["puerto"]), e["perfil"], e["deseado"], e["estado"],
                      vpn, _edad((e.get("tzsp") or {}).get("edad_s")),
                      "ok" if ns else ("DISTINTO" if ns is False else "-"),
                      ",".join(e.get("avisos") or []) or "-"))
    anchos = [max(len(f[i]) for f in filas) for i in range(len(filas[0]))]
    for f in filas:
        lineas.append("  ".join(c.ljust(anchos[i]) for i, c in enumerate(f)).rstrip())
    return "\n".join(lineas)


def formato_creado(d):
    if d.get("modo") == "directo":
        return "\n".join([
            ("OK punto %s ya existía" if d.get("ya_entregada") else "OK punto %s creado") % d["pid"],
            "  nombre       %s" % d["nombre"],
            "  N            %s" % d["n"],
            "  conexión     directa, sin VPN (solo LAN) · MikroTik %s" % d["mk_ip"],
            "  espejo       %s/udp" % d["puerto"],
            "  perfil       %s · hilos %s · cpuset %s · reserva %s" % (d["perfil"], d["hilos"],
                                                                      d.get("cpuset") or "-", d["reserva"]),
            d["comandos"].rstrip("\n")])
    return "\n".join([
        ("OK punto %s ya existía" if d.get("ya_entregada") else "OK punto %s creado") % d["pid"],
        "  nombre       %s" % d["nombre"],
        "  N            %s" % d["n"],
        "  puerto       %s/tcp" % d["puerto"],
        "  túnel        %s (sensor %s, MikroTik %s)" % (d["tun_net"], d["tun_net"].rsplit(".", 1)[0] + ".1",
                                                       d["tun_net"].rsplit(".", 1)[0] + ".2"),
        "  perfil       %s · hilos %s · cpuset %s · reserva %s" % (d["perfil"], d["hilos"],
                                                                  d.get("cpuset") or "-", d["reserva"]),
        "  usuario VPN  %s" % d["usuario"],
        ("  clave VPN    %s      (de nuevo: ids-orq punto ovpn-client %s)" % (d["clave"], d["pid"]))
        if d.get("clave")
        else "  clave VPN    (no disponible; para una nueva: ids-orq punto vpn-regenerar %s)" % d["pid"],
        d["comandos"].rstrip("\n")])


def _puerto_api_arg(v):
    """--api-puerto: el puerto de la API del router, 1-65535."""
    try:
        n = int(v)
    except ValueError:
        raise argparse.ArgumentTypeError("%r no es un puerto" % v) from None
    if not 1 <= n <= 65535:
        raise argparse.ArgumentTypeError("el puerto de la API va de 1 a 65535")
    return n


def _redes_arg(txt):
    return [x.strip() for x in txt.split(",") if x.strip()]


def construir_parser():
    comun = argparse.ArgumentParser(add_help=False)
    comun.add_argument("--json", action="store_true", help="imprime la respuesta tal cual")
    comun.add_argument("--no-esperar", action="store_true", help="imprime el op_id y sale")
    ap = argparse.ArgumentParser(prog="ids-orq", description="Orquestador de IDS_MAAT-Docker (F1a)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("servicio", help="arranca el servicio (lo usa ids-orq.service)")
    pu = sub.add_parser("punto", help="órdenes de un punto")
    ps = pu.add_subparsers(dest="sub", required=True)
    c = ps.add_parser("crear", parents=[comun])
    c.add_argument("--nombre", required=True)
    c.add_argument("--redes", type=_redes_arg)       # prefijos ADICIONALES; lo privado va siempre
    c.add_argument("--perfil", choices=list(PERFILES))
    c.add_argument("--hilos", type=int, choices=(1, 2))
    c.add_argument("--ros", type=int, choices=(6, 7))
    c.add_argument("--compat-v6", nargs="?", const="seclevel0", choices=("seclevel0", "legacy"))
    c.add_argument("--api-puerto", type=_puerto_api_arg, metavar="1-65535",
                   help="puerto de la API del router (8729 API-SSL, 8728 API normal, u otro si está cambiado)")
    c.add_argument("--origen-ip")
    c.add_argument("--modo", choices=MODOS, help="vpn (por defecto) o directo: sin VPN, solo LAN")
    c.add_argument("--mk-ip", help="punto directo: la IP del MikroTik en la LAN")
    b = ps.add_parser("borrar", parents=[comun])
    b.add_argument("pid")
    b.add_argument("--confirmar", required=True)
    e = ps.add_parser("estado", parents=[comun])
    e.add_argument("pid", nargs="?", default="*")
    for nombre in ("arrancar", "parar", "reiniciar"):
        x = ps.add_parser(nombre, parents=[comun])
        x.add_argument("pid")
        x.add_argument("--parte", choices=("vpn", "suricata", "todo"), default="todo")
    a = ps.add_parser("ajustar", parents=[comun])
    a.add_argument("pid")
    a.add_argument("--perfil", choices=list(PERFILES))
    a.add_argument("--hilos", type=int, choices=(1, 2))
    a.add_argument("--redes", type=_redes_arg)
    g = a.add_mutually_exclusive_group()
    g.add_argument("--compat-v6", nargs="?", const="seclevel0", choices=("seclevel0", "legacy"))
    g.add_argument("--sin-compat-v6", action="store_true")
    a.add_argument("--ros", type=int, choices=(6, 7))
    g2 = a.add_mutually_exclusive_group()
    g2.add_argument("--origen-ip")
    g2.add_argument("--sin-origen-ip", action="store_true")
    a.add_argument("--api-puerto", type=_puerto_api_arg, metavar="1-65535",
                   help="puerto de la API del router (va solo: recrea el punto)")
    a.add_argument("--retencion-dias", type=int, metavar="1-%d" % RETENCION_MAX_DIAS,
                   help="máximo de días de eventos del punto (va solo: no recrea nada)")
    for nombre in ("ovpn-client", "vpn-regenerar", "api-huella", "medir"):
        x = ps.add_parser(nombre, parents=[comun])
        x.add_argument("pid")
    x = ps.add_parser("reconfigurar", parents=[comun],
                      help="pasa el punto a las plantillas e imágenes actuales (recrea y, si falla, vuelve atrás)")
    x.add_argument("pid")
    x = ps.add_parser("dns-clientes", parents=[comun], help="aplica las rutas DNS de abonados")
    g = x.add_mutually_exclusive_group(required=True)
    g.add_argument("pid", nargs="?")
    g.add_argument("--todos", action="store_true")
    lg = ps.add_parser("logs", parents=[comun])
    lg.add_argument("pid")
    lg.add_argument("--parte", choices=("vpn", "suricata"), default="vpn")
    lg.add_argument("--lineas", type=int, default=100)
    rg = sub.add_parser("reglas", help="reglas ET y feeds")
    rs = rg.add_subparsers(dest="sub", required=True)
    ra = rs.add_parser("actualizar", parents=[comun])
    ra.add_argument("--sin-descarga", action="store_true")
    rp = rs.add_parser("programar", parents=[comun], help="hora diaria de la actualización automática")
    rpg = rp.add_mutually_exclusive_group(required=True)
    rpg.add_argument("--hora", help="HH:MM en la zona del panel (ZONA_HORARIA de ids.conf)")
    rpg.add_argument("--desactivar", action="store_true")
    rs.add_parser("estado", parents=[comun])
    rl = sub.add_parser("reabrir-logs", parents=[comun])
    rl.add_argument("pid", nargs="?")
    vp = sub.add_parser("vpn", help="la VPN de los puntos en el host (fail2ban)")
    vps = vp.add_subparsers(dest="sub", required=True)
    vd = vps.add_parser("desbanear", parents=[comun],
                        help="quita el ban de la jaula ids-vpn a una IP (p. ej. el MikroTik tras regenerar)")
    vd.add_argument("ip")
    dns = sub.add_parser("dns", help="DNS de los puntos")
    dns_sub = dns.add_subparsers(dest="sub", required=True)
    for nombre in ("activar", "desactivar", "recargar", "reconciliar", "estado"):
        ds = dns_sub.add_parser(nombre, parents=[comun])
        if nombre in ("activar", "desactivar"):
            ds.add_argument("pid", nargs="?", help="solo ese punto (sin él, todos los de túnel)")
    redes = sub.add_parser("redes", help="administración de las redes internas")
    redes.add_subparsers(dest="sub", required=True).add_parser("migrar", parents=[comun])
    sub.add_parser("reconciliar", parents=[comun])
    ac = sub.add_parser("actualizar", parents=[comun],
                        help="lleva el panel y el orquestador a una versión firmada (botón Actualizar)")
    ac.add_argument("commit", metavar="versión", help="vX.Y.Z; en el canal de pruebas, también un commit de main")
    sub.add_parser("estado", parents=[comun])
    op = sub.add_parser("op", parents=[comun])
    op.add_argument("op_id")
    fw = sub.add_parser("fw-render", help="(instalador) genera /srv/ids/fw/ids_host.nft desde ids.conf")
    fw.add_argument("--aplicar", action="store_true", help="nft -c y nft -f del resultado")
    pn = sub.add_parser("panel", help="núcleo: el panel (local, como root)")
    pns = pn.add_subparsers(dest="sub", required=True)
    pa = pns.add_parser("aplicar", help="renderiza /srv/ids/core/compose.yml, lo levanta y espera a sano")
    pa.add_argument("--sin-esperar", action="store_true")
    wb = sub.add_parser("web", help="núcleo: la interfaz web (local, como root)")
    wbs = wb.add_subparsers(dest="sub", required=True)
    wa = wbs.add_parser("aplicar", help="recrea la web y espera a que esté sana")
    wa.add_argument("--sin-esperar", action="store_true")
    ed = sub.add_parser("edicion", help="fuentes de inteligencia: laboratorio o comercial (local, como root)")
    ed.add_argument("edicion", nargs="?", choices=EDICIONES, help="sin ella, enseña la actual")
    ed.add_argument("--autorizar", help="fuentes con contrato o permiso, separadas por comas (sustituye la lista)")
    ca = sub.add_parser("canal", help="de dónde salen las actualizaciones (local, como root)")
    ca.add_argument("canal", nargs="?", choices=CANALES,
                    help="estable: versiones firmadas y aprobadas; canario: también las que están a prueba; "
                         "pruebas: cualquier commit de main. Sin él, enseña el actual")
    sub.add_parser("seguridad", help="repasa la configuración segura del servidor, sin cambiar nada (local, como root)")
    tl = sub.add_parser("tls", help="núcleo: SSL propio del panel con Let's Encrypt (local, como root)")
    tls = tl.add_subparsers(dest="sub", required=True)
    tac = tls.add_parser("activar", help="dominio en ids.conf, firewall 443/80, web y certificado")
    tac.add_argument("dominio")
    tac.add_argument("--correo", default="", help="correo para los avisos de Let's Encrypt (opcional)")
    tac.add_argument("--forzar", action="store_true", help="no comprueba que el dominio apunte a este VPS")
    tem = tls.add_parser("emitir", help="pide o renueva el certificado y lo instala")
    tem.add_argument("--forzar", action="store_true", help="no comprueba que el dominio apunte a este VPS")
    tls.add_parser("instalar", help="copia el certificado a la web y la recarga (gancho de certbot)")
    tls.add_parser("estado", help="dominio y caducidad del certificado")
    tls.add_parser("desactivar", help="vuelve a HTTP: quita el dominio y cierra 443/80 (aparta el certificado)")
    pc = pns.add_parser("crear-admin", help="crea el primer usuario e imprime CLAVE=<clave> (3 si ya existe)")
    pc.add_argument("--usuario", default="admin")
    pr = pns.add_parser("restablecer", help="clave nueva para un usuario; imprime CLAVE=<clave>")
    pr.add_argument("usuario")
    pcf = pns.add_parser("confianza", help="IPs de confianza del panel (para volver a entrar si te quedas fuera)")
    pcfs = pcf.add_subparsers(dest="accion", required=True)
    pcfs.add_parser("ver", help="muestra la lista")
    pca = pcfs.add_parser("agregar", help="deja entrar una IP o rango sin abrir el panel a nadie más")
    pca.add_argument("red")
    pca.add_argument("--nota", default="")
    pcfs.add_parser("vaciar", help="vacía la lista: el panel queda abierto (con bloqueo por fallos)")
    return ap


def orden_desde_args(a):
    """(orden, params) del socket para los argumentos de la CLI."""
    if a.cmd == "redes":
        return "redes.migrar", {}
    if a.cmd == "punto":
        s = a.sub
        if s == "crear":
            p = {"nombre": a.nombre}
            for k, v in (("redes_abonados", a.redes), ("perfil", a.perfil), ("hilos", a.hilos),
                         ("ros_version", a.ros), ("compat_v6", a.compat_v6), ("api_puerto", a.api_puerto),
                         ("origen_ip", a.origen_ip), ("modo", a.modo), ("mk_ip", a.mk_ip)):
                if v is not None:
                    p[k] = v
            return "punto.crear", p
        if s == "borrar":
            return "punto.borrar", {"pid": a.pid, "confirmar": a.confirmar}
        if s == "estado":
            return "punto.estado", {"pid": a.pid}
        if s in ("arrancar", "parar", "reiniciar"):
            return "punto." + s, {"pid": a.pid, "parte": a.parte}
        if s == "ajustar":
            p = {"pid": a.pid}
            for k, v in (("perfil", a.perfil), ("hilos", a.hilos), ("redes_abonados", a.redes),
                         ("compat_v6", a.compat_v6), ("ros_version", a.ros), ("origen_ip", a.origen_ip),
                         ("api_puerto", a.api_puerto), ("retencion_dias", a.retencion_dias)):
                if v is not None:
                    p[k] = v
            if a.sin_compat_v6:
                p["compat_v6"] = "no"
            if a.sin_origen_ip:
                p["origen_ip"] = None
            return "punto.ajustar", p
        if s == "ovpn-client":
            return "punto.comandos", {"pid": a.pid}
        if s == "vpn-regenerar":
            return "punto.vpn.regenerar", {"pid": a.pid}
        if s == "api-huella":
            return "punto.api.huella", {"pid": a.pid}
        if s == "medir":
            return "punto.medir", {"pid": a.pid}
        if s == "reconfigurar":
            return "punto.reconfigurar", {"pid": a.pid}
        if s == "dns-clientes":
            return "punto.dns-clientes", {"todos": True} if a.todos else {"pid": a.pid}
        if s == "logs":
            return "punto.logs", {"pid": a.pid, "parte": a.parte, "lineas": a.lineas}
    if a.cmd == "reglas":
        if a.sub == "programar":
            if a.desactivar:
                return "reglas.programar", {"activo": False, "hora": leer_programa_reglas()["hora"]}
            return "reglas.programar", {"activo": True, "hora": a.hora}
        if a.sub == "estado":
            return "reglas.estado", {}
        return "reglas.actualizar", ({"sin_descarga": True} if a.sin_descarga else {})
    if a.cmd == "reabrir-logs":
        return "logs.reabrir", ({"pid": a.pid} if a.pid else {})
    if a.cmd == "vpn" and a.sub == "desbanear":
        return "vpn.desbanear", {"ip": a.ip}
    if a.cmd == "dns":
        if a.sub in ("activar", "desactivar"):
            return "sistema.dns", dict({"activo": a.sub == "activar"}, **({"pid": a.pid} if a.pid else {}))
        if a.sub in ("recargar", "reconciliar"):
            return "dns." + a.sub, {}
        return "sistema.estado", {}
    if a.cmd == "reconciliar":
        return "sistema.reconciliar", {}
    if a.cmd == "actualizar":
        return "sistema.actualizar", {"commit": a.commit}
    if a.cmd == "estado":
        return "sistema.estado", {}
    if a.cmd == "op":
        return "op.estado", {"op_id": a.op_id}
    raise ValueError("orden no reconocida")


# Órdenes que pueden tardar más que el plazo por defecto del socket (60 s): dns.reconciliar recrea en
# paralelo el dns de todos los puntos (docker inspect + compose up) y puede esperar al cerrojo del DNS si la
# reconciliación del arranque está en curso (revisión cruzada v22).
PLAZOS_CLI = {"dns.reconciliar": 420}


class Cliente:
    """Transporte de la CLI hacia el servicio (las pruebas lo sustituyen)."""

    def __init__(self, transporte=None, dormir=time.sleep, salida=None):
        self.transporte = transporte or llamar
        self.dormir = dormir
        self.salida = salida or sys.stdout
        self.token = None
        self.quien = "cli:%s" % (os.environ.get("SUDO_USER") or "root")

    def p(self, txt=""):
        print(txt, file=self.salida)

    def pedir(self, orden, params, op_id=None):
        if self.token is None:
            self.token = leer_token()
        pet = {"v": 1, "op_id": op_id or str(uuid.uuid4()), "token": self.token, "orden": orden,
               "params": params, "quien": self.quien, "ip": "", "ts": ahora()}
        plazo = PLAZOS_CLI.get(orden)
        if plazo and self.transporte is llamar:
            return llamar(pet, timeout=plazo)
        return self.transporte(pet)

    def seguir(self, op_id, delante=0):
        self.p("en cola: op %s (%d delante)" % (op_id, delante))
        vistos = 0
        while True:
            r = self.pedir("op.estado", {"op_id": op_id})
            if r.get("codigo") != "OK":
                return r.get("codigo"), r.get("mensaje"), {}
            d = r["datos"]
            for paso in d.get("pasos", [])[vistos:]:
                self.p(_linea_paso(paso, (d.get("avance") or "?/?").split("/")[1]))
            vistos = len(d.get("pasos", []))
            if d["estado"] == "terminada":
                return d.get("codigo"), d.get("mensaje"), d.get("resultado") or {}
            self.dormir(1)

    def ejecutar(self, a):
        orden, params = orden_desde_args(a)
        if a.cmd == "estado":
            r1 = self.pedir("sistema.estado", {})
            if r1.get("codigo") != "OK":
                return self.final(r1.get("codigo"), r1.get("mensaje"), {}, orden, a)
            r2 = self.pedir("punto.estado", {"pid": "*"})
            if a.json:
                self.p(json.dumps({"sistema": r1, "puntos": r2}, ensure_ascii=False, indent=1))
                return CODIGOS_SALIDA.get(r2.get("codigo"), 1)
            self.p(formato_estado(r1["datos"], (r2.get("datos") or {}).get("puntos", {})))
            return 0
        r = self.pedir(orden, params)
        if a.json:
            self.p(json.dumps(r, ensure_ascii=False, indent=1))
            if r.get("codigo") == "ACEPTADA" and not a.no_esperar:
                codigo, mensaje, datos = self.seguir(r["op_id"], (r.get("datos") or {}).get("delante", 0))
                self.p(json.dumps({"codigo": codigo, "mensaje": mensaje, "datos": datos}, ensure_ascii=False,
                                  indent=1))
                return CODIGOS_SALIDA.get(codigo, 1)
            return CODIGOS_SALIDA.get(r.get("codigo"), 1)
        if r.get("codigo") == "ACEPTADA":
            if a.no_esperar:
                self.p(r["op_id"])
                return 0
            codigo, mensaje, datos = self.seguir(r["op_id"], (r.get("datos") or {}).get("delante", 0))
            return self.final(codigo, mensaje, datos, orden, a)
        return self.final(r.get("codigo"), r.get("mensaje"), r.get("datos") or {}, orden, a)

    def final(self, codigo, mensaje, datos, orden, a):
        if codigo != "OK":
            self.p("%s %s" % (codigo, mensaje))
            if datos.get("caben"):
                self.p("  caben: " + ", ".join("%s %s" % kv for kv in datos["caben"].items()))
            return CODIGOS_SALIDA.get(codigo, 1)
        if orden == "punto.crear":
            self.p(formato_creado(datos))
        elif orden in ("punto.comandos",):
            self.p(datos["comandos"].rstrip("\n"))
        elif orden == "punto.vpn.regenerar":
            self.p("OK %s" % mensaje)
            self.p("  usuario VPN  %s" % datos.get("usuario"))
            if datos.get("clave"):
                self.p("  clave VPN    %s      (de nuevo: ids-orq punto ovpn-client %s)"
                       % (datos["clave"], datos.get("pid") or "<pid>"))
            self.p(datos.get("comandos", "").rstrip("\n"))
        elif orden in ("punto.estado", "punto.medir", "sistema.capacidad"):
            for k, v in _aplanar(datos):
                self.p("%s: %s" % (k, v))
        elif orden == "punto.logs":
            for linea in datos.get("lineas", []):
                self.p(linea)
        elif orden == "punto.api.huella":
            self.p(datos["sha256"])
        elif orden == "vpn.desbanear":
            self.p("OK %s" % mensaje)
            if datos.get("desbaneada"):
                self.p("  Si esa IP sigue mandando un usuario que no existe aquí (p. ej. un router de un "
                       "punto dado de baja), vuelve a banearse.")
        elif orden == "op.estado":
            for paso in datos.get("pasos", []):
                self.p(_linea_paso(paso, (datos.get("avance") or "?/?").split("/")[1]))
            self.p("%s %s" % (datos.get("codigo") or datos.get("estado"), datos.get("mensaje") or ""))
            res = datos.get("resultado") or {}
            if res.get("clave"):
                self.p("  clave VPN    %s      ← se muestra UNA sola vez" % res["clave"])
            if res.get("comandos"):
                self.p(res["comandos"].rstrip("\n"))
            return CODIGOS_SALIDA.get(datos.get("codigo") or "OK", 1)
        else:
            self.p("OK %s" % (mensaje or ""))
            for k, v in _aplanar(datos):
                self.p("  %s: %s" % (k, v))
        return 0


def fw_render(aplicar=False):
    """Genera ids_host.nft con los puntos que haya (lo usa install.sh antes de que corra el servicio)."""
    cfg = config()
    puertos, origenes = [], []
    dbp = ruta("/srv/ids/estado/orq.db")
    if dbp.exists():
        orq = Orquestador()
        if aplicar:
            orq.regenerar_fw()
            return 0
        puertos, origenes = puertos_y_origenes(
            p for p in orq.puntos() if ruta("/srv/ids/puntos/%s" % p["pid"]).is_dir())
    texto = render_nft(cfg, puertos, origenes)
    d = asegurar_dir(ruta("/srv/ids/fw"), 0o700)
    if aplicar:
        nuevo = d / "ids_host.nuevo.nft"
        escribir_atomico(nuevo, texto, modo=0o600)
        try:
            ejecutar_ok(["nft", "-c", "-f", str(nuevo)], timeout=60)
            ejecutar_ok(["nft", "-f", str(nuevo)], timeout=60)
            os.replace(nuevo, d / "ids_host.nft")
        finally:
            if nuevo.exists():
                nuevo.unlink()
    else:
        escribir_atomico(d / "ids_host.nft", texto, modo=0o600)
    return 0


# --------------------------------------------------------------------------------------------
# Núcleo: el panel (F1b). Órdenes locales de root, como fw-render: no pasan por la cola (el panel
# no comparte nada con los puntos) y las usa install.sh antes de dar la URL y la clave.
# --------------------------------------------------------------------------------------------

def imagenes_con_panel():
    imgs = imagenes()
    if not imgs.get("panel"):
        raise ErrorOrden("FALLO", "imagenes.json no trae la imagen del panel (vuelve a ejecutar install.sh)")
    return imgs


def dirs_panel():
    asegurar_dir(ruta("/srv/ids/core"), 0o700)
    asegurar_dir(ruta(PANEL_DIR), 0o2770, 0, GID_PANEL)


def asegurar_master_key():
    """La clave maestra se monta en el panel (/run/secrets/master_key, ro). Si faltara, Docker
    crearía un DIRECTORIO con ese nombre en el host: se exige que exista como fichero. El panel
    corre como 10500 sin capacidades, así que la lee por grupo: 0440 root:ids-panel."""
    k = ruta(MASTER_KEY)
    if not k.is_file():
        raise ErrorOrden("FALLO", "falta %s (la crea install.sh; sin ella el panel no puede descifrar "
                                  "sus secretos)" % MASTER_KEY)
    _chown(k, 0, GID_PANEL)
    _chmod(k, 0o440)
    return k


def panel_aplicar(esperar=True):
    """Renderiza /srv/ids/core/compose.yml, `compose up -d` y espera a `healthy`. Idempotente:
    con la misma imagen y el mismo ids.conf, compose no recrea el contenedor."""
    cfg = config()
    imgs = imagenes_con_panel()
    dirs_panel()
    asegurar_dir(ruta("/srv/ids/dns"), 0o755, 10500, 10500)
    for d in ("/srv/ids/datos", "/srv/ids/run", "/run/ids-orq"):
        asegurar_dir(ruta(d), 0o750, 0, GID_PANEL)
    asegurar_master_key()
    if imgs.get("web"):
        asegurar_dir(ruta("/srv/ids/tls"), 0o750, 0, UID_WEB)
        if cfg.dominio:
            asegurar_dir(ruta(ACME_DIR), 0o755)
    texto = render_core(cfg, imgs["panel"], cfg.version, raiz_host=raiz(), imagen_web=imgs.get("web"))
    escribir_atomico(ruta(CORE_COMPOSE), texto, modo=0o600)
    if imgs.get("web"):
        # solo el panel; la web se levanta aquí únicamente si aún no corre (primera vez: el panel suelta el
        # puerto publicado y la web lo toma, en ese orden)
        ejecutar_ok(core_compose_args("up", "-d", "--pull", "never", "--no-deps", "panel"), timeout=300)
        if (docker_inspect([WEB_CONTENEDOR]).get(WEB_CONTENEDOR) or {}).get("estado") != "running":
            ejecutar_ok(core_compose_args("up", "-d", "--pull", "never", "--no-deps", "web"), timeout=300)
    else:
        # sin web: como siempre; --remove-orphans quita una web anterior que tendría el puerto del panel
        ejecutar_ok(core_compose_args("up", "-d", "--pull", "never", "--remove-orphans"), timeout=300)
    if esperar:
        esperar_salud([PANEL_CONTENEDOR] + ([WEB_CONTENEDOR] if imgs.get("web") else []), ESPERA_PANEL_S)
    return texto


def web_aplicar(esperar=True):
    cfg = config()
    imgs = imagenes_con_panel()
    if not imgs.get("web"):
        raise ErrorOrden("FALLO", "imagenes.json no trae la imagen web")
    dirs_panel()
    asegurar_dir(ruta("/srv/ids/tls"), 0o750, 0, UID_WEB)
    if cfg.dominio:
        asegurar_dir(ruta(ACME_DIR), 0o755)
    texto = render_core(cfg, imgs["panel"], cfg.version, raiz_host=raiz(), imagen_web=imgs["web"])
    escribir_atomico(ruta(CORE_COMPOSE), texto, modo=0o600)
    # el panel solo se recrea si su definición cambió (la primera vez: deja de publicar el puerto antes de
    # que la web lo tome); con el compose igual, docker compose no lo toca
    ejecutar_ok(core_compose_args("up", "-d", "--pull", "never", "--no-deps", "panel"), timeout=300)
    ejecutar_ok(core_compose_args("up", "-d", "--pull", "never", "--no-deps", "web"), timeout=300)
    if esperar:
        esperar_salud([WEB_CONTENEDOR], ESPERA_PANEL_S)
    return texto


# --------------------------------------------------------------------------------------------
# SSL propio del panel (2026-12-24): Let's Encrypt con certbot en el host (webroot servido por la
# web en el 80) y el certificado copiado a /srv/ids/tls, donde la web lo lee. Renueva el
# certbot.timer del paquete de Debian; su gancho de despliegue llama a `ids-orq tls instalar`.
# Órdenes locales de root, como `web aplicar`.
# --------------------------------------------------------------------------------------------

GANCHO_TEXTO = """#!/bin/sh
# ids-maat (generado por ids-orq tls activar): tras cada renovación, el certificado nuevo a la web
exec /usr/local/bin/ids-orq tls instalar
"""


def ids_conf_cambiar(cambios):
    """Cambia (o quita, con valor None) claves de /etc/ids-maat/ids.conf sin tocar las demás. Devuelve
    el texto anterior, para poder volver atrás."""
    p = ruta("/etc/ids-maat/ids.conf")
    anterior = p.read_text(encoding="utf-8")
    lineas, vistas = [], set()
    for linea in anterior.splitlines():
        k = linea.split("=", 1)[0]
        if "=" in linea and k in cambios:
            vistas.add(k)
            if cambios[k] is not None:
                lineas.append("%s=%s" % (k, cambios[k]))
            continue
        lineas.append(linea)
    lineas += ["%s=%s" % (k, v) for k, v in cambios.items() if k not in vistas and v is not None]
    escribir_atomico(p, "\n".join(lineas) + "\n", modo=0o644)
    return anterior


def ips_de(nombre):
    """IPv4 a las que resuelve un nombre (o la IP misma); vacío si no resuelve."""
    import socket
    try:
        return sorted({x[4][0] for x in socket.getaddrinfo(nombre, None, socket.AF_INET)})
    except (OSError, UnicodeError):
        return []


def ips_del_vps(cfg):
    """Las IPv4 por las que se llega a este VPS: las de NOMBRE_DNS (la pública, también detrás de
    NAT) y las de sus interfaces."""
    ips = set(ips_de(cfg.nombre_dns))
    r = ejecutar(["ip", "-4", "-o", "addr", "show"], timeout=15)
    for m in re.finditer(r"\binet (\d+\.\d+\.\d+\.\d+)/", r.out if r.rc == 0 else ""):
        ips.add(m.group(1))
    return ips


def puerto_ocupado(puerto):
    """¿Algo que no es Docker escucha ya en ese puerto TCP del host? (la web no podría publicarlo)."""
    r = ejecutar(["ss", "-H", "-ltnp", "sport = :%d" % puerto], timeout=15)
    if r.rc != 0:
        return False
    for linea in r.out.splitlines():
        campos = linea.split()
        local = next((c for c in campos if re.search(r":\d+\Z", c)), "")
        if local.endswith(":%d" % puerto) and "docker-proxy" not in linea and "dockerd" not in linea:
            return True
    return False


def tls_rutas(cfg):
    vivo = ruta("%s/live/%s" % (LE_DIR, cfg.dominio))
    return vivo / "fullchain.pem", vivo / "privkey.pem"


def tls_instalar():
    """Copia el certificado de Let's Encrypt del dominio a /srv/ids/tls (cert.pem 0644, key.pem 0640
    root:10510) y avisa a la web: si ya servía HTTPS, recarga Nginx (HUP, sin cortar); si es la
    primera vez, la reinicia para que pase a escuchar con TLS."""
    cfg = config()
    if not cfg.dominio:
        raise ErrorOrden("INVALIDO", "sin DOMINIO_PANEL en ids.conf (ids-orq tls activar <dominio>)")
    cadena, clave = tls_rutas(cfg)
    if not cadena.is_file() or not clave.is_file():
        raise ErrorOrden("FALLO", "no hay certificado de %s en %s (ids-orq tls emitir)" % (cfg.dominio, cadena.parent))
    d = asegurar_dir(ruta(TLS_DIR), 0o750, 0, UID_WEB)
    ya_habia = (d / "cert.pem").is_file() and (d / "key.pem").is_file()
    escribir_atomico(d / "key.pem", clave.read_bytes(), modo=0o640, uid=0, gid=UID_WEB)
    escribir_atomico(d / "cert.pem", cadena.read_bytes(), modo=0o644, uid=0, gid=UID_WEB)
    estado = (docker_inspect([WEB_CONTENEDOR]).get(WEB_CONTENEDOR) or {}).get("estado")
    if estado == "running":
        if ya_habia:
            ejecutar_ok(["docker", "kill", "-s", "HUP", WEB_CONTENEDOR], timeout=60)
        else:
            ejecutar_ok(["docker", "restart", WEB_CONTENEDOR], timeout=120)
            esperar_salud([WEB_CONTENEDOR], ESPERA_PANEL_S)
    return d / "cert.pem"


def tls_emitir(forzar=False):
    """Pide (o renueva si le quedan menos de 30 días) el certificado del dominio con certbot por
    webroot y lo instala. Antes comprueba que el dominio apunta a este VPS: Let's Encrypt limita los
    fallos (5 por hora) y un DNS sin cambiar los gasta todos."""
    cfg = config()
    if not cfg.dominio:
        raise ErrorOrden("INVALIDO", "sin DOMINIO_PANEL en ids.conf (ids-orq tls activar <dominio>)")
    if not forzar:
        del_dominio, propias = ips_de(cfg.dominio), ips_del_vps(cfg)
        if not del_dominio:
            raise ErrorOrden("INVALIDO", "%s no resuelve: crea el registro A hacia este VPS" % cfg.dominio)
        if not set(del_dominio) & propias:
            raise ErrorOrden("INVALIDO", "%s apunta a %s, no a este VPS (%s): cambia el registro A y vuelve a "
                             "ejecutarlo (o --forzar si hay un NAT que no se ve desde aquí)"
                             % (cfg.dominio, ", ".join(del_dominio), ", ".join(sorted(propias)) or "?"))
    asegurar_dir(ruta(ACME_DIR), 0o755)
    args = ["certbot", "certonly", "--webroot", "-w", host_str(ACME_DIR), "-d", cfg.dominio,
            "--cert-name", cfg.dominio, "--non-interactive", "--agree-tos", "--keep-until-expiring"]
    args += ["-m", cfg.correo_acme] if cfg.correo_acme else ["--register-unsafely-without-email"]
    r = ejecutar(args, timeout=300)
    if r.rc != 0:
        detalle = " ".join((r.err or r.out).split())[-400:]
        raise ErrorOrden("FALLO", "certbot no consiguió el certificado de %s: %s" % (cfg.dominio, detalle))
    return tls_instalar()


def tls_estado():
    """Dominio, emisor y caducidad del certificado que sirve la web."""
    cfg = config()
    salida = ["dominio %s" % (cfg.dominio or "ninguno (HTTP; ids-orq tls activar <dominio>)")]
    cert = ruta(TLS_DIR) / "cert.pem"
    if cert.is_file():
        try:
            from cryptography import x509
            c = x509.load_pem_x509_certificate(cert.read_bytes())
            fin = getattr(c, "not_valid_after_utc", None) or c.not_valid_after.replace(tzinfo=dt.timezone.utc)
            dias = (fin - dt.datetime.now(dt.timezone.utc)).days
            try:
                nombres = c.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
            except x509.ExtensionNotFound:
                nombres = []
            salida.append("certificado %s · emisor %s · caduca %s (%d días)"
                          % (", ".join(nombres) or "?", c.issuer.rfc4514_string(), fin.strftime("%Y-%m-%d"), dias))
        except Exception as e:
            salida.append("certificado ilegible (%s)" % e.__class__.__name__)
    else:
        salida.append("certificado ninguno")
    return "\n".join(salida)


def tls_activar(dominio, correo="", forzar=False):
    """Pone el SSL propio: dominio en ids.conf, certbot y su gancho, firewall (443 a las redes del
    panel, 80 a todos), web con 443/80 y el certificado. Si la web no queda sana, deja ids.conf, el
    firewall y la web como estaban."""
    dominio = (dominio or "").strip().lower()
    correo = (correo or "").strip()
    if not RE_DOMINIO.match(dominio):
        raise ErrorOrden("INVALIDO", "dominio no válido (ej. ids.example.net)")
    if correo and not RE_CORREO.match(correo):
        raise ErrorOrden("INVALIDO", "correo no válido")
    cfg = config()
    if not imagenes_con_panel().get("web"):
        raise ErrorOrden("FALLO", "imagenes.json no trae la imagen web: el SSL propio lo sirve la web")
    if not cfg.dominio:
        ocupados = [p for p in (PUERTO_HTTP, PUERTO_HTTPS) if puerto_ocupado(p)]
        if ocupados:
            raise ErrorOrden("INVALIDO", "el puerto %s ya lo usa otro programa del VPS (ss -ltnp): la web no "
                             "podría publicarlo" % "/".join(str(p) for p in ocupados))
    if not shutil.which("certbot") and es_root():
        ejecutar_ok(["apt-get", "install", "-y", "-qq", "--no-install-recommends", "certbot"], timeout=600)
    gancho = ruta(GANCHO_RENOVACION)
    asegurar_dir(gancho.parent, 0o755)
    escribir_atomico(gancho, GANCHO_TEXTO, modo=0o755)
    anterior = ids_conf_cambiar({"DOMINIO_PANEL": dominio, "CORREO_ACME": correo or None})
    try:
        fw_render(aplicar=True)
        web_aplicar()
    except Exception:
        escribir_atomico(ruta("/etc/ids-maat/ids.conf"), anterior, modo=0o644)
        for paso in (lambda: fw_render(aplicar=True), web_aplicar):
            try:
                paso()
            except Exception:
                pass
        raise
    return tls_emitir(forzar=forzar)


def tls_desactivar():
    """Vuelta a HTTP: quita el dominio de ids.conf, aparta (no borra) cert.pem y key.pem a
    /srv/ids/tls/retirado-<fecha>/, cierra el 443 y el 80 y recrea la web. El certificado de
    Let's Encrypt sigue en /etc/letsencrypt."""
    cfg = config()
    d = ruta(TLS_DIR)
    if (d / "cert.pem").exists() or (d / "key.pem").exists():
        apartado = asegurar_dir(d / ("retirado-%s" % time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())), 0o750, 0, UID_WEB)
        for n in ("cert.pem", "key.pem"):
            if (d / n).exists():
                os.replace(d / n, apartado / n)
    if cfg.dominio:
        ids_conf_cambiar({"DOMINIO_PANEL": None, "CORREO_ACME": None})
    fw_render(aplicar=True)
    web_aplicar()


def edicion_cambiar(nueva, autorizar=None):
    """Escribe EDICION (y, si se da, FEEDS_AUTORIZADOS) en ids.conf y aplica el panel; si el panel no queda
    sano, deja ids.conf y el panel como estaban."""
    if nueva not in EDICIONES:
        raise ErrorOrden("INVALIDO", "edición desconocida: %s" % " o ".join(EDICIONES))
    cambios = {"EDICION": nueva}
    if autorizar is not None:
        cambios["FEEDS_AUTORIZADOS"] = ",".join(feeds_autorizados(autorizar)) or None
    anterior = ids_conf_cambiar(cambios)
    try:
        panel_aplicar()
    except Exception:
        escribir_atomico(ruta("/etc/ids-maat/ids.conf"), anterior, modo=0o644)
        try:
            panel_aplicar()
        except Exception:
            pass
        raise


def cli_canal(a):
    """`ids-orq canal [estable|canario|pruebas]`: sin canal, lo enseña. No instala nada."""
    try:
        if a.canal is not None:
            ids_conf_cambiar({"CANAL": a.canal})
        print("canal %s" % config().canal)
    except (ErrorOrden, OSError) as e:
        print("FALLO %s" % getattr(e, "mensaje", e), file=sys.stderr)
        return CODIGOS_SALIDA.get(getattr(e, "codigo", ""), 1)
    return 0


def cli_edicion(a, cliente=None):
    """`ids-orq edicion [laboratorio|comercial] [--autorizar a,b]`: sin edición, la enseña."""
    try:
        if a.edicion is None:
            if a.autorizar is not None:
                raise ErrorOrden("INVALIDO", "--autorizar va con la edición: ids-orq edicion comercial --autorizar …")
            cfg = config()
            print("edición %s\nfuentes autorizadas %s" % (cfg.edicion, ", ".join(cfg.feeds_autorizados) or "ninguna"))
            return 0
        edicion_cambiar(a.edicion, a.autorizar)
    except ErrorOrden as e:
        print("%s %s" % (e.codigo, e.mensaje), file=sys.stderr)
        return CODIGOS_SALIDA.get(e.codigo, 1)
    print("OK edición %s: se rehacen las reglas" % a.edicion, flush=True)
    rc = main(["reglas", "actualizar"], cliente)
    if rc != 0:
        print("FALLO las reglas no se rehicieron: siguen las de antes, con las fuentes de la edición anterior. "
              "Repite: ids-orq reglas actualizar", file=sys.stderr)
    return rc


def seguridad_revisar(cfg, puntos, routers):
    """[(control, "ok"|"falta"|"aviso", qué pasa y cómo se arregla)] del servidor. Solo lee (issue #31)."""
    def abierta(redes):
        return any(ipaddress.ip_network(r).prefixlen == 0 for r in redes)

    salida = []

    def poner(control, bien, detalle, malo="falta"):
        salida.append((control, "ok" if bien else malo, "" if bien else detalle))

    poner("panel por HTTPS", cfg.dominio and (ruta(TLS_DIR) / "cert.pem").is_file(),
          "la clave viaja sin cifrar: ids-orq tls activar <dominio>")
    poner("SSH solo desde gestión", not abierta(cfg.redes_gestion),
          "abierto a internet: install.sh --gestion <redes>")
    poner("panel solo desde sus redes", not abierta(cfg.redes_panel),
          "abierto a internet: install.sh --panel <redes>")
    try:
        clave = ruta("/etc/ids-maat/master.key").stat().st_mode & 0o777
        poner("clave maestra protegida", not clave & 0o037, "permisos %o: tienen que ser 440" % clave)
    except OSError:
        poner("clave maestra protegida", False, "no se encuentra /etc/ids-maat/master.key")
    limite = time.time() - 2 * 86400
    try:
        recientes = [f for f in ruta("/root/backups").glob("ids-maat-diario-*.tar.gz") if f.stat().st_mtime > limite]
    except OSError:
        recientes = []
    poner("respaldo de los últimos dos días", recientes, "ninguno en /root/backups: systemctl status ids-respaldo.timer")
    directos = sorted(p for p, d in puntos.items() if (d.get("modo") or "vpn") == "directo")
    poner("espejo cifrado", not directos, "sin VPN: %s. Solo dentro de una red propia" % ", ".join(directos), "aviso")
    # solo los que usan la API (con usuario); sin elegir, el 8728 es la API sin SSL
    con_api = {p: routers[p] for p in puntos if isinstance(routers.get(p), dict) and routers[p].get("USER")}
    claros = sorted(p for p, r in con_api.items()
                    if str(r.get("TLS") or ("0" if puntos[p].get("api_puerto") == 8728 else "1")) == "0")
    poner("API del router cifrada", not claros, "API sin SSL: %s" % ", ".join(claros), "aviso")
    dudosos = sorted(p for p, r in con_api.items() if p not in claros and not (r.get("CERT_FP") and r.get("CERT_FP_QUIEN")))
    poner("certificado del router confirmado", not dudosos,
          "sin huella confirmada por un administrador: %s" % ", ".join(dudosos), "aviso")
    poner("solo versiones firmadas y aprobadas", cfg.canal == "estable",
          "canal %s: ids-orq canal estable" % cfg.canal, "aviso")
    poner("edición comercial", cfg.edicion == "comercial",
          "laboratorio: usa fuentes e IA sin licencia comercial", "aviso")
    return salida


def cli_seguridad():
    """`ids-orq seguridad`: repasa la configuración del servidor. No cambia nada. 1 si falta algo."""
    try:
        cfg = config()
        puntos = json.loads(ruta("/srv/ids/run/estado.json").read_text(encoding="utf-8")).get("puntos") or {}
    except ErrorOrden as e:
        print("%s %s" % (e.codigo, e.mensaje), file=sys.stderr)
        return CODIGOS_SALIDA.get(e.codigo, 1)
    except (OSError, ValueError, AttributeError):
        print("FALLO no se puede leer estado.json: ¿está en marcha ids-orq.service?", file=sys.stderr)
        return 1
    try:
        routers = json.loads(ruta(PANEL_DIR + "/conf/routers.json").read_text(encoding="utf-8")).get("routers")
    except (OSError, ValueError, AttributeError):
        routers = {}
    filas = seguridad_revisar(cfg, puntos, routers if isinstance(routers, dict) else {})
    for control, estado, detalle in filas:
        print("%-6s %s%s" % (estado.upper(), control, " · " + detalle if detalle else ""))
    return 1 if any(e == "falta" for _c, e, _d in filas) else 0


def cli_tls(a):
    try:
        if a.sub == "activar":
            print("OK https://%s/ (%s)" % (a.dominio.strip().lower(), tls_activar(a.dominio, a.correo, a.forzar)))
        elif a.sub == "emitir":
            print("OK %s" % tls_emitir(a.forzar))
        elif a.sub == "instalar":
            print("OK %s" % tls_instalar())
        elif a.sub == "desactivar":
            tls_desactivar()
            print("OK panel por HTTP (sin dominio)")
        else:
            print(tls_estado())
        return 0
    except ErrorOrden as e:
        print("%s %s" % (e.codigo, e.mensaje), file=sys.stderr)
        return CODIGOS_SALIDA.get(e.codigo, 1)


def panel_un_uso(orden, usuario):
    """`ids-panel crear-admin|restablecer --usuario X` en un contenedor de un solo uso con la
    imagen del panel: uid 10500, solo /srv/ids/panel montado, sin red y sin driver de logs (la
    clave sale una vez por stdout y no queda en ningún log). Devuelve el Resultado tal cual."""
    if orden not in ("crear-admin", "restablecer"):
        raise ErrorOrden("INVALIDO", "orden del panel desconocida")
    if not RE_USUARIO_PANEL.match(usuario or ""):
        raise ErrorOrden("INVALIDO", "usuario inválido: minúsculas, números, . _ - (máx. 32)")
    return _panel_contenedor([orden, "--usuario", usuario])


def panel_confianza(accion, red=None, nota=""):
    """`ids-panel confianza ver|agregar|vaciar` en el mismo contenedor de un solo uso. La nota va
    como `--nota=<texto>`: así un texto que empiece por «-» no se lee como otra opción."""
    if accion not in ("ver", "agregar", "vaciar"):
        raise ErrorOrden("INVALIDO", "acción desconocida: ver, agregar o vaciar")
    args = ["confianza", accion]
    if accion == "agregar":
        if not RE_RED_PANEL.match(red or ""):
            raise ErrorOrden("INVALIDO", "IP o rango no válido (ej. 203.0.113.10 o 192.0.2.0/24)")
        nota = " ".join((nota or "").split())
        if len(nota) > 60 or any(ord(c) < 32 for c in nota):
            raise ErrorOrden("INVALIDO", "nota no válida: hasta 60 caracteres, sin saltos de línea")
        args += [red] + (["--nota=" + nota] if nota else [])
    return _panel_contenedor(args)


def _panel_contenedor(args_panel):
    """Contenedor de un solo uso con la imagen del panel (ver panel_un_uso)."""
    cfg = config()
    imgs = imagenes_con_panel()
    dirs_panel()
    args = ["docker", "run", "--pull", "never", "--rm", "--network", "none", "--log-driver", "none",
            "--read-only", "--tmpfs", "/tmp:size=16m", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
            "--user", "%d:%d" % (UID_PANEL, GID_PANEL), "--memory", "256m", "--memory-swap", "256m",
            "--pids-limit", "64"]
    for k, v in entorno_panel(cfg).items():
        args += ["-e", "%s=%s" % (k, v)]
    args += ["-v", "%s:%s" % (host_str(PANEL_DIR), PANEL_DIR), "--entrypoint", "ids-panel", imgs["panel"]]
    return ejecutar(args + list(args_panel), timeout=180)


def linea_clave(salida):
    """La única línea `CLAVE=<clave>` de la salida del panel, o None."""
    lineas = [x.strip() for x in (salida or "").splitlines() if re.fullmatch(r"\s*CLAVE=\S+\s*", x)]
    return lineas[0] if len(lineas) == 1 else None


def cli_panel(a, salida=None, error=None):
    salida = salida or sys.stdout
    error = error or sys.stderr
    try:
        if a.sub == "aplicar":
            panel_aplicar(esperar=not a.sin_esperar)
            cfg = config()
            desde = cfg.panel_desde
            print("OK panel %s en %s (http://%s:%d, %s)" % (
                PANEL_CONTENEDOR, disposicion(cfg.pool)["panel_ip"], cfg.nombre_dns, cfg.puerto_panel,
                "abierto a cualquier IP" if any(r.prefixlen == 0 for r in desde)
                else "solo desde " + ",".join(str(r) for r in desde)), file=salida)
            return 0
        if a.sub == "confianza":
            r = panel_confianza(a.accion, getattr(a, "red", None), getattr(a, "nota", ""))
            if r.out:
                print(r.out.rstrip("\n"), file=salida)
            if r.rc != 0:
                detalle = (r.err or "").strip().splitlines()
                print("FALLO ids-panel confianza %s salió con %s%s" % (
                    a.accion, r.rc, (": " + detalle[-1]) if detalle else ""), file=error)
                return 2 if r.rc == 2 else 1
            return 0
        usuario = a.usuario
        r = panel_un_uso("crear-admin" if a.sub == "crear-admin" else "restablecer", usuario)
    except ErrorOrden as e:
        print("%s %s" % (e.codigo, e.mensaje), file=error)
        return CODIGOS_SALIDA.get(e.codigo, 1)
    if a.sub == "crear-admin" and r.rc == SALIDA_PANEL_YA_EXISTE:
        print("CONFLICTO ya existe el usuario %s: se conserva su clave (ids-orq panel restablecer %s)"
              % (usuario, usuario), file=error)
        return SALIDA_PANEL_YA_EXISTE
    clave = linea_clave(r.out) if r.rc == 0 else None
    if clave is None:
        detalle = (r.err or "").strip().splitlines()
        print("FALLO ids-panel %s salió con %s%s" % (a.sub, r.rc, (": " + detalle[-1]) if detalle else ""),
              file=error)
        return 1
    print(clave, file=salida)
    print("clave del usuario %s del panel: se muestra UNA sola vez y no se guarda en claro" % usuario,
          file=error)
    return 0


def main(argv=None, cliente=None):
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError):
        pass
    a = construir_parser().parse_args(argv)
    if a.cmd == "servicio":
        return servicio()
    if a.cmd == "fw-render":
        try:
            return fw_render(a.aplicar)
        except ErrorOrden as e:
            print("FALLO %s" % e.mensaje, file=sys.stderr)
            return 1
    if a.cmd == "panel":
        return cli_panel(a)
    if a.cmd == "edicion":
        return cli_edicion(a, cliente)
    if a.cmd == "canal":
        return cli_canal(a)
    if a.cmd == "seguridad":
        return cli_seguridad()
    if a.cmd == "tls":
        return cli_tls(a)
    if a.cmd == "web":
        try:
            web_aplicar(esperar=not a.sin_esperar)
            print("OK web ids-core-web")
            return 0
        except ErrorOrden as e:
            print("%s %s" % (e.codigo, e.mensaje), file=sys.stderr)
            return CODIGOS_SALIDA.get(e.codigo, 1)
    cli = cliente or Cliente()
    try:
        return cli.ejecutar(a)
    except SinServicio as e:
        print("sin servicio: %s (¿systemctl status ids-orq?)" % e, file=sys.stderr)
        return SALIDA_SIN_SERVICIO
    except OSError as e:
        print("sin servicio: no se puede leer el token (%s)" % e, file=sys.stderr)
        return SALIDA_SIN_SERVICIO


if __name__ == "__main__":
    sys.exit(main())
