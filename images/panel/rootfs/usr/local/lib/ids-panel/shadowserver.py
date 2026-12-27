"""Shadowserver: «Hallazgos en mi red» (issue #22).

Shadowserver manda cada día, gratis y tras verificar que los rangos son nuestros, informes de lo que
ve en NUESTRAS IPs: equipos en un sinkhole (infectados), servicios abiertos o vulnerables, ataques que
salen de ellas hacia sus honeypots. No es reputación de terceros ni sirve para bloquear: es para
avisar al cliente y remediar. Por eso nada de aquí entra en reputation.lst, en la address-list de
destinos ni en la RPZ.

API (documentación oficial, https://github.com/The-Shadowserver-Foundation/api_utils/wiki):
- POST JSON a https://transform.shadowserver.org/api2/<método> con `apikey` en el cuerpo y la
  cabecera HMAC2 = HMAC-SHA256 (hex) del cuerpo EXACTO con el secreto (call-api.py oficial).
- `reports/list` {"date": "YYYY-MM-DD"} devuelve [{id, file, report, timestamp, type, url}]; el CSV
  se baja de https://dl.shadowserver.org/<id> (report-manager.py oficial: 2 días hacia atrás).
- `key/info` sirve para comprobar la clave.
Licencia: «Restricted Content», solo uso interno; no se redistribuye.

Lo baja feeds_update.py dentro del ciclo de feeds (cada 15 min mira; descarga como mucho 1 vez al
día) y lo guarda en FEEDS/shadowserver.json. El panel lo lee, lo asocia a cada punto por sus IPs
públicas declaradas (lo que no cae en ninguna se descarta) y avisa por Telegram una vez al día."""

import csv
import datetime
import hashlib
import hmac
import io
import ipaddress
import json
import os
import re
import time
import urllib.error
import urllib.request

API = "https://transform.shadowserver.org/api2/"
DESCARGA = "https://dl.shadowserver.org/"
ALTA = "https://www.shadowserver.org/what-we-do/network-reporting/get-reports/"
UA = "suricata-feeds/2.0"
TIMEOUT = 30
INTERVALO_S = 86400               # informes diarios: una descarga al día basta
REINTENTO_S = 3600                # tras un fallo, se vuelve a intentar a la hora
RETENCION_S = 30 * 86400          # hallazgos e informes vistos: 30 días
TTL_HORAS = 72                    # sin bajar en 3 días, la fila sale «caducado»
DIAS = 2                          # como report-manager.py: hoy y ayer (UTC)
MAX_INFORMES = 200                # informes nuevos por ronda (el resto, en la siguiente)
MAX_FILAS = 20000                 # filas por informe
MAX_BYTES = 32 * 1024 * 1024
MAX_HALLAZGOS = 50000
AVISO_CADA_S = 20 * 3600          # resumen por Telegram: como mucho uno al día
AVISO_REINTENTO_S = 300           # un resumen que no llegó se reintenta cada 5 min
_ID = re.compile(r"^[A-Za-z0-9_\-?=.]{8,300}$")
_INFORME = re.compile(r"[^a-z0-9_\-]+")


class ErrorShadowserver(Exception):
    """La API respondió, pero con un error (clave mala, consulta inválida)."""


def firmar(secreto, cuerpo):
    """HMAC2: HMAC-SHA256 en hex del cuerpo tal cual se envía (call-api.py oficial)."""
    return hmac.new(secreto.encode("utf-8"), cuerpo, hashlib.sha256).hexdigest()


def llamar(metodo, params, key, secreto, abrir=None, timeout=TIMEOUT):
    """POST a la API con apikey y HMAC2. Devuelve el JSON; un {"error": ...} lanza ErrorShadowserver."""
    abrir = abrir or urllib.request.urlopen
    pet = dict(params or {})
    pet["apikey"] = key
    cuerpo = json.dumps(pet).encode("utf-8")
    req = urllib.request.Request(API + metodo, data=cuerpo,
                                 headers={"HMAC2": firmar(secreto, cuerpo), "Content-Type": "application/json",
                                          "User-Agent": UA})
    with abrir(req, timeout=timeout) as r:
        datos = json.loads(r.read(MAX_BYTES).decode("utf-8", "replace"))
    if isinstance(datos, dict) and datos.get("error"):
        raise ErrorShadowserver(str(datos["error"])[:200])
    return datos


def probar(key, secreto, abrir=None):
    """(True|False|None, mensaje): la clave y el secreto valen, no valen, o no se pudo comprobar."""
    key, secreto = (key or "").strip(), (secreto or "").strip()
    if not key or not secreto:
        return False, "faltan la clave o el secreto"
    try:
        llamar("key/info", {}, key, secreto, abrir)
    except ErrorShadowserver as e:
        return False, "Shadowserver rechazó la clave (%s)" % e
    except urllib.error.HTTPError as e:
        if e.code in (401, 403):
            return False, "Shadowserver rechazó la clave (HTTP %d)" % e.code
        return None, "no se pudo comprobar (HTTP %d)" % e.code
    except (ValueError, AttributeError):
        return None, "respuesta ilegible de Shadowserver"
    except Exception:
        return None, "no se pudo comprobar ahora (¿sin red?)"
    return True, "válida"


def descargar(id_informe, abrir=None, timeout=TIMEOUT):
    """CSV de un informe (https://dl.shadowserver.org/<id>, como report-manager.py). Sin clave: el id
    es el permiso. Un id con caracteres raros no se pide."""
    if not _ID.match(id_informe or ""):
        raise ValueError("id de informe no válido")
    abrir = abrir or urllib.request.urlopen
    req = urllib.request.Request(DESCARGA + id_informe, headers={"User-Agent": UA})
    with abrir(req, timeout=timeout) as r:
        return r.read(MAX_BYTES).decode("utf-8", "replace")


def _ts(texto, defecto):
    """«2026-12-26 08:15:00» (UTC) o «2026-12-26» → epoch; si no se entiende, `defecto`."""
    texto = (texto or "").strip().replace("T", " ").rstrip("Z")
    for formato in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d"):
        try:
            return int(datetime.datetime.strptime(texto[:19], formato)
                       .replace(tzinfo=datetime.timezone.utc).timestamp())
        except ValueError:
            continue
    return defecto


def filas(csv_texto, informe, tipo, ts_informe):
    """Hallazgos de un CSV: dicts {informe, tipo, ip, puerto, protocolo, ts, detalle}. Solo IPs válidas."""
    salida = []
    lector = csv.DictReader(io.StringIO(csv_texto))
    for n, fila in enumerate(lector):
        if n >= MAX_FILAS:
            break
        ip = (fila.get("ip") or fila.get("src_ip") or "").strip()
        try:
            ip = str(ipaddress.ip_address(ip))
        except ValueError:
            continue
        puerto = (fila.get("port") or fila.get("src_port") or "").strip()
        puerto = puerto if puerto.isdigit() and 0 < int(puerto) < 65536 else ""
        detalle = " ".join((fila.get("infection") or fila.get("tag") or fila.get("tags") or "").split())[:120]
        salida.append({"informe": informe, "tipo": tipo, "ip": ip, "puerto": puerto,
                       "protocolo": (fila.get("protocol") or "").strip().lower()[:10],
                       "ts": _ts(fila.get("timestamp"), ts_informe), "detalle": detalle})
    return salida


def cargar(ruta):
    try:
        with open(ruta, encoding="utf-8") as f:
            d = json.load(f)
        if isinstance(d, dict):
            d.setdefault("informes", {})
            d.setdefault("hallazgos", {})
            return d
    except (OSError, ValueError):
        pass
    return {"informes": {}, "hallazgos": {}}


def _guardar(ruta, datos):
    tmp = "%s.%d.tmp" % (ruta, os.getpid())
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(datos, f, sort_keys=True)
    os.chmod(tmp, 0o600)
    os.replace(tmp, ruta)


def unir(datos, nuevos, ahora=None):
    """Mete hallazgos en `datos["hallazgos"]` (clave informe|ip|puerto). Una misma observación
    (mismo timestamp) no cuenta dos veces; primera/última vez y veces se actualizan. `visto` es
    cuándo lo bajamos (los informes llegan con un día de retraso): el aviso diario va por ahí."""
    h = datos["hallazgos"]
    for x in nuevos:
        clave = "%s|%s|%s" % (x["informe"], x["ip"], x["puerto"])
        prev = h.get(clave)
        if prev is None:
            if len(h) >= MAX_HALLAZGOS:
                continue
            h[clave] = {"informe": x["informe"], "tipo": x["tipo"], "ip": x["ip"], "puerto": x["puerto"],
                        "protocolo": x["protocolo"], "detalle": x["detalle"], "primera": x["ts"],
                        "ultima": x["ts"], "veces": 1, "visto": int(ahora or x["ts"])}
            continue
        if x["ts"] > prev["ultima"]:
            prev["ultima"], prev["veces"] = x["ts"], int(prev.get("veces") or 1) + 1
            prev["detalle"] = x["detalle"] or prev.get("detalle", "")
        elif x["ts"] < prev["primera"]:
            prev["primera"], prev["veces"] = x["ts"], int(prev.get("veces") or 1) + 1


def podar(datos, ahora):
    limite = ahora - RETENCION_S
    datos["hallazgos"] = {k: v for k, v in datos["hallazgos"].items() if int(v.get("ultima") or 0) >= limite}
    datos["informes"] = {k: v for k, v in datos["informes"].items() if int(v or 0) >= limite}


def actualizar(ruta, key, secreto, ahora, prev, forzar=False, abrir=None, hoy=None):
    """Una vuelta del ciclo de feeds. Devuelve la fila de reputation.meta de la fuente «shadowserver»
    (tipo «hallazgos»: feeds_update.py no la mete en ninguna lista)."""
    prev = prev or {}
    datos = cargar(ruta)
    fv = int(prev.get("fetched_valid") or 0)
    intentado = int(prev.get("intentado") or 0)
    reintento = 0
    estado = prev.get("estado") or "error"
    if not key or not secreto:
        estado = "sin-clave"
    elif not forzar and estado == "valido" and fv and ahora - fv < INTERVALO_S:
        pass                                                  # ya bajó hoy
    elif not forzar and ahora < int(prev.get("reintento") or 0):
        reintento = int(prev["reintento"])                    # falló hace poco: espera
    else:
        intentado = ahora
        try:
            hoy = hoy or datetime.datetime.fromtimestamp(ahora, datetime.timezone.utc).date()
            nuevos = 0
            for d in range(DIAS):
                fecha = (hoy - datetime.timedelta(days=d)).isoformat()
                lista = llamar("reports/list", {"date": fecha}, key, secreto, abrir)
                for inf in lista if isinstance(lista, list) else []:
                    if nuevos >= MAX_INFORMES:
                        break
                    id_ = str((inf or {}).get("id") or "")
                    if not id_ or id_ in datos["informes"] or not _ID.match(id_):
                        continue
                    nombre = _INFORME.sub("_", str(inf.get("report") or inf.get("type") or "informe").lower())[:60]
                    tipo = _INFORME.sub("_", str(inf.get("type") or "").lower())[:60]
                    texto = descargar(id_, abrir)
                    unir(datos, filas(texto, nombre, tipo, _ts(str(inf.get("timestamp") or ""), ahora)), ahora)
                    datos["informes"][id_] = ahora
                    nuevos += 1
            podar(datos, ahora)
            datos["ultima_ronda"] = ahora
            _guardar(ruta, datos)
            estado, fv = "valido", ahora
        except urllib.error.HTTPError as e:
            estado = "sin-clave" if e.code in (401, 403) else "error"
            reintento = 0 if estado == "sin-clave" else ahora + REINTENTO_S
        except ErrorShadowserver:
            estado, reintento = "sin-clave", 0
        except Exception:
            estado, reintento = "error", ahora + REINTENTO_S
    expira = fv + TTL_HORAS * 3600 if fv else 0
    return {"estado": estado, "count": len(datos["hallazgos"]), "url": API, "tipo": "hallazgos",
            "categoria": "hallazgos-red", "ttl_horas": TTL_HORAS, "fetched_valid": fv, "expira": expira,
            "vigente": bool(fv and ahora <= expira), "requiere_auth": True, "auth": "shadowserver",
            "reintento": reintento, "intentado": intentado}


# --- lado del panel: asociar a cada punto, nombres legibles y aviso diario -----------------------

def _redes(publicas):
    """{pid: [entradas]} → [(red, pid)]."""
    salida = []
    for pid, entradas in (publicas or {}).items():
        for e in entradas or []:
            try:
                salida.append((ipaddress.ip_network(str(e), strict=False), pid))
            except ValueError:
                continue
    return salida


def asociar(hallazgos, publicas, puede_ver=lambda pid: True):
    """Cada hallazgo con el punto cuyas IPs públicas lo contienen. Lo que no cae en ninguna (IP ajena)
    o es de un punto que el usuario no ve, fuera."""
    redes = _redes(publicas)
    salida = []
    for h in hallazgos:
        try:
            ip = ipaddress.ip_address(h.get("ip", ""))
        except ValueError:
            continue
        pid = next((p for red, p in redes if red.version == ip.version and ip in red), None)
        if pid is None or not puede_ver(pid):
            continue
        salida.append(dict(h, pid=pid))
    return salida


def nombre(informe, tipo=""):
    """Tipo de informe en palabras: «scan_ssh» → «Servicio expuesto: SSH»."""
    t = (informe or tipo or "").lower()
    if "sinkhole" in t or "botnet" in t or "drone" in t:
        return "Equipo infectado (sinkhole)"
    if "honeypot" in t:
        return "Ataque visto en honeypot"
    if "compromised" in t:
        return "Equipo comprometido"
    if "ddos" in t or "amplification" in t:
        return "Usado para amplificación DDoS"
    if "blocklist" in t or "blacklist" in t:
        return "En una lista de bloqueo"
    if "vulnerable" in t or "cve" in t:
        return "Servicio vulnerable"
    if t.startswith("scan"):
        servicio = t.split("_", 1)[1] if "_" in t else ""
        return "Servicio expuesto: " + (servicio.replace("_", " ").upper() or "?")
    return (informe or tipo or "Informe").replace("_", " ").replace("-", " ").capitalize()


def lista(ruta, publicas, puede_ver=lambda pid: True):
    """Hallazgos para la pantalla, ordenados por última vez (lo reciente arriba)."""
    datos = cargar(ruta)
    salida = asociar(list(datos["hallazgos"].values()), publicas, puede_ver)
    for h in salida:
        h["nombre"] = nombre(h.get("informe"), h.get("tipo"))
    salida.sort(key=lambda h: (-int(h.get("ultima") or 0), h["ip"]))
    return salida, int(datos.get("ultima_ronda") or 0)


def avisar(ruta_estado, ruta_datos, publicas, enviar, nombre_de, host, ahora=None):
    """Resumen por Telegram de los hallazgos NUEVOS (bajados por primera vez desde el último aviso), como
    mucho uno cada AVISO_CADA_S. Un resumen que no llega se reintenta cada AVISO_REINTENTO_S. Devuelve
    el texto enviado o None."""
    ahora = int(time.time()) if ahora is None else ahora
    try:
        with open(ruta_estado, encoding="utf-8") as f:
            est = json.load(f)
        if not isinstance(est, dict):
            est = {}
    except (OSError, ValueError):
        est = {}
    desde = int(est.get("desde") or 0)
    if not desde:                       # primera vez: no se avisa de lo que ya había
        est = {"desde": ahora, "enviado": 0, "fallido": 0}
        _guardar(ruta_estado, est)
        return None
    if est.get("enviado") and ahora - int(est["enviado"]) < AVISO_CADA_S:
        return None
    if est.get("fallido") and ahora - int(est["fallido"]) < AVISO_REINTENTO_S:
        return None
    nuevos, _ = lista(ruta_datos, publicas)
    nuevos = [h for h in nuevos if int(h.get("visto") or h.get("primera") or 0) > desde]
    if not nuevos:
        return None
    por_punto = {}
    for h in nuevos:
        por_punto.setdefault(h["pid"], {}).setdefault(h["nombre"], 0)
        por_punto[h["pid"]][h["nombre"]] += 1
    lineas = ["Shadowserver: %d hallazgo%s nuevo%s en tu red (%s)" % (
        len(nuevos), "" if len(nuevos) == 1 else "s", "" if len(nuevos) == 1 else "s", host)]
    for pid in sorted(por_punto):
        tipos = ", ".join("%s ×%d" % (n, c) for n, c in sorted(por_punto[pid].items(), key=lambda x: -x[1])[:5])
        lineas.append("· %s: %s" % (nombre_de(pid), tipos))
    lineas.append("Detalle en Reputación → Hallazgos en mi red.")
    texto = "\n".join(lineas)
    r = enviar(texto)
    if r is False:
        est["fallido"] = ahora
        _guardar(ruta_estado, est)
        return None
    _guardar(ruta_estado, {"desde": ahora, "enviado": ahora, "fallido": 0})
    return texto
