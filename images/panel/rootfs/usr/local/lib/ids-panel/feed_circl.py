"""Feed OSINT de CIRCL en formato MISP (issue #21). Licencia CC-BY 4.0: se atribuye a CIRCL.

El feed es un directorio con `manifest.json` ({uuid: {timestamp, date, Tag, info...}}) y un
`<uuid>.json` por evento. Bajarlo entero cada día serían cientos de archivos; aquí se baja el
manifest y solo los eventos nuevos o cambiados (por su `timestamp`), con un tope por vuelta.
Lo ya bajado queda en un archivo de estado junto a la lista de la fuente. Corre dentro del ciclo
normal de feeds (feeds_update.py, cada 15 min respetando el intervalo de la fuente): nada de
descargas aparte.

Filtros (el feed cubre desde 2011 y mezcla de todo):
- TLP white o clear (en el manifest y otra vez en el evento): amber/red/green no entran;
- antigüedad: solo eventos con fecha dentro de los últimos `dias` (CIRCL_DIAS, de serie 180);
- atributos con `to_ids: true`: lo que MISP marca como apto para detectar, no el contexto;
- tipos útiles: IPv4 pública de destino/origen → reputación (contexto, nunca destino a bloquear);
  dominio, hostname y el host de una URL → lista de dominios, sin plataformas compartidas.

Sin dependencias del panel: `fetch(url) -> texto`, `dom_valido` y `compartido` llegan de fuera
(feeds_update.py), así se prueba con un manifest y eventos inventados."""
import calendar
import ipaddress
import json
import os
import re
import time
import urllib.parse

ATRIBUCION = "CIRCL (CC-BY 4.0)"
DIAS = 180
TOPE_POR_VUELTA = 50
TLP_OK = ("tlp:white", "tlp:clear")
TIPOS_IP = ("ip-dst", "ip-src", "ip-dst|port", "ip-src|port")
TIPOS_DOM = ("domain", "hostname", "domain|ip")
_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


def _tags(d):
    out = set()
    for t in (d.get("Tag") or []) if isinstance(d, dict) else []:
        nombre = t.get("name") if isinstance(t, dict) else t
        if isinstance(nombre, str):
            out.add(nombre.strip().lower())
    return out


def tlp_ok(d):
    """El evento (o su entrada del manifest) lleva TLP white/clear y ningún otro TLP? Sin
    etiqueta TLP, no entra."""
    tags = _tags(d)
    return any(t in tags for t in TLP_OK) and not any(
        t.startswith("tlp:") and t not in TLP_OK for t in tags)


def _epoch_fecha(d):
    """Fecha del evento en epoch: `date` (AAAA-MM-DD) y, si falta, `timestamp`."""
    fecha = str(d.get("date") or "")
    if re.match(r"^\d{4}-\d{2}-\d{2}$", fecha):
        try:
            return calendar.timegm(time.strptime(fecha, "%Y-%m-%d"))
        except ValueError:
            pass
    try:
        return int(d.get("timestamp") or 0)
    except (TypeError, ValueError):
        return 0


def reciente(d, ahora, dias=DIAS):
    return ahora - _epoch_fecha(d) <= dias * 86400


# Redes que nunca son un indicador útil (un evento que cita 10.0.0.5 habla de la red de la víctima).
_NO_UTILES = tuple(ipaddress.ip_network(r) for r in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                                                      "100.64.0.0/10"))


def _ipv4(txt):
    try:
        ip = ipaddress.ip_address(str(txt).strip())
    except ValueError:
        return ""
    if ip.version != 4 or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified \
            or ip.is_reserved or any(ip in red for red in _NO_UTILES):
        return ""
    return str(ip)


def _dom(txt, dom_valido, compartido):
    d = dom_valido(txt)
    if not d or compartido(d):
        return ""
    return d


def indicadores(evento, dom_valido, compartido):
    """Indicadores de un evento MISP: atributos sueltos y de objetos, solo los de `to_ids`
    verdadero y de los tipos útiles. Devuelve una lista ordenada."""
    attrs = list(evento.get("Attribute") or [])
    for obj in evento.get("Object") or []:
        if isinstance(obj, dict):
            attrs.extend(obj.get("Attribute") or [])
    out = set()
    for a in attrs:
        if not isinstance(a, dict) or a.get("to_ids") is not True:
            continue
        tipo, valor = str(a.get("type") or ""), str(a.get("value") or "")
        if tipo in TIPOS_IP:
            ip = _ipv4(valor.split("|", 1)[0])
            if ip:
                out.add(ip)
        elif tipo in TIPOS_DOM:
            d = _dom(valor.split("|", 1)[0], dom_valido, compartido)
            if d:
                out.add(d)
        elif tipo == "url":
            try:
                host = urllib.parse.urlsplit(valor.strip()).hostname or ""
            except ValueError:
                host = ""
            if host and not es_ip(host):
                d = _dom(host, dom_valido, compartido)
                if d:
                    out.add(d)
    return sorted(out)


def _leer_estado(ruta):
    try:
        d = json.load(open(ruta, encoding="utf-8"))
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def _guardar_estado(ruta, estado):
    tmp = ruta + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(estado, f, sort_keys=True)
    os.replace(tmp, ruta)


def actualizar(cuerpo_manifest, url_manifest, fetch, ruta_estado, ahora, dom_valido, compartido,
               dias=DIAS, tope=TOPE_POR_VUELTA):
    """Una vuelta: lee el manifest, baja hasta `tope` eventos nuevos o cambiados (los más recientes
    primero), guarda el estado y devuelve (indicadores vigentes, pendientes que quedan).

    Lanza ValueError si el manifest no es un objeto JSON: la fuente queda en error y se conserva
    la lista anterior. Un evento que falla al bajarse se reintenta en la vuelta siguiente."""
    try:
        manifest = json.loads(cuerpo_manifest)
    except ValueError:
        raise ValueError("el manifest de CIRCL no es JSON")
    if not isinstance(manifest, dict):
        raise ValueError("el manifest de CIRCL no es un objeto")
    base = url_manifest.rsplit("/", 1)[0] + "/"
    estado = _leer_estado(ruta_estado)
    eventos = estado.get("eventos") if isinstance(estado.get("eventos"), dict) else {}
    validos = {u: e for u, e in manifest.items()
               if isinstance(u, str) and _UUID.match(u) and isinstance(e, dict)
               and tlp_ok(e) and reciente(e, ahora, dias)}
    # lo que salió del manifest, perdió el TLP o se hizo viejo, fuera
    eventos = {u: e for u, e in eventos.items() if u in validos and isinstance(e, dict)}
    cambiados = [u for u, e in validos.items()
                 if str(eventos.get(u, {}).get("ts")) != str(e.get("timestamp"))]
    cambiados.sort(key=lambda u: _epoch_fecha(validos[u]), reverse=True)
    for u in cambiados[:tope]:
        try:
            ev = json.loads(fetch(base + u + ".json"))
        except Exception:
            continue                                 # se reintenta en la próxima vuelta
        if isinstance(ev, dict) and isinstance(ev.get("Event"), dict):
            ev = ev["Event"]
        if not isinstance(ev, dict):
            continue
        ind = indicadores(ev, dom_valido, compartido) if tlp_ok(ev) and reciente(ev, ahora, dias) else []
        eventos[u] = {"ts": validos[u].get("timestamp"), "ind": ind}
    quedan = sum(1 for u, e in validos.items() if str(eventos.get(u, {}).get("ts")) != str(e.get("timestamp")))
    _guardar_estado(ruta_estado, {"eventos": eventos, "pendientes": quedan, "vuelta": ahora})
    vigentes = set()
    for e in eventos.values():
        vigentes.update(x for x in (e.get("ind") or []) if isinstance(x, str))
    return vigentes, quedan


def pendientes(ruta_estado):
    """Eventos que quedaron sin bajar en la última vuelta (la siguiente vuelta del ciclo sigue,
    sin esperar al intervalo diario)."""
    try:
        return int(_leer_estado(ruta_estado).get("pendientes") or 0)
    except (TypeError, ValueError):
        return 0


def es_ip(ind):
    try:
        ipaddress.ip_address(ind)
        return True
    except ValueError:
        return False
