"""DNS en el informe de conducta: qué abonados consultaron dominios que el DNS del IDS bloquea.

De dónde sale (y de dónde NO):
- El DNS del IDS no guarda consultas por cliente (Unbound con `log-queries: no` y `rpz-log: no`,
  decisión del dueño: nada de registrar consultas ni respuestas por abonado). Por eso aquí no hay
  «respuestas» ni rcodes por IP.
- Lo que sí hay por abonado son las PETICIONES DNS que Suricata ve en el espejo (dns.json, con
  `requests: yes` y `responses: no`), que el histórico ya ingiere por CPE. Cada petición se cruza
  con lo que publica la zona RPZ del IDS (bloqueados por la IA, feeds de malware/C2, phishing y
  las listas del usuario), con la misma precedencia que `dns_ids.regenerar`.
- Cuenta la CONSULTA, la resolviera el DNS del IDS o un DNS público: si el abonado usa otro DNS,
  la consulta aparece igual pero no se bloqueó. El informe lo dice.

Sin dependencias del panel: `cargar` recibe el módulo dns_ids y la carpeta de feeds, y el resto son
funciones puras (tests/test_conducta_dns.py).
"""
import os
import threading

TOPE = 420000          # como dns_ids.TOPE_PUBLICADOS: no se carga más de lo que publica la zona
TOP_DOMINIOS = 10
TOP_ABONADOS = 50
NOMBRES = {"ia": "Bloqueado por la IA", "malware": "Malware y C2 (feeds)", "phishing": "Phishing"}

_cache = {"firma": None, "clasificador": None}
_cache_lock = threading.Lock()


class Clasificador(object):
    """fuente(dominio) -> id de la fuente que lo bloquea (mira el dominio y sus padres, como la zona
    publica «*.dominio»), o None. `fuentes` es [(id, set)] en orden de precedencia."""

    def __init__(self, fuentes, nombres=None, excluido=None):
        self.fuentes = [(f, s) for f, s in fuentes if s]
        self.nombres = dict(NOMBRES)
        self.nombres.update(nombres or {})
        self._excluido = excluido or (lambda d: False)

    def fuente(self, dominio):
        d = str(dominio or "").strip().lower().rstrip(".")
        if not d or "." not in d or len(d) > 253:
            return None
        partes = d.split(".")
        sufijos = [".".join(partes[i:]) for i in range(len(partes) - 1)]
        for fid, conjunto in self.fuentes:
            for s in sufijos:
                if s in conjunto:
                    return None if self._excluido(s) or self._excluido(d) else fid
        return None

    def nombre(self, fid):
        return nombre_fuente(fid, self.nombres)


def nombre_fuente(fid, nombres=None):
    """Nombre legible de una fuente; una lista que ya no existe sale como «Lista del usuario»."""
    fid = str(fid or "")
    n = (nombres or {}).get(fid) or NOMBRES.get(fid)
    if n:
        return n
    return "Lista del usuario" if fid.startswith("lista:") else fid


def _mtime(ruta):
    try:
        return os.path.getmtime(ruta)
    except OSError:
        return 0


def cargar(dns_ids, feeds_dir):
    """El clasificador de lo que hoy publica la zona. Se rehace solo si cambió algo (estado del DNS
    del IDS o alguno de sus ficheros): la ingesta lo pide en cada pasada."""
    st = dns_ids.cargar()
    rutas = []
    if st.get("feeds_activa"):
        rutas.append(("malware", os.path.join(feeds_dir, "domains.lst")))
    if st.get("phishing_activa"):
        rutas.append(("phishing", os.path.join(feeds_dir, "phishing.lst")))
    listas = [x for x in st.get("listas", []) if x.get("activa")]
    for x in listas:
        rutas.append(("lista:" + str(x.get("id")), dns_ids._ruta_lista(x.get("id"))))
    ia = sorted(x.get("dominio") for x in st.get("bloqueados_ia", []) if x.get("dominio")) \
        if st.get("ia_activa") else []
    firma = (tuple(ia), tuple((f, r, _mtime(r)) for f, r in rutas),
             tuple(sorted(x.get("dominio", "") for x in st.get("nunca", []) if isinstance(x, dict))))
    with _cache_lock:
        if _cache["firma"] == firma and _cache["clasificador"] is not None:
            return _cache["clasificador"]
        fuentes, total = [("ia", set(ia))], len(ia)
        for fid, ruta in rutas:
            conjunto = set()
            for d in dns_ids._dominios_de(ruta):
                if total >= TOPE:
                    break
                if d not in conjunto:
                    conjunto.add(d)
                    total += 1
            fuentes.append((fid, conjunto))
        nombres = {"lista:" + str(x.get("id")): (x.get("nombre") or "Lista del usuario") for x in listas}
        cl = Clasificador(fuentes, nombres, dns_ids.excluido)
        _cache["firma"], _cache["clasificador"] = firma, cl
        return cl


def clave(fuente, dominio):
    """Clave de la fila «dnsb» del detalle del histórico."""
    return "%s\t%s" % (fuente, dominio)


def separar(c):
    fuente, _, dominio = str(c).partition("\t")
    return fuente, dominio


def armar(por_cpe, nombrar=None, nodo=None):
    """La sección DNS del informe a partir de lo acumulado por abonado:
    por_cpe = {ip: {"fuentes": {fuente: n}, "dominios": {(dominio, fuente): [n, primera, ultima]}}}
    (primera/ultima: marca o día, lo que haya). Sin nada que contar -> {"hay_datos": False}."""
    nombrar = nombrar or nombre_fuente
    por_fuente, doms, abonados = {}, {}, []
    for ip, d in (por_cpe or {}).items():
        consultas = sum(int(n or 0) for n in (d.get("fuentes") or {}).values())
        if consultas <= 0:
            continue
        for f, n in d["fuentes"].items():
            por_fuente[f] = por_fuente.get(f, 0) + int(n or 0)
        principal, pri, ult = None, None, None
        for (dom, f), (n, a, b) in (d.get("dominios") or {}).items():
            x = doms.setdefault((dom, f), {"consultas": 0, "abonados": set(), "primera": a, "ultima": b})
            x["consultas"] += int(n or 0)
            x["abonados"].add((ip, nodo or d.get("nodo")))
            x["primera"] = min(x["primera"], a)
            x["ultima"] = max(x["ultima"], b)
            if principal is None or n > principal[1]:
                principal = (dom, n)
            pri = a if pri is None else min(pri, a)
            ult = b if ult is None else max(ult, b)
        abonados.append({"ip": ip, "nodo": nodo or d.get("nodo"), "consultas": consultas,
                         "fuentes": sorted(d["fuentes"], key=lambda f: -d["fuentes"][f]),
                         "dominio": principal[0] if principal else "",
                         "primera": pri, "ultima": ult})
    if not abonados:
        return {"hay_datos": False}
    top = sorted(doms.items(), key=lambda kv: (-kv[1]["consultas"], kv[0][0]))[:TOP_DOMINIOS]
    abonados.sort(key=lambda a: (-a["consultas"], a["ip"]))
    return {
        "hay_datos": True,
        "total": sum(por_fuente.values()),
        "abonados_n": len(abonados),
        "por_fuente": [{"fuente": f, "nombre": nombrar(f), "consultas": n}
                       for f, n in sorted(por_fuente.items(), key=lambda kv: (-kv[1], kv[0]))],
        "top": [{"dominio": dom, "fuente": f, "nombre": nombrar(f), "consultas": x["consultas"],
                 "abonados": len(x["abonados"]), "primera": x["primera"], "ultima": x["ultima"]}
                for (dom, f), x in top],
        "abonados": abonados[:TOP_ABONADOS],
    }


def unir(secciones):
    """«Todos los puntos»: suma las secciones de cada punto (la misma IP en dos puntos son dos
    abonados, como en el resto del informe)."""
    con = [s for s in secciones if s and s.get("hay_datos")]
    if not con:
        return {"hay_datos": False}
    por_fuente, nombres, doms, abonados = {}, {}, {}, []
    for s in con:
        for x in s.get("por_fuente", []):
            por_fuente[x["fuente"]] = por_fuente.get(x["fuente"], 0) + int(x.get("consultas") or 0)
            nombres[x["fuente"]] = x.get("nombre") or x["fuente"]
        for x in s.get("top", []):
            k = (x["dominio"], x["fuente"])
            y = doms.setdefault(k, dict(x, consultas=0, abonados=0))
            y["consultas"] += int(x.get("consultas") or 0)
            y["abonados"] += int(x.get("abonados") or 0)
            y["primera"] = min(y["primera"], x["primera"])
            y["ultima"] = max(y["ultima"], x["ultima"])
        abonados += s.get("abonados", [])
    abonados.sort(key=lambda a: (-a["consultas"], a["ip"]))
    top = sorted(doms.values(), key=lambda x: (-x["consultas"], x["dominio"]))[:TOP_DOMINIOS]
    return {"hay_datos": True, "total": sum(por_fuente.values()),
            "abonados_n": sum(int(s.get("abonados_n") or 0) for s in con),
            "por_fuente": [{"fuente": f, "nombre": nombres[f], "consultas": n}
                           for f, n in sorted(por_fuente.items(), key=lambda kv: (-kv[1], kv[0]))],
            "top": top, "abonados": abonados[:TOP_ABONADOS]}
