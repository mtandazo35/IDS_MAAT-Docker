"""Análisis de los ataques que llegan de internet: qué es cada uno, la huella de quien lo hace y cuáles
no se habían visto antes.

Aquí no se abre ningún fichero ni se pregunta a la red: entran eventos de Suricata, entrantes.json o una
conexión al historial y sale el análisis. Quien junta las piezas es api_ataques.py.
"""
import hashlib
import math
import re
from collections import Counter

DIA_S = 86400
DIAS_APRENDER = 3            # historia mínima para poder decir que algo es nuevo
DIAS_NUEVO = 7               # cuánto se sigue enseñando como nuevo
SUBE_VECES = 3               # hoy, al menos esto por encima de un día normal...
SUBE_MIN = 30                # ...y con al menos estas alertas
MAX_IPS_PASADA = 50000       # IP nuevas por pasada del historial (un ataque con origen falso trae millones)
MAX_IPS_DIA = 3000           # IP que se guardan por día

# --- qué es cada ataque ------------------------------------------------------------------------
# clave: (título, qué intenta, peso en la puntuación)
TIPOS = {
    "fuerza_bruta": ("Fuerza bruta de contraseñas",
                     "Prueba usuarios y contraseñas una y otra vez hasta acertar. Si algún equipo tiene la "
                     "clave de fábrica o una sencilla, entra.", 20),
    "exploit": ("Intento de explotar un fallo",
                "Manda una petición preparada para aprovechar un fallo conocido de un programa o de un "
                "router. Si el equipo no está actualizado, puede tomar el control.", 30),
    "botnet": ("Actividad de botnet",
               "El tráfico coincide con el de una red de equipos infectados que se manejan a distancia.", 30),
    "malware": ("Programa malicioso",
                "El tráfico coincide con el de un programa malicioso conocido.", 30),
    "escaneo": ("Escaneo",
                "Recorre direcciones y puertos para averiguar qué equipos contestan y qué tienen abierto. "
                "Suele ser el paso previo a un ataque.", 10),
    "reputacion": ("Origen fichado",
                   "La dirección está en listas públicas de atacantes: ya la han visto atacando a otras redes.",
                   10),
    "tor": ("Red Tor",
            "La conexión llega a través de Tor, que oculta quién está detrás. No siempre es un ataque.", 5),
    "spam": ("Correo no deseado", "Intenta usar un equipo para enviar correo basura.", 10),
    "gestion": ("Búsqueda de accesos de administración",
                "Busca puertas de gestión de routers y equipos (TR-069, SNMP, escritorio remoto) abiertas a "
                "internet.", 15),
    "otro": ("Actividad sospechosa", "La regla que saltó describe algo poco habitual que conviene mirar.", 5),
}
# en orden: gana la primera que aparece en la categoría que ya da el panel (dashboard.traducir) o en la firma
_CLASES = (
    ("fuerza_bruta", ("fuerza bruta", "brute", "password")),
    ("exploit", ("exploit", "cve-", "shellcode", "attempted-admin", "attack_response", "web_specific")),
    ("botnet", ("botnet", "mirai", "katana", "command and control")),
    ("malware", ("ransomware", "troyano", "malware", "criptomineria")),
    ("gestion", ("tr-069", "cwmp", "snmp", "rdp/vnc")),
    ("escaneo", ("escaneo", "scan", "sweep", "recon")),
    ("tor", ("red tor",)),
    ("reputacion", ("mala reputacion", "dropped", "drop listed")),
    ("spam", ("spam",)),
)

# puerto: (servicio, qué se busca ahí, qué hacer)
PUERTOS = {
    21: ("FTP", "servidores de archivos", "Cierra el FTP hacia internet."),
    22: ("SSH", "administración remota de servidores y routers",
         "Limita el SSH a tus direcciones y usa claves en vez de contraseña."),
    23: ("Telnet", "cámaras, grabadores y routers con la clave de fábrica",
         "Bloquea el Telnet que llega de internet y cambia las claves de fábrica."),
    2323: ("Telnet", "cámaras, grabadores y routers con la clave de fábrica",
           "Bloquea el Telnet que llega de internet y cambia las claves de fábrica."),
    25: ("Correo (SMTP)", "servidores de correo mal cerrados", "Bloquea el 25 salvo a tu servidor de correo."),
    53: ("DNS", "servidores DNS abiertos", "Que el DNS solo conteste a tus abonados."),
    80: ("Web", "páginas y paneles de administración", "Cierra a internet la web de administración de los equipos."),
    161: ("SNMP", "datos de routers y switches", "Limita el SNMP a tu servidor de monitoreo."),
    443: ("Web segura", "páginas y paneles de administración",
          "Cierra a internet la web de administración de los equipos."),
    445: ("Archivos de Windows (SMB)", "equipos Windows sin actualizar", "Bloquea el 445 que llega de internet."),
    1433: ("SQL Server", "bases de datos", "Las bases de datos no deben verse desde internet."),
    3306: ("MySQL", "bases de datos", "Las bases de datos no deben verse desde internet."),
    3389: ("Escritorio remoto", "equipos Windows", "Pon el escritorio remoto detrás de una VPN."),
    5060: ("Telefonía IP (SIP)", "centralitas para llamar gratis", "Limita el SIP a tu proveedor de telefonía."),
    5555: ("Depuración de Android", "televisores y cajas de TV", "Bloquea el 5555 que llega de internet."),
    5900: ("VNC", "escritorios remotos", "Pon el VNC detrás de una VPN."),
    6379: ("Redis", "bases de datos sin clave", "Las bases de datos no deben verse desde internet."),
    7547: ("TR-069", "routers de abonado", "Permite el 7547 solo desde tu servidor de gestión (ACS)."),
    8080: ("Web", "páginas y paneles de administración", "Cierra a internet la web de administración de los equipos."),
    8291: ("Winbox", "routers MikroTik", "Limita Winbox a tus direcciones de administración."),
    8728: ("API de MikroTik", "routers MikroTik", "Limita la API a la dirección de tu panel."),
    8729: ("API de MikroTik", "routers MikroTik", "Limita la API a la dirección de tu panel."),
}

# lo que delata al programa que usa: (texto en la firma, el navegador o el saludo SSH, nombre)
_HERRAMIENTAS = (
    ("zmap", "ZMap"), ("zgrab", "ZGrab"), ("masscan", "Masscan"), ("nmap", "Nmap"), ("sqlmap", "sqlmap"),
    ("nikto", "Nikto"), ("hydra", "Hydra"), ("medusa", "Medusa"), ("nuclei", "Nuclei"), ("gobuster", "Gobuster"),
    ("dirbuster", "DirBuster"), ("wpscan", "WPScan"), ("metasploit", "Metasploit"), ("libssh", "libssh"),
    ("paramiko", "Paramiko (Python)"), ("ssh-2.0-go", "Programa en Go (SSH)"), ("putty", "PuTTY"),
    ("python-requests", "Python requests"), ("python-urllib", "Python urllib"), ("aiohttp", "Python aiohttp"),
    ("go-http-client", "Programa en Go (web)"), ("curl/", "curl"), ("wget/", "Wget"), ("censys", "Censys"),
    ("shodan", "Shodan"), ("mirai", "Mirai"), ("mozi", "Mozi"), ("sipvicious", "SIPVicious"),
    ("friendly-scanner", "SIPVicious"), ("okhttp", "okhttp"),
)


def tipo(firma, categoria=""):
    """Clave de TIPOS para una firma (y la categoría que ya le da el panel)."""
    t = ("%s %s" % (categoria, firma)).lower()
    for clave, palabras in _CLASES:
        if any(p in t for p in palabras):
            return clave
    return "otro"


def explicar(clave, puertos=()):
    """{tipo, titulo, que}: qué es, en palabras, y qué busca según el puerto más tocado."""
    titulo, que, _peso = TIPOS.get(clave, TIPOS["otro"])
    for p in puertos:
        s = PUERTOS.get(_puerto(p))
        if s:
            que += " Aquí apunta a %s (%s, puerto %d)." % (s[1], s[0], _puerto(p))
            break
    return {"tipo": clave, "titulo": titulo, "que": que}


def _puerto(p):
    try:
        return int(str(p).split("/", 1)[0])
    except ValueError:
        return 0


def _texto(v, n=160):
    return re.sub(r"[\x00-\x1f\x7f]", " ", v).strip()[:n] if isinstance(v, str) else ""


def _dicc(v):
    return v if isinstance(v, dict) else {}


def _metadato(al, clave):
    """Valores de alert.metadata (los pone quien escribe la regla): siempre una lista de textos."""
    v = _dicc(al.get("metadata")).get(clave)
    return [_texto(x, 80) for x in (v if isinstance(v, list) else [v]) if isinstance(x, str) and x]


def _cve(al, firma):
    """Los fallos conocidos que ataca, del metadato de la regla o de su nombre, escritos CVE-AAAA-N."""
    crudos = re.findall(r"CVE[-_ ](\d{4})[-_](\d{3,7})", " ".join(_metadato(al, "cve") + [firma]), re.I)
    return list(dict.fromkeys("CVE-%s-%s" % x for x in crudos))


# --- perfil a partir de los eventos ---------------------------------------------------------------
def perfil(ip, eventos, es_propia, categoria=lambda f: ""):
    """Todo lo que los eventos cuentan de `ip`. `eventos`: [(ts en µs, pid, evento)]; `es_propia(ip,
    pid)`: si es de un abonado o de la red; `categoria(firma)`: la del panel."""
    firmas, puertos, objetivos, salientes = {}, Counter(), Counter(), {}
    ssh, hassh, ja3, ja4, agentes, urls, usuarios = (Counter() for _ in range(7))
    marcas, sev, indicios = [], 9, set()
    for ts, pid, ev in eventos:
        src, dst = ev.get("src_ip"), ev.get("dest_ip")
        al = _dicc(ev.get("alert"))
        firma = _texto(al.get("signature"), 200)
        if src != ip:
            # un equipo de la red que habla con el atacante y hace saltar una regla: puede estar infectado
            if dst == ip and firma and src and es_propia(src, pid) and not firma.startswith("ET INFO"):
                s = salientes.setdefault((pid, src), {"ip": src, "pid": pid, "alertas": 0, "firma": firma,
                                                      "ultima": ts})
                s["alertas"] += 1
                if ts >= s["ultima"]:
                    s["ultima"], s["firma"] = ts, firma
            continue
        cliente = _dicc(_dicc(ev.get("ssh")).get("client"))
        if _texto(cliente.get("software_version")):
            ssh[_texto(cliente["software_version"], 80)] += 1
            indicios.add("ssh-%s-%s" % (cliente.get("proto_version", ""), cliente["software_version"]))
        h = _dicc(cliente.get("hassh"))
        if _texto(h.get("hash")):
            hassh[_texto(h["hash"], 40)] += 1
        tls = _dicc(ev.get("tls"))
        if _texto(_dicc(tls.get("ja3")).get("hash")):
            ja3[_texto(tls["ja3"]["hash"], 40)] += 1
        if _texto(tls.get("ja4")):
            ja4[_texto(tls["ja4"], 60)] += 1
        web = _dicc(ev.get("http"))
        if _texto(web.get("http_user_agent")):
            agentes[_texto(web["http_user_agent"])] += 1
            indicios.add(web["http_user_agent"])
        if _texto(web.get("url")):
            urls[("%s %s" % (_texto(web.get("http_method"), 10), _texto(web["url"], 120))).strip()] += 1
        if not firma:
            continue
        marcas.append(ts)
        indicios.add(firma)
        s = al.get("severity")
        sev = min(sev, s if isinstance(s, int) and s > 0 else 9)
        f = firmas.setdefault(firma, {"firma": firma, "sid": al.get("signature_id"), "alertas": 0,
                                      "categoria": categoria(firma), "tipo": tipo(firma, categoria(firma)),
                                      "tecnicas": _metadato(al, "mitre_technique_name"),
                                      "cve": _cve(al, firma)})
        f["alertas"] += 1
        dp = ev.get("dest_port")
        if isinstance(dp, int) and dp:
            puertos["%d/%s" % (dp, _texto(ev.get("proto"), 10).lower())] += 1
        if dst:
            objetivos[(pid, dst)] += 1
    marcas.sort()
    lista = sorted(firmas.values(), key=lambda f: (-f["alertas"], f["firma"]))
    texto = " ".join(indicios).lower()
    herramientas = list(dict.fromkeys(nombre for clave, nombre in _HERRAMIENTAS if clave in texto))
    principal = principal_de(lista)
    p = {
        "alertas": len(marcas), "primera_us": marcas[0] if marcas else None,
        "ultima_us": marcas[-1] if marcas else None, "marcas": marcas, "severidad": sev if sev < 9 else None,
        "firmas": lista[:20], "total_firmas": len(lista), "tipo": principal,
        "puertos": [_fila_puerto(k, n) for k, n in puertos.most_common(20)], "total_puertos": len(puertos),
        "objetivos": [{"ip": d, "pid": pid, "alertas": n} for (pid, d), n in objetivos.most_common(20)],
        "total_objetivos": len(objetivos),
        "salientes": sorted(salientes.values(), key=lambda s: -s["alertas"])[:20],
    }
    p["huella"] = {"herramientas": herramientas, "ssh": _mas(ssh), "hassh": _mas(hassh), "ja3": _mas(ja3),
                   "ja4": _mas(ja4), "navegadores": _mas(agentes), "peticiones": _mas(urls, 8)}
    p["conducta"] = conducta(p)
    p["huella"]["id"] = _id_huella(p) if marcas else ""
    return p


def principal_de(firmas):
    """El tipo que define al atacante: el de más peso y, a igualdad, el de más alertas."""
    if not firmas:
        return "otro"
    total = Counter()
    for f in firmas:
        total[f["tipo"]] += f["alertas"]
    return max(total, key=lambda t: (TIPOS[t][2], total[t], t))


def _mas(c, n=5):
    return [k for k, _v in c.most_common(n)]


def _fila_puerto(clave, n):
    s = PUERTOS.get(_puerto(clave))
    return {"puerto": clave, "alertas": n, "servicio": s[0] if s else "", "busca": s[1] if s else ""}


def conducta(p):
    """Cómo actúa: {clave, titulo, detalle, ritmo}."""
    n, obj, pto = p["alertas"], p["total_objetivos"], p["total_puertos"]
    if not n:
        return {"clave": "nada", "titulo": "Sin ataques en este periodo", "detalle": "", "ritmo": ""}
    if pto >= 10 and obj <= 3:
        clave, titulo = "vertical", "Revisa un equipo puerto por puerto"
        det = "Ha probado %d puertos en %d %s." % (pto, obj, "equipo" if obj == 1 else "equipos")
    elif obj >= 10:
        clave, titulo = "barrido", "Recorre tu red buscando el mismo punto débil"
        det = "Ha tocado %d equipos en %d %s." % (obj, pto, "puerto" if pto == 1 else "puertos")
    elif n >= 20:
        clave, titulo = "insistente", "Insiste contra los mismos equipos"
        det = "%d intentos contra %d %s." % (n, obj, "equipo" if obj == 1 else "equipos")
    else:
        clave, titulo = "puntual", "Pocos intentos sueltos"
        det = "%d %s en este periodo." % (n, "intento" if n == 1 else "intentos")
    return {"clave": clave, "titulo": titulo, "detalle": det, "ritmo": _ritmo(p["marcas"])}


def _ritmo(marcas):
    """Si los intentos van a compás, es un programa; con menos de 10 no se dice nada."""
    if len(marcas) < 10:
        return ""
    huecos = [(b - a) / 1e6 for a, b in zip(marcas, marcas[1:])]
    media = sum(huecos) / len(huecos)
    if media <= 0:
        return "Todos los intentos a la vez: es un programa automático."
    desv = math.sqrt(sum((h - media) ** 2 for h in huecos) / len(huecos))
    cada = "%.0f segundos" % media if media < 120 else "%.0f minutos" % (media / 60)
    if desv / media < 0.35:
        return "Un intento cada %s, casi a compás: es un programa automático." % cada
    return "De media, un intento cada %s." % cada


def _id_huella(p):
    """Código corto de cómo actúa: dos IP con el mismo código hacen exactamente lo mismo con lo mismo.
    No identifica a una persona."""
    h = p["huella"]
    partes = [p["conducta"]["clave"]] + sorted(x["puerto"] for x in p["puertos"][:8]) \
        + sorted(str(f["sid"]) for f in p["firmas"][:8]) + sorted(h["herramientas"]) \
        + sorted(h["ssh"]) + sorted(h["hassh"]) + sorted(h["ja3"]) + sorted(h["ja4"])
    return hashlib.sha256("|".join(partes).encode("utf-8")).hexdigest()[:12].upper()


# --- nivel ------------------------------------------------------------------------------------------
def puntuar(alertas, objetivos, clave, feeds, severidad=None, salientes=0, dias=0):
    """{puntos 0-100, nivel bajo|medio|alto, motivos}: cuánto conviene preocuparse y por qué."""
    motivos = []

    def suma(n, texto):
        if n > 0:
            motivos.append({"puntos": n, "texto": texto})
    suma(40 if salientes else 0, "%d %s de tu red ha contactado con esta dirección"
         % (salientes, "equipo" if salientes == 1 else "equipos"))
    suma(TIPOS.get(clave, TIPOS["otro"])[2], TIPOS.get(clave, TIPOS["otro"])[0])
    suma(min(20, int(5 * math.log10(alertas))) if alertas > 1 else 0, "%d alertas" % alertas)
    suma(15 if objetivos >= 20 else 8 if objetivos >= 5 else 0, "%d equipos tuyos atacados" % objetivos)
    suma(25 if feeds >= 2 else 15 if feeds else 0,
         "Está en %d %s de atacantes" % (feeds, "lista pública" if feeds == 1 else "listas públicas"))
    suma(10 if severidad == 1 else 0, "Alguna regla de gravedad máxima")
    suma(10 if dias >= 3 else 0, "Lleva %d días apareciendo" % dias)
    puntos = min(100, sum(m["puntos"] for m in motivos))
    motivos.sort(key=lambda m: -m["puntos"])
    nivel = "alto" if puntos >= 60 else "medio" if puntos >= 30 else "bajo"
    return {"puntos": puntos, "nivel": nivel, "motivos": motivos}


# --- parecidos ------------------------------------------------------------------------------------
def parecidos(ip, origenes, tope=10):
    """Otras IP de entrantes.json que hacen lo mismo (misma regla y al menos la mitad de los puertos en
    común) o que son del mismo bloque /24: suelen ser la misma campaña."""
    yo = origenes.get(ip) or {}
    mis = {str(x) for x in yo.get("puertos") or []}
    red = ip.rsplit(".", 1)[0] + "." if "." in ip else None
    out = []
    for otra, d in origenes.items():
        if otra == ip:
            continue
        sus = {str(x) for x in d.get("puertos") or []}
        igual = bool(yo.get("firma")) and d.get("firma") == yo["firma"] and mis and sus \
            and len(mis & sus) * 2 >= len(mis | sus)
        vecina = bool(red) and otra.startswith(red)
        if igual or vecina:
            out.append({"ip": otra, "pais": d.get("pais", ""), "alertas": int(d.get("alertas") or 0),
                        "por": "ambos" if igual and vecina else "red" if vecina else "conducta"})
    out.sort(key=lambda x: (x["por"] == "conducta", -x["alertas"], x["ip"]))
    return {"total": len(out), "filas": out[:tope]}


# --- qué hacer ------------------------------------------------------------------------------------
def recomendar(p, legitimo=False, en_router=None, activos=0, nunca=False):
    """Pasos concretos, el más urgente primero."""
    out = []
    if p["salientes"]:
        ips = ", ".join(s["ip"] for s in p["salientes"][:3])
        out.append("Revisa ya %s: ha contactado con el atacante y puede estar infectado." % ips)
    if legitimo:
        out.append("Pertenece a un servicio conocido: comprueba que no sea tráfico normal antes de cortarla.")
    estado = (en_router or {}).get("estado")
    if nunca:
        out.append("Está en tu lista «Nunca bloquear»: el panel no la cortará.")
    elif estado == "en_router":
        out.append("Ya está cortada en el router; no tienes que hacer nada con ella.")
    elif estado == "pendiente":
        out.append("Está lista para cortarse en el router en el próximo envío.")
    elif not activos and p["alertas"]:
        out.append("Activa la lista negra automática para que el router corte a los atacantes sin que hagas nada.")
    for x in p["puertos"]:
        s = PUERTOS.get(_puerto(x["puerto"]))
        if s and s[2] not in out:
            out.append(s[2])
        if len(out) >= 5:
            break
    if p["tipo"] == "exploit":
        cves = list(dict.fromkeys(c for f in p["firmas"] for c in f["cve"]))
        out.append("Actualiza los equipos atacados%s." % (" (fallo %s)" % ", ".join(cves[:3]) if cves else ""))
    return out


# --- historial: lo que ya se había visto -----------------------------------------------------------
ESQUEMA = """
      CREATE TABLE IF NOT EXISTS entrante(     -- ataques de internet a la red, por día
        dia  TEXT NOT NULL,
        tipo TEXT NOT NULL,                    -- firma | puerto | ip
        clave TEXT NOT NULL,
        n INTEGER NOT NULL DEFAULT 0,
        primera INTEGER NOT NULL,
        ultima  INTEGER NOT NULL,
        PRIMARY KEY(dia, tipo, clave));
"""


def anotar(acum, ev, dia, ts):
    """Suma a `acum` una alerta que llega de internet (ya se sabe que va de fuera a la red)."""
    firma = (_dicc(ev.get("alert")).get("signature") or "")[:90]
    if not firma or firma.startswith(("ET INFO", "SURICATA ")):
        return
    claves = [("firma", firma)]
    if isinstance(ev.get("dest_port"), int) and ev["dest_port"]:
        claves.append(("puerto", "%d/%s" % (ev["dest_port"], _texto(ev.get("proto"), 10).lower())))
    claves.append(("ip", ev.get("src_ip") or ""))
    for t, clave in claves:
        k = (dia, t, clave)
        v = acum.get(k)
        if v is None:
            if t != "firma" and len(acum) >= MAX_IPS_PASADA:
                continue
            acum[k] = [1, ts, ts]
        else:
            v[0] += 1
            v[1], v[2] = min(v[1], ts), max(v[2], ts)


def guardar(c, acum, ahora):
    """Mete lo anotado en la base y, la primera vez, apunta desde cuándo se está mirando."""
    desde = min([v[1] for v in acum.values()] + [ahora])
    c.execute("INSERT INTO estado(clave,valor) VALUES('entrante_desde',?) ON CONFLICT(clave) DO UPDATE "
              "SET valor=CAST(MIN(CAST(valor AS INTEGER), CAST(excluded.valor AS INTEGER)) AS TEXT)", (str(int(desde)),))
    c.executemany(
        "INSERT INTO entrante(dia,tipo,clave,n,primera,ultima) VALUES(?,?,?,?,?,?) "
        "ON CONFLICT(dia,tipo,clave) DO UPDATE SET n=n+excluded.n, primera=MIN(primera,excluded.primera),"
        "ultima=MAX(ultima,excluded.ultima)",
        [(d, t, k, v[0], int(v[1]), int(v[2])) for (d, t, k), v in acum.items()])


def podar(c, corte_dia):
    c.execute("DELETE FROM entrante WHERE dia < ?", (corte_dia,))
    c.execute("""DELETE FROM entrante WHERE rowid IN (
                   SELECT rowid FROM (
                     SELECT rowid, ROW_NUMBER() OVER (PARTITION BY dia, tipo ORDER BY n DESC, rowid) AS rn
                     FROM entrante)
                   WHERE rn > ?)""", (MAX_IPS_DIA,))


def dias_vista(c, ip):
    """En cuántos días distintos ha atacado esa IP y desde cuándo (epoch; None si no consta)."""
    f = c.execute("SELECT COUNT(*), MIN(primera) FROM entrante WHERE tipo='ip' AND clave=?", (ip,)).fetchone()
    return {"dias": int(f[0] or 0), "primera": f[1]}


def novedades(c, ahora, dia_de):
    """Lo que este punto no había visto antes. `dia_de(epoch)` da el día AAAA-MM-DD con el mismo criterio
    con el que se guardó.

    Una regla o un puerto es NUEVO si apareció por primera vez en los últimos DIAS_NUEVO días teniendo
    al menos DIAS_APRENDER de historia detrás; sin esa historia todo parecería nuevo y no se dice nada."""
    f = c.execute("SELECT valor FROM estado WHERE clave='entrante_desde'").fetchone()
    # el primer día se empezó a medias: no vale para decir cuánto es lo normal
    previos = [d for d in (dia_de(ahora - i * DIA_S) for i in range(1, 15)) if f and d > dia_de(float(f[0]))]
    entra = _nuevas(c, "SELECT tipo, clave, MIN(primera), MAX(ultima), SUM(n) FROM entrante "
                       "WHERE tipo IN ('firma','puerto') GROUP BY tipo, clave",
                    float(f[0]) if f else None, ahora)
    f = c.execute("SELECT MIN(primera) FROM firma_ts").fetchone()
    sale = _nuevas(c, "SELECT 'firma', firma, MIN(primera), MAX(ultima), COUNT(DISTINCT cpe) FROM firma_ts "
                      "GROUP BY firma", f[0], ahora)
    return {"entrantes": entra["filas"], "salientes": sale["filas"],
            "aprendiendo": entra["faltan"], "suben": _suben(c, dia_de(ahora), previos)}


def _nuevas(c, sql, desde, ahora):
    if desde is None:
        return {"faltan": DIAS_APRENDER, "filas": []}
    llevo = (ahora - float(desde)) / DIA_S
    if llevo < DIAS_APRENDER:
        return {"faltan": max(1, math.ceil(DIAS_APRENDER - llevo)), "filas": []}
    filas = [{"clase": t, "clave": k, "primera": int(p), "ultima": int(u), "n": int(n)}
             for t, k, p, u, n in c.execute(sql)
             if p >= ahora - DIAS_NUEVO * DIA_S and p - float(desde) >= DIAS_APRENDER * DIA_S]
    filas.sort(key=lambda x: (-x["primera"], x["clave"]))
    return {"faltan": 0, "filas": filas[:50]}


def _suben(c, hoy, dias_previos):
    """Reglas que hoy llevan SUBE_VECES o más de lo que hacen en un día normal (la mediana)."""
    if len(dias_previos) < DIAS_APRENDER:
        return []
    porfirma = {}
    for d, k, n in c.execute("SELECT dia, clave, n FROM entrante WHERE tipo='firma' AND dia >= ?",
                             (min(dias_previos),)):
        porfirma.setdefault(k, {})[d] = n
    out = []
    for k, dias in porfirma.items():
        n = dias.get(hoy, 0)
        previos = sorted(dias.get(d, 0) for d in dias_previos)
        normal = previos[len(previos) // 2]
        if n >= SUBE_MIN and normal and n >= SUBE_VECES * normal:
            out.append({"clave": k, "hoy": n, "normal": normal, "veces": round(n / normal, 1)})
    out.sort(key=lambda x: (-x["veces"], x["clave"]))
    return out[:20]
