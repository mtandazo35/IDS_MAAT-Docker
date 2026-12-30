"""Que amenaza es cada firma, dicho para quien no es tecnico, y desde cuando la tiene cada abonado.

Lo usa el informe «Para el cliente» (informe_pdf.generar_ejecutivo). El user lo pidio asi
(2026-12-30): que hace cada equipo, desde cuando, que tipo de virus tiene y que puede causar.

Solo se llama virus a lo que la firma identifica: los dominios de terminacion rara, AnyDesk, las
descargas y el P2P se dicen como señal o como uso. Una huella de cifrado (JA3) es siempre
«Posible». No sabe nada de la base ni de los nodos: recibe filas y firmas, devuelve datos.
"""

DETECTADO, POSIBLE, SENAL, CONFIRMAR, NORMAL = ("Detectado", "Posible", "Señal", "Uso a confirmar",
                                                "Uso normal")


def _a(clave, nombre, certeza, fragmentos, que, causa, hacer):
    return {"clave": clave, "nombre": nombre, "certeza": certeza, "fragmentos": fragmentos,
            "que": que, "causa": causa, "hacer": hacer}


# En orden de gravedad; la primera entrada cuyo fragmento aparezca en la firma gana.
_CON_NOMBRE = [
    _a("katana", "Botnet Katana", DETECTADO, ("katana",),
       "Virus de la familia Mirai. Toma el control de routers, cámaras y cajas de TV y los deja a "
       "órdenes de un atacante. El equipo pregunta una y otra vez por los servidores de ese atacante.",
       "Ataques de saturación (DDoS) lanzados desde su red, que llenan el canal de subida y vuelven "
       "lento el servicio de todos. Sus IP públicas pueden terminar en listas negras. Intenta "
       "contagiar otros equipos.",
       "Aislar el equipo hoy. Identificar qué aparato es (router, cámara, caja de TV), restaurarlo de "
       "fábrica, actualizarlo y cambiar la clave. Si es una caja de TV genérica, retirarla."),
    _a("mirai", "Botnet Mirai", DETECTADO, ("mirai botnet", "ela/mirai", "mirai variant"),
       "Virus que toma el control de routers, cámaras y otros aparatos y los deja a órdenes de un "
       "atacante.",
       "Ataques de saturación (DDoS) desde su red, lentitud para todos y listas negras.",
       "Aislar el equipo, restaurarlo de fábrica, actualizarlo y cambiar la clave."),
    _a("escaneo_cpe", "Busca otros equipos para infectar", DETECTADO, ("cpe escanea", "escaneo smb"),
       "El equipo tantea otros aparatos buscando puertas abiertas (administración de routers, "
       "depuración de Android, archivos compartidos). Así se propaga una infección.",
       "Contagio de otros aparatos, reclamos por abuso contra sus IP públicas y bloqueos.",
       "Aislar y revisar el equipo; cerrar el acceso remoto del router y la depuración de Android."),
    _a("gh0st", "Troyano de control remoto (Gh0st / PCRat)", DETECTADO, ("pcrat", "gh0st"),
       "Programa espía para computadoras con Windows: un tercero ve la pantalla, lee el teclado y "
       "saca archivos.",
       "Robo de claves e información del abonado; uso de esa computadora para atacar a otros.",
       "Pasar un antivirus actualizado y, si reaparece, reinstalar el sistema. Cambiar las claves "
       "desde otro equipo."),
    _a("proxy", "Proxy residencial oculto (red IPIDEA)", DETECTADO, ("ipidea",),
       "El aparato presta la conexión del abonado a desconocidos sin que este lo sepa. Suele venir "
       "en cajas de TV baratas o dentro de aplicaciones gratuitas.",
       "Terceros navegan con su IP: fraudes o ataques aparecen como salidos de su red. Consumo de "
       "ancho de banda, listas negras y captchas para sus clientes.",
       "Ubicar la caja de TV, teléfono o aplicación responsable y desinstalarla o retirar el aparato."),
    _a("jocker", "Troyano Jocker (Android)", POSIBLE, ("jocker",),
       "Virus de teléfonos Android que suscribe a servicios de pago y lee los mensajes SMS.",
       "Cobros al dueño del teléfono y robo de códigos de verificación.",
       "Revisar teléfonos y cajas Android, borrar aplicaciones desconocidas y pasar antivirus."),
    _a("innocence", "Botnet InnocenceBot", POSIBLE, ("innocencebot",),
       "La huella de una conexión cifrada coincide con la de este virus de control remoto.",
       "Si se confirma: el equipo obedece órdenes de un tercero.",
       "Vigilar. Si se repite, revisar el equipo con antivirus."),
    _a("kit", "Huella de kit de ataque web", POSIBLE, ("various ek",),
       "La conexión coincide con herramientas que aprovechan fallos del navegador para instalar virus.",
       "Instalación de otros programas maliciosos en ese equipo.",
       "Actualizar sistema y navegador y pasar antivirus."),
    _a("heartbleed", "Servicio con fallo conocido (HeartBleed)", POSIBLE, ("heartbleed",),
       "Un servicio del equipo respondió como si tuviera un fallo antiguo que deja leer su memoria.",
       "Robo de claves guardadas en ese equipo.",
       "Actualizar el aparato o cerrar el servicio expuesto a internet."),
    _a("adware", "Publicidad no deseada (adware)", POSIBLE, ("possible adware",),
       "Aplicación que abre publicidad y envía datos del usuario sin avisar.",
       "Consumo de datos, lentitud y puerta de entrada a programas peores.",
       "Desinstalar las aplicaciones que el usuario no reconozca."),
    _a("venta", "Programas que venden la conexión", CONFIRMAR, ("earn .fm", "earn.fm", "cashraven",
                                                                "bandwidth sharing"),
       "Programas que pagan a quien los instala por compartir su internet con terceros.",
       "Mismo riesgo que un proxy oculto: terceros usan su IP. Consume subida.",
       "Confirmar con el abonado; si no lo instaló, eliminarlo."),
    _a("phishing", "Visitas a páginas de engaño (phishing)", SENAL, ("phishing",),
       "El equipo abrió direcciones que imitan a bancos o servicios para robar claves.",
       "Robo de cuentas si el usuario llega a escribir sus datos.",
       "Avisar al abonado y que cambie sus claves si escribió alguna."),
    _a("reput", "Contactos con sitios de mala reputación", SENAL,
       ("dominio fichado", "poor reputation", "cins", "compromised ip", "dshield", "spamhaus",
        "known attacker"),
       "El equipo se comunicó con direcciones que figuran en listas públicas de sitios maliciosos.",
       "Descarga de virus o robo de datos si el usuario llega a abrir esas páginas.",
       "Vigilar; revisar el equipo si se repite muchos días."),
    _a("tld", "Consultas a direcciones poco comunes (.top, .cc, .su, .to...)", SENAL,
       (" tld", "domain - likely hostile", "a .tk domain"),
       "Terminaciones muy usadas por páginas fraudulentas. Por sí solas no prueban que haya virus.",
       "Publicidad engañosa y páginas de estafa.",
       "No requiere visita. Sirve como alerta temprana."),
    _a("remoto", "Control remoto (AnyDesk, TeamViewer)", CONFIRMAR, ("remote_access",),
       "Programas legítimos para manejar un equipo a distancia. No son virus.",
       "Se usan en estafas telefónicas: el estafador entra al equipo de la víctima.",
       "Preguntar al abonado si lo instaló."),
    _a("archivos", "Descargas y archivos compartidos", NORMAL, ("file_sharing", "p2p", "bittorrent"),
       "Servicios como MediaFire, Mega, TeraBox o BitTorrent. No son virus.",
       "Consumo de ancho de banda; los archivos descargados pueden traer virus.",
       "No requiere acción."),
]

# Para lo que no tiene nombre propio: se decide por la categoria que da el panel a la firma.
_GENERICAS = [
    _a("huella", "Huella de programa malicioso", POSIBLE, (),
       "La huella de una conexión cifrada coincide con la de un programa malicioso conocido.",
       "Si se confirma: el equipo está infectado.", "Revisar el equipo con un antivirus actualizado."),
    _a("malware", "Programa malicioso que contacta a su servidor de control", DETECTADO, (),
       "El equipo se comunicó como lo hace un programa malicioso que recibe órdenes de fuera.",
       "Robo de datos, ataques a terceros desde su red y listas negras.",
       "Aislar el equipo, identificarlo y limpiarlo o restaurarlo de fábrica."),
    _a("minado", "Minado de criptomonedas", DETECTADO, (),
       "Un programa usa el equipo para generar criptomonedas para otra persona.",
       "Aparato lento y caliente, consumo de internet y de luz.",
       "Pasar antivirus y eliminar programas desconocidos."),
    _a("escaneo", "Escaneo de otros equipos", DETECTADO, (),
       "El equipo recorre direcciones de internet buscando equipos con puertas abiertas.",
       "Reclamos por abuso, sus IP públicas en listas negras y bloqueos.",
       "Cortar o aislar el equipo hasta revisarlo."),
    _a("fuerza", "Intentos de adivinar claves", DETECTADO, (),
       "El equipo prueba contraseñas una tras otra en servidores de terceros.",
       "Reclamos por abuso y bloqueo de sus IP públicas.",
       "Cortar o aislar el equipo hasta revisarlo."),
    _a("spam", "Envío de correo no deseado", DETECTADO, (),
       "El equipo envía correo directamente, como hacen los programas de correo basura.",
       "El correo de toda su red puede quedar bloqueado.",
       "Bloquear la salida de correo de ese equipo y revisarlo."),
    _a("exploit", "Intentos de aprovechar fallos", POSIBLE, (),
       "Se vio tráfico que intenta usar un fallo conocido de otro equipo.",
       "Contagio de otros aparatos y reclamos por abuso.", "Revisar el equipo."),
]

CATALOGO = {a["clave"]: a for a in _CON_NOMBRE + _GENERICAS}
ORDEN = {a["clave"]: i for i, a in enumerate(_CON_NOMBRE[:5] + _GENERICAS[1:6] + _CON_NOMBRE[5:]
                                             + [_GENERICAS[0], _GENERICAS[6]])}

# categoria que traducir() da a la firma -> entrada generica
_POR_TRADUCCION = {
    "Botnet CnC": "malware", "Botnet": "malware", "Botnet Mirai": "mirai", "Botnet Katana": "katana",
    "Troyano": "malware", "Ransomware": "malware", "Trafico de malware": "malware",
    "Escaneo de puertos": "escaneo", "Escaneo SSH": "escaneo", "Escaneo Telnet": "escaneo",
    "Escaneo TR-069": "escaneo", "Escaneo saliente": "escaneo", "Fuerza bruta": "fuerza",
    "RDP/VNC": "fuerza", "Spam": "spam", "Criptomineria": "minado", "Exploit": "exploit",
    "BitTorrent / P2P": "archivos", "Mala reputacion": "reput",
}
# categoria del abonado (dashboard.CAT_CPE) -> entrada cuando no hay ninguna firma que lo explique
_POR_CATEGORIA = {"botnet": "malware", "escaneo": "escaneo", "fuerza": "fuerza"}


def clasificar(firma, traduccion=""):
    """La clave del catalogo para esa firma, o None si no se cuenta como amenaza ni como uso."""
    s = str(firma or "").lower()
    for a in _CON_NOMBRE:
        if any(f in s for f in a["fragmentos"]):
            return a["clave"]
    if "ja3" in s:
        return "huella"
    if "adware_pup" in s:
        return "adware"
    clave = _POR_TRADUCCION.get(traduccion)
    if clave == "spam" and ("dns" in s or "dyn" in s):      # consultar un nombre no es enviar correo
        return None
    if clave in ("malware", "spam") and ("possible" in s or "posible" in s or "likely" in s):
        return "huella" if clave == "malware" else "exploit"
    return clave


def historial(filas, desde_periodo, traducir, es_ruido):
    """(inicio, {cpe: [{clave, desde, dias, veces}]}) a partir de las filas (cpe, firma, dia, n) del
    historial de UN punto. `desde`/`dias` son de todo el historial; `veces`, solo del periodo (dias
    >= `desde_periodo`), y lo que no se vio en el periodo no sale. `inicio` es el primer dia
    guardado, o "" sin historial."""
    inicio, vistos, claves = "", {}, {}
    for cpe, firma, dia, n in filas:
        if not inicio or dia < inicio:
            inicio = dia
        if firma not in claves:
            claves[firma] = None if es_ruido(firma) else clasificar(firma, traducir(firma))
        clave = claves[firma]
        if not clave:
            continue
        x = vistos.setdefault(cpe, {}).setdefault(clave, [set(), 0])
        x[0].add(dia)
        if dia >= desde_periodo:
            x[1] += n
    out = {}
    for cpe, suyas in vistos.items():
        out[cpe] = sorted(({"clave": k, "desde": min(d), "dias": len(d), "veces": v}
                           for k, (d, v) in suyas.items() if v), key=lambda e: ORDEN[e["clave"]])
    return inicio, {cpe: v for cpe, v in out.items() if v}


def del_abonado(abonado, categoria, traducir=None):
    """Las amenazas de un abonado de informe_datos, de mas a menos grave. Si es de una categoria
    urgente y ninguna firma lo explica, sale la entrada generica de su categoria: un urgente nunca
    se queda sin decir que tiene."""
    suyas = list(abonado.get("amenazas") or [])
    generica = _POR_CATEGORIA.get(categoria)
    if generica and not any(CATALOGO[e["clave"]]["certeza"] in (DETECTADO, POSIBLE) for e in suyas):
        ts = abonado.get("desde")
        suyas.append({"clave": generica, "desde": _dia(ts), "dias": abonado.get("dias", 0),
                      "veces": abonado.get("alertas", 0)})
    return sorted(suyas, key=lambda e: (_peso(e["clave"]), ORDEN[e["clave"]]))


def _peso(clave):
    return (DETECTADO, POSIBLE, CONFIRMAR, SENAL, NORMAL).index(CATALOGO[clave]["certeza"])


def _dia(ts):
    import time
    return time.strftime("%Y-%m-%d", time.localtime(ts)) if ts else ""


def detectado(amenazas):
    return any(CATALOGO[e["clave"]]["certeza"] == DETECTADO for e in amenazas)
