"""API de los puntos."""

import uuid
from datetime import datetime, timedelta, timezone

from api_v1 import ErrorApi, Ruta
import puntos_web


def _fecha(valor):
    if valor is None:
        return None
    try:
        return datetime.fromtimestamp(float(valor), timezone(timedelta(hours=-5))).isoformat()
    except (ValueError, TypeError, OverflowError, OSError):
        return None


def _retencion(pid, punto):
    datos = dict(puntos_web.retencion(pid, punto))
    if puntos_web.nodos.limitado():      # el disco es del servidor entero, no de su punto
        datos.update(disco_total=None, disco_libre=None, pct_disco=None)
    return datos


def _gestiona(pet):
    if not puntos_web._gestiona(pet.h):
        raise ErrorApi(403, "PROHIBIDO", "No tienes permiso para ver los puntos.")


def _punto(pet):
    _gestiona(pet)
    pid = pet.params["pid"]
    if not puntos_web.nodos.existe(pid):
        raise ErrorApi(404, "NO_EXISTE", "El punto no existe.")
    return pid


def lista(pet):
    _gestiona(pet)
    estado, puntos = puntos_web.datos_lista(pet.h, limpiar=False)
    filas = []
    for p in puntos:
        pid = p["pid"]
        pps, ultimo = puntos_web.espejo_pps(pid)
        filas.append({"id": pid, "nombre": p.get("nombre") or pid,
                      "estado": p.get("estado"), "avisos": p.get("avisos") or [],
                      "salud": puntos_web.salud(getattr(pet.d, "salud_punto", None), pid),
                      "vpn": puntos_web.situacion_vpn(p), "espejo_pps": pps,
                      "espejo_ultimo": _fecha(ultimo), "retencion": _retencion(pid, p),
                      "suricata": puntos_web._contenedor((p.get("contenedores") or {}).get("suricata")),
                      "alertas_24h": puntos_web.alertas_24h_html(pid, punto=p)[1]})
    cola = estado.get("cola") or {}
    en_curso = cola.get("en_curso")
    visible = (isinstance(en_curso, dict) and
               (not puntos_web.nodos.limitado() or puntos_web.nodos.puede_ver(en_curso.get("pid"))))
    datos_cola = None
    if not puntos_web.nodos.limitado() or visible:
        datos_cola = {"en_curso": ({k: en_curso.get(k) for k in ("orden", "pid", "paso")}
                                  if visible else None)}
        if not puntos_web.nodos.limitado():
            datos_cola["pendientes"] = cola.get("pendientes", 0)
    # lo global del servidor, como la capacidad: no a un usuario limitado a unos puntos
    disco = (estado.get("disco") if isinstance(estado.get("disco"), dict)
             and not puntos_web.nodos.limitado() else None)
    datos = {"ok": True, "puntos": filas, "cola": datos_cola,
             # disco de /srv/ids que publica el orquestador (null sin estado o con uno viejo)
             "disco": ({k: disco.get(k) for k in ("total", "usado", "libre", "srv_ids_libre_pct")}
                       if disco else None),
             "estado_actualizado": _fecha(estado.get("ts")),
             "totales": {"puntos": len(filas),
                         "operativos": sum(f["salud"].get("estado") == "operativa" for f in filas),
                         "vpn_conectadas": sum(f["vpn"].get("clave") == "conectada" for f in filas),
                         "alertas_24h": sum(f["alertas_24h"] or 0 for f in filas)}}
    if not puntos_web.nodos.limitado() and puntos_web._puede(pet.h, "puntos.crear"):
        datos["capacidad"] = ((estado.get("capacidad") or {}).get("caben")) or {}
    return 200, datos


def crear(pet):
    _gestiona(pet)
    nombre = pet.cuerpo.get("nombre")
    if not isinstance(nombre, str):
        raise ErrorApi(422, "DATOS_INVALIDOS", "Escribe el nombre del punto.", {"nombre": "Debe ser texto."})
    # todos los campos del formulario de alta (perfil, ros_version, modo, mk_ip, op…), como texto:
    # los valida validar_formulario_punto igual que en la ruta vieja
    form = {k: ("1" if v is True else "" if v is False else str(v)) for k, v in pet.cuerpo.items()
            if isinstance(v, (str, int, bool)) and not isinstance(v, float)}
    codigo, tipo, mensaje, op_id = puntos_web.datos_crear(pet.d, form)
    if tipo == "ok":
        return 202, {"ok": True, "op_id": op_id}
    if tipo == "validacion":
        raise ErrorApi(422, "DATOS_INVALIDOS", mensaje, {"nombre": mensaje})
    if codigo == 409:
        raise ErrorApi(409, "CONFLICTO", mensaje)
    if codigo == 503:
        raise ErrorApi(503, "NO_DISPONIBLE", mensaje)
    raise ErrorApi(422, "DATOS_INVALIDOS", mensaje, {"nombre": mensaje})


def ficha(pet):
    pid = _punto(pet)
    base = puntos_web.datos_ficha(pet.h, pid)
    p = base["punto"]
    router = puntos_web._router(pet.d, pid) or {}
    su = p.get("suricata") or {}
    cliente = p.get("vpn_cliente") or {}
    cont = p.get("contenedores") or {}
    # issue #12: descarte real (diferencias entre stats), edad del último stats y fecha de las reglas
    sensor = (getattr(pet.d, "estado_sensor", None) or (lambda _pid: {}))(pid) or {}
    desc = sensor.get("descarte") or {}
    desc_tz = sensor.get("descarte_tzsp") or {}     # lo que se pierde antes de la captura (receptor TZSP)
    datos = {"id": pid, "nombre": p.get("nombre") or pid,
             "resumen": {"estado": p.get("estado"), "avisos": p.get("avisos") or [],
                         "salud": base["salud"], "espejo_pps": base["espejo"][0],
                         "espejo_ultimo": _fecha(base["espejo"][1]),
                         "suricata": {"estado": puntos_web._contenedor(cont.get("suricata")),
                                      "paquetes": su.get("kernel_packets"), "descartados": su.get("kernel_drops"),
                                      "descarte_pct": desc.get("pct"),
                                      "descarte_ventana_pct": desc.get("pct_ventana"),
                                      "descarte_nivel": desc.get("nivel") or "nd",
                                      "descarte_tzsp_pct": desc_tz.get("pct"),
                                      "descarte_tzsp_ventana_pct": desc_tz.get("pct_ventana"),
                                      "descarte_tzsp_nivel": desc_tz.get("nivel") or "nd",
                                      "stats_edad_s": sensor.get("stats_edad"),
                                      "reglas_fecha": _fecha(sensor.get("reglas_ts"))},
                         "alertas_24h": puntos_web.alertas_24h_html(pid, punto=p)[1],
                         "retencion": _retencion(pid, p),
                         "perfil": p.get("perfil"), "ros_version": p.get("ros_version")},
             "vpn": {"situacion": base["vpn"], "directo": base["directo"],
                     "contenedor": puntos_web._contenedor(cont.get("vpn")),
                     "ip_real": cliente.get("ip_real"), "puerto": p.get("puerto"),
                     "red_tunel": p.get("tun_net"), "sensor": p.get("sensor"),
                     "tzsp_puerto": p.get("tzsp_puerto"), "mk_ip": p.get("mk_ip")},
             "api": {"usuario": router.get("USER") or "", "puerto": p.get("api_puerto") or 8729},
             "prefijos": {"redes": p.get("redes") or [],
                          "cobertura": puntos_web.cobertura_prefijos(pid, p)},
             "logs": {"disponible": puntos_web._puede(pet.h, "puntos.logs")},
             "baja": {"disponible": puntos_web._puede(pet.h, "puntos.borrar")}}
    if "origen_ip" in p:
        # «Origen de la VPN» de la ficha vieja: la orden para fijarlo solo se le da al administrador
        datos["vpn"]["origen"] = puntos_web.datos_origen(pid, p, puntos_web._es_admin(pet.h))
    if puntos_web._puede(pet.h, "puntos.api"):
        datos["api"].update({"tls": str(router.get("TLS", "1")) != "0",
                             "enviar": str(router.get("ENABLED", "0")) == "1",
                             "clave_guardada": bool(router.get("PASS")),
                             "huella_fijada": bool(router.get("CERT_FP"))})
        if router.get("CERT_FP"):
            # confirmada (por quién y cuándo) o fijada automáticamente («Revisar la huella»)
            estado_huella = getattr(pet.d, "huella_estado", None)
            datos["api"]["huella"] = {
                "estado": estado_huella(router) if estado_huella else "confirmada",
                "fijada": puntos_web._huella_fijada(pet.d, router),
                "quien": router.get("CERT_FP_QUIEN") or None,
                "cuando": _fecha(router.get("CERT_FP_CUANDO"))}
    if puntos_web._puede(pet.h, "puntos.telegram"):
        datos["telegram"] = {"chat": puntos_web._tg_chat(pet.d, pid),
                             "bot_configurado": puntos_web._tg_bot(pet.d)}
    if puntos_web._puede(pet.h, "puntos.atacantes"):
        modo = puntos_web._atac(pet.d, "atacantes_modo")
        datos["atacantes"] = {"modo": modo(pid) if modo else ""}
    return 200, {"ok": True, "punto": datos}


def huella(pet):
    pid = _punto(pet)
    texto, _p, _rt, _sha, _error = puntos_web.datos_huella(pet.h, pid)
    return 200, {"ok": True, "texto": texto}


def borrar(pet):
    pid = _punto(pet)
    confirmar = pet.cuerpo.get("confirmar", "")
    limpiar = pet.cuerpo.get("limpiar_router", False)
    if not isinstance(confirmar, str) or not isinstance(limpiar, bool):
        raise ErrorApi(422, "DATOS_INVALIDOS", "Los datos de la baja no son válidos.",
                       {"confirmar": "Escribe el nombre del punto.", "limpiar_router": "Debe ser verdadero o falso."})
    confirmar = confirmar.strip()
    error = puntos_web.validar_baja(pet.d, pid, confirmar)
    if error:
        raise ErrorApi(422, "DATOS_INVALIDOS", error, {"confirmar": error})
    codigo, datos = puntos_web.datos_baja_en_trabajo(pet.d, pid, confirmar, limpiar, str(uuid.uuid4()))
    if codigo != 200:
        raise ErrorApi(409, "CONFLICTO", datos["error"])
    return 202, {"ok": True, "op_id": datos["trabajo"], "orden": datos["orden"], "nota": datos["nota"]}


def _accion(pet, funcion, campos, campo_error="accion"):
    pid = _punto(pet)
    form = dict(pet.cuerpo)
    for campo in campos:
        if campo in form and not isinstance(form[campo], str):
            raise ErrorApi(422, "DATOS_INVALIDOS", "El campo debe ser texto.", {campo: "Debe ser texto."})
    if "sin_limpiar" in form and not isinstance(form["sin_limpiar"], bool):
        raise ErrorApi(422, "DATOS_INVALIDOS", "El campo debe ser verdadero o falso.",
                       {"sin_limpiar": "Debe ser verdadero o falso."})
    return _resultado_accion(funcion(pet.h, pid, form, datos=True), campo_error)


def api(pet):
    form = dict(pet.cuerpo)
    accion = form.get("accion", "guardar")
    if accion in ("confirmar", "olvidar"):
        form["accion"] = accion + "_huella"
    if isinstance(form.get("api_puerto"), int) and not isinstance(form["api_puerto"], bool):
        form["api_puerto"] = str(form["api_puerto"])
    for campo in ("enabled", "tls"):
        if campo in form and not isinstance(form[campo], bool):
            raise ErrorApi(422, "DATOS_INVALIDOS", "El campo debe ser verdadero o falso.",
                           {campo: "Debe ser verdadero o falso."})
    campos = ("accion", "api_puerto", "user", "pass", "huella", "op")
    pid = _punto(pet)
    for campo in campos:
        if campo in form and not isinstance(form[campo], str):
            raise ErrorApi(422, "DATOS_INVALIDOS", "El campo debe ser texto.", {campo: "Debe ser texto."})
    return _resultado_accion(puntos_web.accion_api(pet.h, pid, form, datos=True))


def _resultado_accion(resultado, campo_error="accion"):
    mensaje, codigo, ok, extra = resultado
    if not ok:
        if codigo in (400, 422):
            raise ErrorApi(422, "DATOS_INVALIDOS", mensaje, {campo_error: mensaje})
        if codigo == 409:
            raise ErrorApi(409, "CONFLICTO", mensaje)
        if codigo in (501, 502, 503):
            raise ErrorApi(503, "NO_DISPONIBLE", mensaje)
        raise ErrorApi(500, "INTERNO", "No se pudo completar la acción.")
    datos = {"ok": True, "mensaje": mensaje}
    if isinstance(extra, dict):
        datos.update(extra)
    return 200, datos


def desbanear(pet):
    return _accion(pet, puntos_web.accion_desbanear, ("ip", "op"), "ip")


def telegram(pet):
    return _accion(pet, puntos_web.accion_telegram, ("accion", "chat", "op"), "chat")


def atacantes(pet):
    return _accion(pet, puntos_web.accion_atacantes, ("accion", "modo", "op"), "modo")


def logs(pet):
    pid = _punto(pet)
    parte, lineas, respuesta = puntos_web.datos_logs(pet.h, pid, {"parte": pet.q("parte")})
    if lineas is None:
        raise ErrorApi(503, "NO_DISPONIBLE", puntos_web._orq.traducir(
            respuesta.get("codigo"), respuesta.get("mensaje")))
    return 200, {"ok": True, "parte": parte, "lineas": lineas}


def _encolar(pet, orden, parametros):
    token = pet.cuerpo.get("op") or ""
    if not isinstance(token, str):
        raise ErrorApi(422, "DATOS_INVALIDOS", "El identificador debe ser texto.", {"op": "Debe ser texto."})
    estado, op_id, mensaje = puntos_web.encolar_orden(
        pet.d, parametros["pid"], orden, parametros,
        puntos_web._usuario(pet.d), puntos_web._ip(pet.d), token=token)
    if estado not in ("aceptada", "repetida"):
        raise ErrorApi(409, "CONFLICTO", mensaje)
    return 202, {"ok": True, "op_id": op_id}


def regenerar(pet):
    pid = _punto(pet)
    return _encolar(pet, "punto.vpn.regenerar", {"pid": pid})


def servicio(pet):
    pid = _punto(pet)
    accion = pet.ruta.rsplit("/", 1)[-1]
    return _encolar(pet, puntos_web.ACCIONES_COLA[accion], {"pid": pid})


def prefijos(pet):
    pid = _punto(pet)
    texto = pet.cuerpo.get("redes", "")
    if not isinstance(texto, str):
        raise ErrorApi(422, "DATOS_INVALIDOS", "Las redes deben ser texto.", {"redes": "Debe ser texto."})
    redes, error = puntos_web.validar_redes(texto)
    if error:
        raise ErrorApi(422, "DATOS_INVALIDOS", error, {"redes": error})
    return _encolar(pet, "punto.ajustar", {"pid": pid, "redes_abonados": redes})


def retencion(pet):
    """Máximo de días de eventos del punto (1-90). El orquestador solo lo guarda: la poda lo aplica en
    su siguiente pasada y no se recrea nada."""
    pid = _punto(pet)
    dias = pet.cuerpo.get("dias")
    if isinstance(dias, str) and dias.strip().isdigit():
        dias = int(dias.strip())
    if isinstance(dias, bool) or not isinstance(dias, int) or not 1 <= dias <= puntos_web.RETENCION_MAX_DIAS:
        msg = "Los días deben ser un número entero de 1 a %d." % puntos_web.RETENCION_MAX_DIAS
        raise ErrorApi(422, "DATOS_INVALIDOS", msg, {"dias": msg})
    return _encolar(pet, "punto.ajustar", {"pid": pid, "retencion_dias": dias})


def comandos(pet):
    """Lo que la ficha vieja enseña en «VPN»: los comandos para el MikroTik con la clave puesta (la clave
    siempre a la vista, como en la ficha; en disco sigue cifrada) o, si es directo, los datos del espejo."""
    pid = _punto(pet)
    p = puntos_web.nodos.punto(pid) or {}
    # como la ficha: los datos del espejo de un directo los ve quien ve la ficha; los comandos y la
    # clave de la VPN, solo con «Ver los comandos y la clave de la VPN»
    if not puntos_web.es_directo(p) and not puntos_web._puede(pet.h, "puntos.vpn_ver"):
        raise ErrorApi(403, "PROHIBIDO", "No tienes permiso para ver los comandos ni la clave de la VPN.")
    r, cmds, cmds_txt, puesta = puntos_web.datos_comandos(pet.d, pid)
    if not cmds:
        raise ErrorApi(503, "NO_DISPONIBLE", "No se pudieron obtener los comandos: %s"
                       % puntos_web._orq.traducir(r.get("codigo"), r.get("mensaje")))
    directo = puntos_web.es_directo(p)
    usuario = None
    if puesta:
        m = puntos_web.re.search(r"(?:^|\s)user=(\S+)", cmds_txt or "")
        usuario = m.group(1) if m else None
    # «Recomendaciones antes de pegar» y los avisos en rojo: la cabecera del script, como en la ficha
    recomendaciones, avisos = [], []
    if not directo:
        partes = puntos_web._orq.partir_comandos(cmds_txt or "")
        if "todo" in partes:
            avisos = puntos_web.avisos_lineas(cmds_txt)
        else:
            recomendaciones = puntos_web.recomendaciones(partes.get("cabecera", ""))
            avisos = puntos_web.avisos_lineas(partes.get("cabecera", ""))
    return 200, {"ok": True, "directo": directo, "comandos": cmds if directo else cmds_txt,
                 "clave_puesta": bool(puesta), "usuario": usuario, "clave": puesta or None,
                 "ros_version": p.get("ros_version"), "recomendaciones": recomendaciones,
                 "avisos": avisos}


RUTAS = [
    Ruta("GET", "/api/v1/puntos/{pid}/comandos", "puntos.ver", comandos),
    Ruta("GET", "/api/v1/puntos", "puntos.ver", lista),
    Ruta("POST", "/api/v1/puntos", "puntos.crear", crear),
    Ruta("GET", "/api/v1/puntos/{pid}", "puntos.ver", ficha),
    Ruta("GET", "/api/v1/puntos/{pid}/huella", "puntos.api", huella),
    Ruta("DELETE", "/api/v1/puntos/{pid}", "puntos.borrar", borrar),
    Ruta("POST", "/api/v1/puntos/{pid}/api", "puntos.api", api),
    Ruta("POST", "/api/v1/puntos/{pid}/desbanear", "puntos.desbanear", desbanear),
    Ruta("PUT", "/api/v1/puntos/{pid}/telegram", "puntos.telegram", telegram),
    Ruta("PUT", "/api/v1/puntos/{pid}/atacantes", "puntos.atacantes", atacantes),
    Ruta("GET", "/api/v1/puntos/{pid}/logs", "puntos.logs", logs),
    Ruta("POST", "/api/v1/puntos/{pid}/regenerar", "puntos.vpn_regenerar", regenerar),
    Ruta("POST", "/api/v1/puntos/{pid}/arrancar", "puntos.arrancar", servicio),
    Ruta("POST", "/api/v1/puntos/{pid}/parar", "puntos.arrancar", servicio),
    Ruta("POST", "/api/v1/puntos/{pid}/reiniciar", "puntos.arrancar", servicio),
    Ruta("PUT", "/api/v1/puntos/{pid}/prefijos", "puntos.prefijos", prefijos),
    Ruta("PUT", "/api/v1/puntos/{pid}/retencion", "puntos.prefijos", retencion),
]
