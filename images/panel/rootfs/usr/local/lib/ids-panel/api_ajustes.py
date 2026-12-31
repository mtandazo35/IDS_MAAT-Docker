"""API de ajustes."""

import json
import os
import re
import time
from datetime import datetime

from api_v1 import Binario, ErrorApi, Ruta


def _texto(pet, campo):
    valor = pet.cuerpo.get(campo, "")
    if not isinstance(valor, str):
        raise ErrorApi(422, "DATOS_INVALIDOS", "El campo debe ser texto.", {campo: "Debe ser texto."})
    return valor


def _fecha(valor, zona):
    if not valor:
        return None
    try:
        return datetime.fromtimestamp(float(valor), zona).isoformat()
    except (ValueError, TypeError, OverflowError, OSError):
        return None


def _formulario(cuerpo):
    form = {}
    for campo, valor in cuerpo.items():
        if isinstance(valor, str):
            form[campo] = [valor]
        elif isinstance(valor, bool):
            if valor or campo not in ("reportar", "doble", "pol_auto"):
                form[campo] = ["1" if valor else "0"]
        elif isinstance(valor, list) and all(isinstance(x, str) for x in valor):
            form[campo] = valor
        else:
            raise ErrorApi(422, "DATOS_INVALIDOS", "El campo no es válido.", {campo: "Tipo no válido."})
    return form


def _accion_perfil(pet, accion, form):
    form["accion"] = [accion]
    with pet.d.usuarios_cerrojo():
        resultado = pet.d.accion_perfil(pet.h, form)
    if resultado[0] == "prohibido":
        raise ErrorApi(403, "PROHIBIDO", "No tienes permiso para esta acción.")
    if resultado[0] != "pagina":
        raise ErrorApi(500, "INTERNO", "No se pudo completar la acción.")
    mensaje, ok = resultado[1:]
    if not ok:
        if mensaje == "Ese usuario no existe.":
            raise ErrorApi(404, "NO_EXISTE", mensaje)
        raise ErrorApi(422, "DATOS_INVALIDOS", mensaje, {"accion": mensaje})
    return 200, {"ok": True, "mensaje": mensaje}


def usuarios(pet):
    if pet.metodo == "GET":
        campos = ("user", "nombre", "correo", "role", "activo", "avatar", "puntos", "permisos", "vence")
        yo = pet.sesion.get("user")
        filas = [dict({k: u[k] for k in campos if k in u}, vencido=pet.d.usuario_vencido(u))
                 for u in pet.d.cargar_usuarios()
                 if u.get("user") == yo or pet.d.usuario_gestionable(u)]
        return 200, {"ok": True, "usuarios": filas}
    form = _formulario(pet.cuerpo)
    for origen, destino in (("usuario", "nuser"), ("clave", "npass"), ("rol", "nrole"),
                            ("nombre", "nnombre"), ("correo", "ncorreo")):
        if origen in form:
            form[destino] = form.pop(origen)
    estado, datos = _accion_perfil(pet, "add_user", form)
    return 201 if estado == 200 else estado, datos


def usuario(pet):
    form = _formulario(pet.cuerpo)
    form["user"] = [pet.params["u"]]
    accion = "del_user" if pet.metodo == "DELETE" else "edit_user"
    if "clave" in form:
        form["npass"] = form.pop("clave")
    if "rol" in form:
        form["role"] = form.pop("rol")
    return _accion_perfil(pet, accion, form)


def usuario_rol(pet):
    form = _formulario(pet.cuerpo)
    form["user"] = [pet.params["u"]]
    if "rol" in form:
        form["role"] = form.pop("rol")
    return _accion_perfil(pet, "rol_user", form)


def usuario_activo(pet):
    valor = pet.cuerpo.get("activo")
    if not isinstance(valor, bool):
        raise ErrorApi(422, "DATOS_INVALIDOS", "Indica el estado del usuario.", {"activo": "Debe ser verdadero o falso."})
    with pet.d.usuarios_cerrojo():
        obj = pet.d.buscar_usuario(pet.params["u"])
        if not obj or (not pet.d.es_admin_ctx() and not pet.d.usuario_gestionable(obj)):
            raise ErrorApi(404, "NO_EXISTE", "Ese usuario no existe.")
        if bool(obj.get("activo", True)) == valor:
            return 200, {"ok": True, "activo": valor}
        resultado = pet.d.accion_perfil(pet.h, {"accion": ["toggle_user"], "user": [pet.params["u"]]})
    if resultado[0] == "prohibido":
        raise ErrorApi(403, "PROHIBIDO", "No tienes permiso para esta acción.")
    if resultado[0] != "pagina" or not resultado[2]:
        mensaje = resultado[1] if resultado[0] == "pagina" else "No se pudo completar la acción."
        raise ErrorApi(422, "DATOS_INVALIDOS", mensaje, {"activo": mensaje})
    return 200, {"ok": True, "activo": valor, "mensaje": resultado[1]}


def rol(pet):
    rol_actual = pet.params["rol"]
    if rol_actual not in pet.d.ROLES:
        raise ErrorApi(404, "NO_EXISTE", "Ese rol no existe.")
    if pet.metodo == "GET":
        roles = pet.d.cargar_roles_dict()
        return 200, {"ok": True, "rol": rol_actual,
                     "permisos": sorted(roles.get(rol_actual, pet.d.permisos.plantilla(rol_actual)))}
    if rol_actual not in pet.d.permisos.ROLES_EDITABLES:
        raise ErrorApi(422, "DATOS_INVALIDOS", "Ese rol no se edita.", {"rol": "No se puede editar."})
    form = _formulario(pet.cuerpo)
    form["role"] = [rol_actual]
    if "permisos" in form:
        form["perm"] = form.pop("permisos")
    return _accion_perfil(pet, "rol_permisos", form)


def confianza(pet):
    if pet.metodo == "GET":
        return 200, {"ok": True, "redes": pet.d.cargar_confianza_det(),
                     "bloqueos": [{"ip": ip, "segundos": segundos, "intentos": intentos}
                                  for ip, segundos, intentos in pet.d.ips_bloqueadas()]}
    return _accion_perfil(pet, "add_trust" if pet.metodo == "POST" else "del_trust",
                          _formulario(pet.cuerpo))


def desbloquear(pet):
    return _accion_perfil(pet, "unlock_ip", _formulario(pet.cuerpo))


def _accion_ajustes(pet, ruta, form):
    resultado = pet.d.accion_post_ajustes(pet.h, ruta, form)
    tipo = resultado[0]
    if tipo == "prohibido":
        raise ErrorApi(403, "PROHIBIDO", "No tienes permiso para esta acción.")
    if tipo == "json":
        datos = dict(resultado[1])
        datos.setdefault("ok", True)
        return 200, datos
    if tipo in ("pagina", "aviso"):
        mensaje, ok = resultado[1:3]
        if not ok:
            raise ErrorApi(422, "DATOS_INVALIDOS", mensaje, {"accion": mensaje})
        return 200, {"ok": True, "mensaje": mensaje}
    raise ErrorApi(500, "INTERNO", "No se pudo completar la acción.")


def _ok_modelo(entrada):
    """True = responde, False = no responde, None = sin comprobar."""
    return {"valida": True, "invalida": False}.get((entrada or {}).get("estado"))


def feeds(pet):
    filas, generado, generado_texto = pet.d.feeds_tabla()
    estados = pet.d.claves_estado()
    def estado(nombre):
        dato = estados.get(nombre) or {}
        return {"estado": dato.get("estado"), "comprobada": _fecha(dato.get("ts"), pet.d.TZ_EC)}
    modelo_estado = pet.d.ia_estado_modelo(estados.get("groq_modelo"))
    modelo_guardado = pet.d.groq_modelo()
    if modelo_guardado and any(x in modelo_guardado.lower() for x in ("guard", "whisper", "tts", "playai", "orpheus", "embed")):
        modelo_estado = {"estado": "invalida", "msg": "Ese modelo no es de chat", "ts": modelo_estado.get("ts")}
    import licencias_feeds
    return 200, {"ok": True, "tabla": filas, "generado": _fecha(generado, pet.d.TZ_EC),
                 "licencias": licencias_feeds.resumen(),
                 "generado_texto": generado_texto,
                 "corriendo": pet.d.feeds_corriendo(),
                 "abusech": {"tiene_clave": pet.d.feeds_auth_configurada(), **estado("abusech")},
                 "aidb": {"tiene_clave": bool(pet.d.aidb_key()), "reportar": pet.d.aidb_reportar_activo(),
                          **estado("aidb")},
                 "groq": {"tiene_clave": pet.d.groq_configurada(), "modelo": modelo_guardado,
                          "modelo_estado": {"ok": _ok_modelo(modelo_estado),
                                            "msg": modelo_estado.get("msg", ""),
                                            "comprobado": _fecha(modelo_estado.get("ts"), pet.d.TZ_EC)},
                          **estado("groq")},
                 "shadowserver": {"tiene_clave": pet.d.shadowserver_configurada(), **estado("shadowserver")},
                 "ia": _ia_ajustes(pet, estados)}


def util_y_activa(d, r):
    """La avería solo se enseña si la IA estaría en el reparto sin ella (útil e interruptor encendido)."""
    return d.ia_proveedores.util(r) and r.get("activa", True) is not False


def _ia_ficha_api(pet, r, estados, est):
    """Una ficha de IA para la pantalla (la clave nunca sale de aquí)."""
    d = pet.d
    eid = r["ranura"]
    est_clave, est_modelo = d.ia_claves_estado(eid)
    clave = estados.get(est_clave) or {}
    modelo = d.ia_estado_modelo(estados.get(est_modelo))
    pausa = d.ia_dominios.pausa_restante(eid)
    averia = r.get("averia") if util_y_activa(d, r) else None
    limpiar = d.ia_cupo.limpiar_ids                  # mensajes viejos guardados con org_/user_/proj_
    util = d.ia_proveedores.util(r)
    return {"id": eid, "proveedor": r["proveedor"], "nombre": r["nombre"], "url": r["url"],
            "tiene_clave": bool(r["key"]), "modelo": r["modelo"],
            "modelo_estado": ({"ok": _ok_modelo(modelo), "msg": limpiar(modelo.get("msg", "") or ""),
                               "comprobado": _fecha(modelo.get("ts"), d.TZ_EC)} if modelo else None),
            "estado": clave.get("estado"), "comprobada": _fecha(clave.get("ts"), d.TZ_EC),
            "cuota": r["cuota"],
            # issue #18: con el tope bajado a mitad del día, «N de M» no enseña N > M
            "gastadas": d.ia_cupo.visible(est.get(d._ia_contador(eid), 0), r["cuota"]),
            "atendidas": int(est.get("atendidas_" + eid, 0) or 0),
            "activa": bool(r.get("activa", True)), "preferida": bool(r.get("preferida")),
            "util": util, "en_reparto": d.ia_proveedores.en_reparto(r),
            "licencia": d.ia_licencias.resumen(r["chat"], r["modelo"], eid),     # edición comercial (issue #32)
            "decision": bool(r.get("decision")),        # modelo de decisión: solo revisa dominios
            "pausa_hasta": _fecha(time.time() + pausa, d.TZ_EC) if pausa else None,
            # fallo de cuenta o configuración: fuera del reparto hasta arreglarlo o hasta `hasta`
            "averia": ({"motivo": limpiar(str(averia.get("motivo") or "")),
                        "codigo": averia.get("codigo"),
                        "hasta": _fecha(averia.get("hasta"), d.TZ_EC)} if averia else None)}


def _ia_ajustes(pet, estados):
    """Las fichas de «IAs soportadas» con su estado, y el orden actual del reparto."""
    d = pet.d
    d.ia_migrar_reparto()                            # una vez; sin clave maestra se reintenta
    est = d._ia_estado()
    fichas = [r for r in d.ia_fichas() if r]
    return {"proveedores": d.ia_proveedores.lista_entradas(),
            "ias": [_ia_ficha_api(pet, r, estados, est) for r in fichas],
            "orden": [r["ranura"] for r in d.ia_ranuras_utiles()]}


def _ranura(pet):
    ranura = pet.params.get("ranura", "")
    if not pet.d.ia_proveedores.es_entrada(ranura):
        raise ErrorApi(404, "NO_EXISTE", "Esa IA no está en la lista de IAs soportadas.")
    return ranura


def _cuerpo_ia(pet, campos):
    datos = {}
    for campo in campos:
        if campo not in pet.cuerpo:
            continue
        valor = pet.cuerpo[campo]
        if campo == "cuota" and isinstance(valor, int) and not isinstance(valor, bool):
            datos[campo] = valor
        elif campo in ("activa", "preferida", "probar", "forzar"):
            if not isinstance(valor, bool):
                raise ErrorApi(422, "DATOS_INVALIDOS", "El campo debe ser sí o no.", {campo: "Debe ser true o false."})
            datos[campo] = valor
        elif isinstance(valor, str):
            datos[campo] = valor
        else:
            raise ErrorApi(422, "DATOS_INVALIDOS", "El campo debe ser texto.", {campo: "Debe ser texto."})
    return datos


def guardar_ia(pet):
    """Clave, modelo, URL, tope, «En el reparto» y «preferida» de una IA (reparto, 2026-12-26)."""
    ranura = _ranura(pet)
    datos = _cuerpo_ia(pet, ("url", "clave", "modelo", "cuota", "activa", "preferida"))
    if not datos:
        raise ErrorApi(422, "DATOS_INVALIDOS", "No hay nada que guardar.", {"clave": "Sin cambios."})
    ok, mensaje, campos = pet.d.ia_guardar_ranura(ranura, datos)
    if not ok:
        raise ErrorApi(422, "DATOS_INVALIDOS", mensaje, campos or {"clave": mensaje})
    return 200, {"ok": True, "mensaje": mensaje}


def reparto_ia(pet):
    """Enciende o apaga una IA en el reparto (sin límite de cuántas a la vez)."""
    ranura = _ranura(pet)
    datos = _cuerpo_ia(pet, ("activa",))
    if "activa" not in datos:
        raise ErrorApi(422, "DATOS_INVALIDOS", "Falta «activa».", {"activa": "Obligatorio."})
    ok, mensaje, campos = pet.d.ia_guardar_ranura(ranura, datos)
    if not ok:
        raise ErrorApi(422, "DATOS_INVALIDOS", mensaje, campos or {"activa": mensaje})
    return 200, {"ok": True, "mensaje": mensaje}


def preferida_ia(pet):
    """Marca (o desmarca) una IA como preferida: recibe las consultas antes que las no preferidas."""
    ranura = _ranura(pet)
    datos = _cuerpo_ia(pet, ("preferida",))
    if "preferida" not in datos:
        raise ErrorApi(422, "DATOS_INVALIDOS", "Falta «preferida».", {"preferida": "Obligatorio."})
    ok, mensaje, campos = pet.d.ia_guardar_ranura(ranura, datos)
    if not ok:
        raise ErrorApi(422, "DATOS_INVALIDOS", mensaje, campos or {"preferida": mensaje})
    return 200, {"ok": True, "mensaje": mensaje}


def modelos_ia(pet):
    ranura = _ranura(pet)
    datos = _cuerpo_ia(pet, ("url", "clave", "probar", "forzar"))
    # «probar»: lo pide el selector (ofrece solo lo que responde); «Comprobar» la clave, no
    url, clave = str(datos.get("url", "")).strip(), str(datos.get("clave", "")).strip()
    if datos.get("probar"):        # «forzar»: el botón de actualizar vuelve a probar todos
        det = pet.d.ia_modelos_probados(ranura, url, clave, forzar=bool(datos.get("forzar")))
    else:
        det = pet.d.ia_modelos_detalle(ranura, url, clave)
    r = pet.d.ia_ranura(ranura)
    # solo los modelos que esta cuenta puede usar; «ocultos» = cuántos se quitaron (sin listarlos)
    modelos = [{k: m[k] for k in ("id", "dueno", "contexto", "sin_comprobar") if k in m} for m in det["modelos"]]
    return 200, {"ok": det["estado"] is True, "msg": pet.d.ia_cupo.limpiar_ids(det["msg"]), "modelos": modelos,
                 "ocultos": int(det.get("ocultos") or 0), "actual": r["modelo"] if r else "",
                 "prueba": det.get("prueba") or ""}


def comprobar_ia(pet):
    ranura = _ranura(pet)
    datos = _cuerpo_ia(pet, ("modelo",))
    return 200, pet.d.ia_probar_modelo_ranura(ranura, datos.get("modelo", "").strip())


def accion_feeds(pet):
    tipo = pet.ruta.rsplit("/", 1)[-1]
    rutas = {"authkey": "/feeds", "aidb": "/feeds/aidb", "groq": "/feeds/groq",
             "reportar": "/feeds/reportar", "probar": "/feeds/probar", "actualizar": "/feeds/actualizar"}
    form = _formulario(pet.cuerpo)
    clave_campo = {"authkey": "authkey", "aidb": "aidbkey", "groq": "groqkey"}.get(tipo)
    if clave_campo and "clave" in form:
        form[clave_campo] = form.pop("clave")
    if tipo == "groq" and "modelo" in form:
        form["groqmodel"] = form.pop("modelo")
    if tipo == "actualizar":
        form["ajax"] = ["1"]
    return _accion_ajustes(pet, rutas[tipo], form)


def _clave_ss(pet, campo):
    """Clave o secreto de Shadowserver: texto imprimible y corto. Nunca se devuelve ni se anota."""
    valor = _texto(pet, campo).strip()
    if not valor or len(valor) > 200 or not valor.isprintable() or " " in valor:
        raise ErrorApi(422, "DATOS_INVALIDOS", "La clave o el secreto no son válidos.", {campo: "No válido."})
    return valor


def shadowserver(pet):
    """Guardar (o quitar) la clave y el secreto de Shadowserver (issue #22). Solo escritura."""
    if pet.cuerpo.get("eliminar") is True:
        pet.d.shadowserver_quitar()
        pet.d.bitacora("CONFIG-FEEDS", "Shadowserver: clave quitada")
        return 200, {"ok": True, "mensaje": "Clave de Shadowserver quitada."}
    ok, mensaje = pet.d.shadowserver_guardar(_clave_ss(pet, "clave"), _clave_ss(pet, "secreto"))
    if not ok:
        raise ErrorApi(422, "DATOS_INVALIDOS", mensaje, {"clave": mensaje})
    pet.d.bitacora("CONFIG-FEEDS", "Shadowserver: clave guardada")
    return 200, {"ok": True, "mensaje": mensaje}


def comprobar_shadowserver(pet):
    """Comprueba la clave guardada o, si llegan, la clave y el secreto pegados (sin guardarlos)."""
    pegada = bool(pet.cuerpo.get("clave") or pet.cuerpo.get("secreto"))
    clave = _clave_ss(pet, "clave") if pegada else ""
    secreto = _clave_ss(pet, "secreto") if pegada else ""
    estado, mensaje, guardada = pet.d.shadowserver_probar(clave, secreto)
    return 200, {"ok": estado == "valida", "estado": estado, "msg": mensaje, "guardada": guardada}


def modelos_groq(pet):
    """Modelos de la cuenta de Groq para elegir uno (con la clave guardada o la que se escribe)."""
    clave = _texto(pet, "clave").strip() if "clave" in pet.cuerpo else ""
    if clave and not clave.startswith("gsk_"):
        raise ErrorApi(422, "DATOS_INVALIDOS", "Las claves de Groq empiezan por gsk_.",
                       {"clave": "No parece una clave de Groq."})
    estado, mensaje, modelos = pet.d.groq_modelos_detalle(clave)
    return 200, {"ok": estado is True, "msg": mensaje, "modelos": modelos,
                 "actual": pet.d.groq_modelo()}


def comprobar_modelo_groq(pet):
    modelo = _texto(pet, "modelo").strip() if "modelo" in pet.cuerpo else pet.d.groq_modelo()
    return 200, pet.d.groq_probar_modelo(modelo)


def revisar_ia_dns_ids(pet):
    dominio = _texto(pet, "dominio").strip().lower().removesuffix(".")
    dns = pet.d.dns_ids
    nunca_de_serie = dominio in dns.NUNCA_BLOQUEAR
    if not dns.dominio_valido(dominio) and not nunca_de_serie:
        raise ErrorApi(422, "DATOS_INVALIDOS", "El dominio no es válido.", {"dominio": "Dominio inválido."})
    veredicto = pet.d.ia_dominios_cache([dominio]).get(dominio) if not nunca_de_serie else None
    if not nunca_de_serie and not veredicto:
        if not pet.d.ia_activa() or not pet.d.ia_con_cupo():
            raise ErrorApi(409, "IA_NO_DISPONIBLE", pet.d.ia_no_disponible_txt())
        cuota_agotada = []
        veredicto = pet.d.ia_revisar_dominios([dominio], "Revisión manual de DNS del IDS", cuota_agotada).get(dominio)
        if cuota_agotada and not veredicto:
            raise ErrorApi(409, "IA_NO_DISPONIBLE", "La IA no está disponible: se agotó la cuota.")
    fuentes = []
    for ident, archivo in (("feeds", "domains.lst"), ("phishing", "phishing.lst")):
        if dominio in dns._dominios_de(pet.d.os.path.join(pet.d.nodos.FEEDS, archivo)):
            fuentes.append(ident)
    for lista in dns.cargar()["listas"]:
        if dominio in dns._dominios_de(dns._ruta_lista(lista["id"])):
            fuentes.append(lista["id"])
    pet.d.bitacora("IA-DOMINIO", dominio + " " + (veredicto["veredicto"] if veredicto else "sin veredicto"))
    return 200, {"ok": True, "dominio": dominio, "veredicto": veredicto, "en_listas": fuentes,
                 "nunca": dns.excluido(dominio), "msg": ("Está en nunca bloquear" if nunca_de_serie else
                 "Revisión terminada." if veredicto else "No se obtuvo un veredicto.")}


def telegram(pet):
    if pet.metodo == "GET":
        return 200, {"ok": True, "tiene_clave": pet.d.telegram_configurado(), "chat": pet.d.telegram_chat(),
                     "avisar_phishing": pet.d.telegram_avisar_phishing()}
    if "avisar_phishing" in pet.cuerpo:
        activo = pet.cuerpo["avisar_phishing"]
        if not isinstance(activo, bool):
            raise ErrorApi(422, "DATOS_INVALIDOS", "Indica el estado del aviso.",
                           {"avisar_phishing": "Debe ser verdadero o falso."})
        if len(pet.cuerpo) == 1:
            pet.d.telegram_set(avisar_phishing=activo)
            return 200, {"ok": True}
        raise ErrorApi(422, "DATOS_INVALIDOS", "Guarda el aviso por separado.",
                       {"avisar_phishing": "Debe enviarse por separado."})
    return _telegram_accion(pet, "/telegram")


def _telegram_accion(pet, ruta):
    form = _formulario(pet.cuerpo)
    for origen, destino in (("token", "tgtoken"), ("chat", "tgchat")):
        if origen in form:
            form[destino] = form.pop(origen)
    return _accion_ajustes(pet, ruta, form)


def telegram_detectar(pet):
    return _telegram_accion(pet, "/telegram/detectar")


def telegram_prueba(pet):
    return _telegram_accion(pet, "/telegram/prueba")


def dns_ids(pet):
    estado = pet.d.dns_ids.cargar()
    real = pet.d._dns_ids_estado_real()
    return 200, {"ok": True, "activo": estado["activo"],
                 "estado": {"propio": estado["dns_propio"], "propio_real": real},
                 "puntos": pet.d._dns_ids_puntos(), "zona": estado["zona"],
                 "fuentes": pet.d.dns_ids.fuentes(estado), "nunca": pet.d.dns_ids.nunca(estado),
                 "bloqueados_ia": pet.d.dns_ids.bloqueados_ia(estado)}


def ia_dns_ids(pet):
    """Quita un dominio de «Bloqueados por la IA»; pasa a «nunca bloquear» para que la IA no lo
    vuelva a bloquear (el user, 2026-12-26)."""
    try:
        dominio = pet.d.dns_ids.quitar_ia(pet.params["dominio"], pet.sesion.get("user", ""))
    except KeyError:
        raise ErrorApi(404, "NO_EXISTE", "El dominio no está en Bloqueados por la IA.") from None
    except ValueError as ex:
        raise ErrorApi(422, "DATOS_INVALIDOS", str(ex)) from None
    pet.d.bitacora("CONFIG-DNS-IDS", "IA -" + dominio + " (pasa a nunca)")
    pet.d._dns_ids_recargar_async()
    return 200, {"ok": True}


def nunca_dns_ids(pet):
    try:
        if pet.metodo == "POST":
            dominio = pet.d.dns_ids.agregar_nunca(pet.cuerpo.get("dominio"), pet.cuerpo.get("nota", ""),
                                                  pet.sesion.get("user", ""))
            signo = "+"
        else:
            dominio = pet.d.dns_ids.borrar_nunca(pet.params["dominio"])
            signo = "-"
        pet.d.bitacora("CONFIG-DNS-IDS", "nunca " + signo + dominio)
        pet.d._dns_ids_recargar_async()
        return 200, {"ok": True}
    except KeyError:
        raise ErrorApi(404, "NO_EXISTE", "El dominio no existe.") from None
    except ValueError as ex:
        raise ErrorApi(422, "DATOS_INVALIDOS", str(ex)) from None


def accion_dns_ids(pet):
    accion = pet.ruta.rsplit("/", 1)[-1]
    ruta = {"activo": "/dns-ids/activar", "propio": "/dns-ids/propio"}[accion]
    form = _formulario(pet.cuerpo)
    valor = pet.cuerpo.get("activo")
    if not isinstance(valor, bool):
        raise ErrorApi(422, "DATOS_INVALIDOS", "Indica el estado.", {"activo": "Debe ser verdadero o falso."})
    form["activo"] = ["1" if valor else "0"]
    return _accion_ajustes(pet, ruta, form)


def listas_dns_ids(pet):
    if pet.metodo == "POST" and pet.ruta.endswith("/actualizar"):
        pet.d._dns_ids_descargar_async(forzar=True)
        return 200, {"ok": True, "mensaje": "Actualización de listas iniciada."}
    try:
        if pet.metodo == "POST":
            fuente = pet.d.dns_ids.agregar(_texto(pet, "nombre"), _texto(pet, "url"), pet.sesion.get("user", ""))
            pet.d.bitacora("CONFIG-DNS-IDS", "Lista agregada: " + fuente["nombre"])
            pet.d._dns_ids_recargar_async()     # la zona ya; la recarga del DNS, en otro hilo
            pet.d._dns_ids_descargar_async()
            return 200, {"ok": True, "fuente": fuente}
        borrar = pet.metodo == "DELETE"
        activa = pet.cuerpo.get("activa")
        if not borrar and not isinstance(activa, bool):
            raise ValueError("Indica si la lista está activa.")
        nombre = pet.d.dns_ids.cambiar_lista(pet.params["id"], activa=activa, borrar=borrar)
        pet.d.bitacora("CONFIG-DNS-IDS", ("Lista quitada: " if borrar else
                                         "Lista activada: " if activa else "Lista desactivada: ") + nombre)
        pet.d._dns_ids_recargar_async()
        if activa and not borrar:
            pet.d._dns_ids_descargar_async()
        return 200, {"ok": True}
    except KeyError:
        raise ErrorApi(404, "NO_EXISTE", "La lista no existe.") from None
    except ValueError as ex:      # incluye «La URL apunta a una red interna.» (DestinoProhibido)
        campo = "url" if "URL" in str(ex) else "nombre" if "nombre" in str(ex) else None
        raise ErrorApi(422, "DATOS_INVALIDOS", str(ex), {campo: str(ex)} if campo else None) from None
    except OSError:
        raise ErrorApi(500, "INTERNO", "No se pudo guardar la configuración de listas del DNS "
                                       "(error al escribir en el disco).") from None


def mikrotik(pet):
    if pet.metodo == "GET":
        config = pet.d.cargar_mk()
        config = {k: v for k, v in config.items()
                  if k.startswith(("LISTA_", "ACCION_", "POL_")) or k == "AUTO_MANTENER"}
        categorias = []
        for cat, nombre, _clases, _defecto in pet.d.CAT_CPE:
            categorias.append({"id": cat, "nombre": nombre, "lista": pet.d.lista_de_categoria(cat),
                               "politica": pet.d.politica_de_clase(cat),
                               "reglas": pet.d.cargar_reglas_propias(cat)})
        datos = {"ok": True, "configuracion": config, "categorias": categorias,
                 "doble": pet.d.conf_dash_get("DOBLE_SENAL", "1") == "1"}
        if pet.h._puede("puntos.atacantes"):
            # «Atacantes de internet por punto»: lo mismo que la tabla de la página vieja (mismo permiso);
            # el modo se guarda con PUT /api/v1/puntos/{pid}/atacantes, como en la ficha
            datos["atacantes_puntos"] = [pet.d.datos_atacantes_punto(r) for r in pet.d.cargar_routers()
                                         if pet.d.nodos.pid_valido(r.get("id", ""))]
            datos["atacantes_lista"] = pet.d.BL_LISTA
        return 200, datos
    resultado = pet.d.accion_mikrotik(pet.h, "/mikrotik", _formulario(pet.cuerpo))
    if resultado[0] == "prohibido":
        raise ErrorApi(403, "PROHIBIDO", "No tienes permiso para esta acción.")
    if resultado[0] != "pagina":
        raise ErrorApi(500, "INTERNO", "No se pudo completar la acción.")
    if not resultado[2]:
        raise ErrorApi(422, "DATOS_INVALIDOS", resultado[1], {"configuracion": resultado[1]})
    return 200, {"ok": True, "mensaje": resultado[1]}


def accion_mikrotik(pet):
    sufijo = pet.ruta.split("/ajustes/mikrotik/", 1)[1]
    ruta = "/mikrotik/" + sufijo
    form = _formulario(pet.cuerpo)
    for campo in ("rid", "cat"):
        valor = pet.q(campo)
        if valor is not None:
            form[campo] = [valor]
    resultado = pet.d.accion_mikrotik(pet.h, ruta, form)
    if resultado[0] == "prohibido":
        raise ErrorApi(403, "PROHIBIDO", "No tienes permiso para esta acción.")
    if resultado[0] == "estado":
        datos = resultado[1]
        return 200, {"ok": "_error" not in datos, "texto": json.dumps(datos, ensure_ascii=False), "estado": datos}
    if resultado[0] != "texto":
        raise ErrorApi(500, "INTERNO", "No se pudo completar la acción.")
    texto = resultado[1]
    return 200, {"ok": texto.startswith("OK "), "texto": texto}


def clave(pet):
    actual = _texto(pet, "actual")
    nueva = _texto(pet, "nueva")
    nueva2 = _texto(pet, "nueva2")
    with pet.d.usuarios_cerrojo():
        ok, mensaje = pet.d.accion_mi_clave(pet.sesion.get("user"), actual, nueva, nueva2, pet.h._sid())
    if not ok:
        raise ErrorApi(422, "DATOS_INVALIDOS", mensaje, {"clave": mensaje})
    return 200, {"ok": True, "mensaje": mensaje}


def foto(pet):
    campo = "foto" if "foto" in pet.cuerpo else "avatar"
    avatar = _texto(pet, campo)
    with pet.d.usuarios_cerrojo():
        ok, mensaje = pet.d.accion_mi_foto(pet.sesion.get("user"), avatar)
    if not ok:
        raise ErrorApi(422, "DATOS_INVALIDOS", mensaje, {"avatar": mensaje})
    return 200, {"ok": True, "mensaje": mensaje}


def empresa(pet):
    if pet.metodo == "GET":
        empresa_actual = pet.d.cargar_empresa()
        return 200, {"ok": True, "nombre": empresa_actual.get("nombre", ""),
                     "logo": empresa_actual.get("logo", ""), "tiene_logo": bool(empresa_actual.get("logo"))}
    nombre, logo = _texto(pet, "nombre"), _texto(pet, "logo")
    ok, mensaje = pet.d.accion_empresa(nombre, logo)
    if not ok:
        raise ErrorApi(422, "DATOS_INVALIDOS", mensaje, {"logo": mensaje})
    return 200, {"ok": True, "mensaje": mensaje}


def resolutores(pet):
    if pet.metodo == "GET":
        return 200, {"ok": True, "resolutores": pet.d.cargar_resolutores(), "detalle": pet.d.detalle_resolutores()}
    notas = pet.cuerpo.get("notas", {})
    if not isinstance(notas, dict) or any(not isinstance(k, str) or not isinstance(v, str) for k, v in notas.items()):
        raise ErrorApi(422, "DATOS_INVALIDOS", "Las notas deben ser textos por resolutor.")
    largas = [k for k, v in notas.items() if len(v) > pet.d.MAX_NOTA_RESOLUTOR]
    if largas:
        mensaje = "La nota es demasiado larga (máximo %d caracteres)." % pet.d.MAX_NOTA_RESOLUTOR
        raise ErrorApi(422, "DATOS_INVALIDOS", mensaje, {"notas": mensaje})
    try:
        n = pet.d.accion_resolutores(_texto(pet, "resolutores"), notas)
    except pet.d.NotasResolutoresNoGuardadas as ex:
        raise ErrorApi(500, "INTERNO", str(ex)) from None
    return 200, {"ok": True, "cantidad": n}


def reglas_suricata(pet):
    if not pet.d.accion_actualizar_reglas():
        raise ErrorApi(409, "CONFLICTO", "La actualización de reglas ya está en curso.")
    return 200, {"ok": True}


_RE_HORA = re.compile(r"\A([01][0-9]|2[0-3]):([0-5][0-9])\Z")


def _datos_reglas(datos, zona):
    prog = datos.get("programa") or {}
    ultima = datos.get("ultima")
    return {"programa": {"activo": bool(prog.get("activo")), "hora": prog.get("hora") or "",
                         "zona": prog.get("zona") or "", "margenMin": prog.get("margen_min"),
                         "proxima": _fecha(prog.get("proxima"), zona)},
            "actual": datos.get("current"), "firmas": datos.get("firmas") or {},
            "releases": [x for x in (datos.get("releases") or []) if isinstance(x, str)][:5],
            "ultima": ({"codigo": ultima.get("codigo") or "", "mensaje": ultima.get("mensaje") or "",
                        "fin": _fecha(ultima.get("fin"), zona)} if isinstance(ultima, dict) else None)}


def reglas_estado(pet):
    codigo, datos, mensaje = pet.d.reglas_programa_estado()
    if codigo != "OK":
        raise ErrorApi(503, "NO_DISPONIBLE", "No se pudo leer el estado de las reglas del orquestador.")
    return 200, dict({"ok": True}, **_datos_reglas(datos, pet.d.TZ_EC))


def reglas_automatica(pet):
    activo = pet.cuerpo.get("activo")
    hora = pet.cuerpo.get("hora")
    if not isinstance(activo, bool):
        raise ErrorApi(422, "DATOS_INVALIDOS", "Indica si se activa.", {"activo": "Debe ser verdadero o falso."})
    if not isinstance(hora, str) or not _RE_HORA.match(hora):
        raise ErrorApi(422, "DATOS_INVALIDOS", "La hora no es válida.", {"hora": "Usa HH:MM, de 00:00 a 23:59."})
    codigo, datos, mensaje = pet.d.reglas_programar(activo, hora)
    if codigo == "INVALIDO":
        raise ErrorApi(422, "DATOS_INVALIDOS", mensaje or "Datos no válidos.")
    if codigo != "OK":
        raise ErrorApi(503, "NO_DISPONIBLE", "El orquestador no pudo cambiar la programación: %s" % (mensaje or codigo))
    return 200, dict({"ok": True}, **_datos_reglas(datos, pet.d.TZ_EC))


def descarga_mikrotik(pet):
    nombre = pet.ruta.rsplit("/", 1)[-1]
    datos = pet.d.destinos_rsc() if nombre == "destinos.rsc" else pet.d.blocklist_rsc()
    return Binario(200, datos.encode("utf-8"), "text/plain; charset=utf-8", nombre)


def actualizacion(pet):
    datos = pet.d.act_estado_json(pet.q("op", ""))
    # sin el servicio del servidor (copia de prueba, o parado) no hay quien instale nada
    datos.update({"ok": True, "busqueda": pet.d.act_busqueda(), "servicio": os.path.exists(pet.d.ORQ_SOCK)})
    return 200, datos


def buscar_actualizacion(pet):
    return 200, {"ok": True, "busqueda": pet.d.act_buscar_ahora()}


def pedir_actualizacion(pet):
    commit = _texto(pet, "commit").strip()
    estado, op, respuesta = pet.d.accion_pedir_actualizacion(commit)
    if estado == "invalido":
        raise ErrorApi(422, "DATOS_INVALIDOS", "La versión pedida no es válida.", {"commit": "Versión no válida."})
    if estado == "curso":
        raise ErrorApi(409, "CONFLICTO", "Ya hay una actualización en curso.")
    if estado == "suscripcion":
        import suscripcion as modulo
        raise ErrorApi(409, "SUSCRIPCION", modulo.bloqueo("actualizar"))
    if estado == "fallo":
        r = respuesta or {}
        raise ErrorApi(503, "NO_DISPONIBLE",
                       pet.d.orq_textos.traducir(r.get("codigo"), r.get("mensaje"), r.get("datos"))
                       or "El servicio del servidor no aceptó la actualización.")
    return 202, {"ok": True, "op_id": op}


def suscripcion(pet):
    """La licencia de este servidor (issue #28). Nunca se devuelve el texto guardado, solo lo que dice."""
    import suscripcion as modulo
    if pet.metodo == "PUT":
        try:
            lic = modulo.guardar(_texto(pet, "licencia"))
        except modulo.Invalida as e:
            raise ErrorApi(422, "DATOS_INVALIDOS", str(e), {"licencia": str(e)}) from None
        except OSError:
            raise ErrorApi(503, "NO_DISPONIBLE", "No se pudo guardar la licencia: revisa el disco.") from None
        pet.d.bitacora("SUSCRIPCION", "licencia de %s: %d punto(s), vence %s"
                       % (lic["cliente"], lic["puntos"], lic["vence"]))
    return 200, dict(modulo.estado(), ok=True, puntos_usados=len(pet.d.nodos.pids_todos()))


RUTAS = [
    Ruta("PUT", "/api/v1/yo/clave", "sesion", clave),
    Ruta("PUT", "/api/v1/yo/foto", "sesion", foto),
    Ruta("GET", "/api/v1/usuarios", "usuarios.editar", usuarios),
    Ruta("POST", "/api/v1/usuarios", "usuarios.editar", usuarios),
    Ruta("PUT", "/api/v1/usuarios/{u}", "usuarios.editar", usuario),
    Ruta("DELETE", "/api/v1/usuarios/{u}", "usuarios.borrar", usuario),
    Ruta("PUT", "/api/v1/usuarios/{u}/rol", "usuarios.editar", usuario_rol),
    Ruta("PUT", "/api/v1/usuarios/{u}/activo", "usuarios.borrar", usuario_activo),
    Ruta("GET", "/api/v1/roles/{rol}", "admin", rol),
    Ruta("PUT", "/api/v1/roles/{rol}", "admin", rol),
    Ruta("GET", "/api/v1/ajustes/confianza", "ajustes.confianza", confianza),
    Ruta("POST", "/api/v1/ajustes/confianza", "ajustes.confianza", confianza),
    Ruta("DELETE", "/api/v1/ajustes/confianza", "ajustes.confianza", confianza),
    Ruta("POST", "/api/v1/ajustes/confianza/desbloquear", "ajustes.confianza", desbloquear),
    Ruta("GET", "/api/v1/ajustes/feeds", "ajustes.feeds", feeds),
    Ruta("PUT", "/api/v1/ajustes/feeds/authkey", "ajustes.feeds", accion_feeds),
    Ruta("PUT", "/api/v1/ajustes/feeds/aidb", "ajustes.feeds", accion_feeds),
    Ruta("PUT", "/api/v1/ajustes/feeds/groq", "ajustes.feeds", accion_feeds),
    Ruta("PUT", "/api/v1/ajustes/feeds/shadowserver", "ajustes.feeds", shadowserver),
    Ruta("POST", "/api/v1/ajustes/feeds/shadowserver/comprobar", "ajustes.feeds", comprobar_shadowserver),
    Ruta("POST", "/api/v1/ajustes/feeds/groq/modelos", "ajustes.feeds", modelos_groq),
    Ruta("GET", "/api/v1/ajustes/feeds/groq/modelos", "ajustes.feeds", modelos_groq),
    Ruta("POST", "/api/v1/ajustes/feeds/groq/comprobar-modelo", "ajustes.feeds", comprobar_modelo_groq),
    Ruta("PUT", "/api/v1/ajustes/ia/{ranura}", "ajustes.feeds", guardar_ia),
    Ruta("POST", "/api/v1/ajustes/ia/{ranura}/modelos", "ajustes.feeds", modelos_ia),
    Ruta("POST", "/api/v1/ajustes/ia/{ranura}/comprobar", "ajustes.feeds", comprobar_ia),
    Ruta("PUT", "/api/v1/ajustes/ia/{ranura}/reparto", "ajustes.feeds", reparto_ia),
    Ruta("PUT", "/api/v1/ajustes/ia/{ranura}/preferida", "ajustes.feeds", preferida_ia),
    Ruta("PUT", "/api/v1/ajustes/feeds/reportar", "ajustes.feeds", accion_feeds),
    Ruta("POST", "/api/v1/ajustes/feeds/probar", "ajustes.feeds", accion_feeds),
    Ruta("POST", "/api/v1/ajustes/feeds/actualizar", "ajustes.feeds", accion_feeds),
    Ruta("GET", "/api/v1/ajustes/telegram", "ajustes.telegram", telegram),
    Ruta("PUT", "/api/v1/ajustes/telegram", "ajustes.telegram", telegram),
    Ruta("POST", "/api/v1/ajustes/telegram/detectar", "ajustes.telegram", telegram_detectar),
    Ruta("POST", "/api/v1/ajustes/telegram/prueba", "ajustes.telegram", telegram_prueba),
    Ruta("GET", "/api/v1/ajustes/dns-ids", "ajustes.dnsids", dns_ids),
    Ruta("POST", "/api/v1/ajustes/dns-ids/revisar-ia", "ajustes.dnsids", revisar_ia_dns_ids),
    Ruta("POST", "/api/v1/ajustes/dns-ids/nunca", "ajustes.dnsids", nunca_dns_ids),
    Ruta("DELETE", "/api/v1/ajustes/dns-ids/nunca/{dominio}", "ajustes.dnsids", nunca_dns_ids),
    Ruta("DELETE", "/api/v1/ajustes/dns-ids/ia/{dominio}", "ajustes.dnsids", ia_dns_ids),
    Ruta("PUT", "/api/v1/ajustes/dns-ids/activo", "ajustes.dnsids", accion_dns_ids),
    Ruta("PUT", "/api/v1/ajustes/dns-ids/propio", "ajustes.dnsids", accion_dns_ids),
    Ruta("POST", "/api/v1/ajustes/dns-ids/listas", "ajustes.dnsids", listas_dns_ids),
    Ruta("POST", "/api/v1/ajustes/dns-ids/listas/actualizar", "ajustes.dnsids", listas_dns_ids),
    Ruta("PUT", "/api/v1/ajustes/dns-ids/listas/{id}", "ajustes.dnsids", listas_dns_ids),
    Ruta("DELETE", "/api/v1/ajustes/dns-ids/listas/{id}", "ajustes.dnsids", listas_dns_ids),
    Ruta("GET", "/api/v1/ajustes/mikrotik", "ajustes.mikrotik", mikrotik),
    Ruta("PUT", "/api/v1/ajustes/mikrotik", "ajustes.mikrotik", mikrotik),
    Ruta("GET", "/api/v1/ajustes/mikrotik/reglas/estado", "ajustes.mikrotik", accion_mikrotik),
    Ruta("GET", "/api/v1/ajustes/mikrotik/reglas/ver", "ajustes.mikrotik", accion_mikrotik),
    Ruta("POST", "/api/v1/ajustes/mikrotik/reglas/verificar", "ajustes.mikrotik", accion_mikrotik),
    Ruta("POST", "/api/v1/ajustes/mikrotik/reglas/plan", "ajustes.mikrotik", accion_mikrotik),
    Ruta("POST", "/api/v1/ajustes/mikrotik/reglas/aplicar", "ajustes.mikrotik", accion_mikrotik),
    Ruta("POST", "/api/v1/ajustes/mikrotik/reglas/quitar", "ajustes.mikrotik", accion_mikrotik),
    Ruta("POST", "/api/v1/ajustes/mikrotik/listas/recargar", "ajustes.mikrotik", accion_mikrotik),
    Ruta("GET", "/api/v1/ajustes/empresa", "ajustes.empresa", empresa),
    Ruta("PUT", "/api/v1/ajustes/empresa", "ajustes.empresa", empresa),
    Ruta("GET", "/api/v1/ajustes/dns", "ajustes.dns", resolutores),
    Ruta("PUT", "/api/v1/ajustes/dns", "ajustes.dns", resolutores),
    Ruta("POST", "/api/v1/ajustes/reglas/actualizar", "ajustes.reglas", reglas_suricata),
    Ruta("GET", "/api/v1/ajustes/reglas", "ajustes.reglas", reglas_estado),
    Ruta("PUT", "/api/v1/ajustes/reglas/automatica", "ajustes.reglas", reglas_automatica),
    Ruta("GET", "/api/v1/mikrotik/destinos.rsc", "ajustes.mikrotik", descarga_mikrotik),
    Ruta("GET", "/api/v1/mikrotik/blocklist.rsc", "ajustes.mikrotik", descarga_mikrotik),
    Ruta("GET", "/api/v1/actualizacion", "ajustes.actualizar", actualizacion),
    Ruta("POST", "/api/v1/actualizacion/buscar", "ajustes.actualizar", buscar_actualizacion),
    Ruta("POST", "/api/v1/actualizacion/pedir", "ajustes.actualizar", pedir_actualizacion),
    Ruta("GET", "/api/v1/ajustes/suscripcion", "ajustes.actualizar", suscripcion),
    Ruta("PUT", "/api/v1/ajustes/suscripcion", "ajustes.actualizar", suscripcion),
]
