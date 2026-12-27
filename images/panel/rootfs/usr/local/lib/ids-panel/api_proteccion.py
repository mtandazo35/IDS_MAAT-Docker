"""Consultas de protección para la API del panel."""

import json
from datetime import datetime

from api_v1 import Binario, ErrorApi, Ruta


def _fecha(valor, zona):
    if not valor:
        return None
    try:
        return datetime.fromtimestamp(float(valor), zona).isoformat()
    except (ValueError, TypeError, OverflowError, OSError):
        return None


def reputacion(pet):
    texto = (pet.q("ips", "") or "").strip()
    if texto and not pet.h._puede("reputacion.consultar"):
        raise ErrorApi(403, "PROHIBIDO", "No tienes permiso para consultar reputación.")
    if not texto:
        datos = pet.d.datos_reputacion()
        visibles = {r.get("id") for r in datos["routers"]}
        declaraciones = {k: v for k, v in datos["declaraciones"].items() if k in visibles}
        entradas = {e for valores in declaraciones.values() for e in valores}
        d = pet.d
        # candidatos con su botón Cuarentena, «qué toca hacer ahora» y el plan de bloqueo, por entrada
        analisis = {ent: d.datos_publica(rid, ent, datos["historial"].get(ent), datos["cache"].get(ent),
                                         datos["dnsbl"].get(ent), datos["limpio"])
                    for rid, valores in declaraciones.items() for ent in valores}
        return 200, {"ok": True, "resultados": [], "aviso": "", "analisis": analisis,
                     "configurada": pet.d.aidb_configurada(), "restantes": pet.d.aidb_restantes(),
                     "restantes_red": pet.d.aidb_restantes_bloque(), "publicas": declaraciones,
                     "historial": {k: v for k, v in datos["historial"].items() if k in entradas},
                     "dnsbl": {k: v for k, v in datos["dnsbl"].items() if k in entradas},
                     "cache": {k: v for k, v in datos["cache"].items() if k in entradas},
                     "dias_sin_abuso": datos["limpio"]}
    resultados, aviso = pet.d.aidb_lote(texto, refrescar=bool(pet.query.get("refrescar")))
    return 200, {"ok": True, "resultados": [
        {"ip": ip, "datos": datos, "origen": origen, "error": error}
        for ip, datos, origen, error in resultados], "aviso": aviso}


def reputacion_ficha(pet):
    ip = pet.params["ip"].strip()
    valida, motivo = pet.d.aidb_ip_valida(ip)
    if not valida:
        raise ErrorApi(422, "DATOS_INVALIDOS", motivo, {"ip": motivo})
    if not pet.d.aidb_al_alcance(ip):
        raise ErrorApi(403, "PROHIBIDO", "No tienes acceso a esta dirección.")
    datos, origen, error = pet.d.aidb_consultar(ip)
    if not datos:
        raise ErrorApi(503, "NO_DISPONIBLE", error or "No se pudo consultar la dirección.")
    return 200, {"ok": True, "ip": ip, "datos": datos, "origen": origen}


def publicas_estado(pet):
    return 200, {"ok": True, "revisando": pet.d.publicas_revisando()}


def cuarentena(pet):
    datos = pet.d.datos_cuarentena()
    # el aviso de arriba de la pagina vieja (verde, rojo «Falta configurar la conexión» o gris) y
    # la tarjeta «Salud del sensor»; los routers no salen (llevan la clave de la API)
    return 200, {"ok": True, **{k: v for k, v in datos.items() if k != "routers"},
                 "estado_envio": pet.d.estado_envio_cuarentena(datos["routers"], datos["listos"]),
                 "sensor": pet.d.estado_sensor() or None, "refresco_s": pet.d.REFRESH_SECS}


def cuarentena_ficha(pet):
    ip = (pet.q("ip", "") or "").strip()
    if not ip:
        raise ErrorApi(422, "DATOS_INVALIDOS", "Indica una IP.", {"ip": "Indica una IP."})
    try:
        datos = pet.d.datos_ficha_cuarentena(ip)
    except (pet.d.nodos.NodoInvalido, pet.d.nodos.NodoInexistente):
        raise ErrorApi(404, "NO_EXISTE", "El punto no existe.")
    return 200, {"ok": True, **{k: v for k, v in datos.items() if k != "datos"}}


def cuarentena_quitar(pet):
    lista = pet.cuerpo.get("lista", "normal")
    permisos = {"normal": "cuarentena.enviar", "graduada": "cuarentena.graduada", "dns": "cuarentena.dns"}
    if not isinstance(lista, str) or lista not in permisos:
        raise ErrorApi(422, "DATOS_INVALIDOS", "Lista no válida.", {"lista": "Lista no válida."})
    if not pet.h._puede(permisos[lista]):
        raise ErrorApi(403, "PROHIBIDO", "No tienes permiso para modificar esa lista.")
    ips = pet.cuerpo.get("ips")
    if not isinstance(ips, list) or not ips or len(ips) > 500 or any(not isinstance(ip, str) for ip in ips):
        raise ErrorApi(422, "DATOS_INVALIDOS", "Indica entre 1 y 500 IPs.", {"ips": "Lista de IPs no válida."})
    resultados = []
    for ip in ips:
        r = pet.d.accion_cuarentena_quitar_uno(lista, ip)
        resultados.append({"ip": r["ip"], "ok": r["ok"], "error": r["err"]})
    return 200, {"ok": True, "resultados": resultados}


def cuarentena_enviar(pet):
    lista = pet.cuerpo.get("lista", "normal")
    permisos = {"normal": "cuarentena.enviar", "graduada": "cuarentena.graduada", "dns": "cuarentena.dns"}
    if not isinstance(lista, str) or lista not in permisos:
        raise ErrorApi(422, "DATOS_INVALIDOS", "Lista no válida.", {"lista": "Lista no válida."})
    if not pet.h._puede(permisos[lista]):
        raise ErrorApi(403, "PROHIBIDO", "No tienes permiso para modificar esa lista.")
    ip = pet.cuerpo.get("ip", "")
    if not isinstance(ip, str) or not ip.strip():
        raise ErrorApi(422, "DATOS_INVALIDOS", "Indica una IP.", {"ip": "Indica una IP."})
    q = {"ip": [ip], "score": [str(pet.cuerpo.get("score", ""))]}
    if pet.cuerpo.get("confirmar_vieja") in (True, "1", 1):
        q["confirmar_vieja"] = ["1"]
    ok, mensaje, vieja = pet.d.accion_cuarentena_enviar(lista, q)
    if vieja:
        raise ErrorApi(409, "CONFLICTO", mensaje)
    if not ok:
        if mensaje.startswith(("No se pudo enviar", "Configura y HABILITA", "Ese MikroTik")):
            raise ErrorApi(503, "NO_DISPONIBLE", mensaje)
        raise ErrorApi(422, "DATOS_INVALIDOS", mensaje, {"ip": mensaje})
    return 200, {"ok": True, "mensaje": mensaje}


def cuarentena_enviar_confirmados(pet):
    lista = pet.cuerpo.get("lista", "normal")
    if lista not in ("normal", "dns"):
        raise ErrorApi(422, "DATOS_INVALIDOS", "Lista no válida.", {"lista": "Lista no válida."})
    if lista == "dns" and not pet.h._puede("cuarentena.dns"):
        raise ErrorApi(403, "PROHIBIDO", "No tienes permiso para modificar esa lista.")
    if not pet.nodo:
        raise ErrorApi(400, "NODO_INVALIDO", "Falta el punto de la lista.")
    enviados, mensaje = pet.d.accion_cuarentena_enviar_confirmados(pet.nodo, "dns" if lista == "dns" else "cuar")
    return 200, {"ok": True, "enviados": enviados, "mensaje": mensaje}


def cuarentena_confianza(pet):
    destino = pet.cuerpo.get("destino", "")
    if not isinstance(destino, str) or not destino.strip():
        raise ErrorApi(422, "DATOS_INVALIDOS", "Indica un destino.", {"destino": "Indica un destino."})
    cantidad, mensaje = pet.d.accion_cuarentena_destino_confianza(destino.strip(), quitar=pet.metodo == "DELETE")
    if mensaje == "IP de destino inválida":
        raise ErrorApi(422, "DATOS_INVALIDOS", mensaje, {"destino": mensaje})
    return 200, {"ok": True, "cantidad": cantidad, "mensaje": mensaje}


def cuarentena_destinos(pet):
    ip = pet.cuerpo.get("ip", "")
    if not isinstance(ip, str) or not ip.strip():
        raise ErrorApi(422, "DATOS_INVALIDOS", "Indica una IP.", {"ip": "Indica una IP."})
    ok, mensaje = pet.d.accion_cuarentena_destino(ip.strip(), quitar=pet.metodo == "DELETE")
    if not ok:
        raise ErrorApi(503, "NO_DISPONIBLE", mensaje)
    return 200, {"ok": True, "mensaje": mensaje}


def hallazgos_red(pet):
    """«Hallazgos en mi red»: lo que Shadowserver ve en las IPs de los puntos (issue #22). Solo los
    puntos que ve el usuario; nunca la clave."""
    d = pet.d.hallazgos_red()
    salida = [{"ip": h["ip"], "pid": h["pid"], "punto": h["punto"], "informe": h.get("informe", ""),
               "nombre": h.get("nombre", ""), "puerto": h.get("puerto", ""),
               "protocolo": h.get("protocolo", ""), "detalle": h.get("detalle", ""),
               "primera": _fecha(h.get("primera"), pet.d.TZ_EC), "ultima": _fecha(h.get("ultima"), pet.d.TZ_EC),
               "veces": int(h.get("veces") or 1)} for h in d["hallazgos"]]
    return 200, {"ok": True, "configurada": d["configurada"], "estado": d["estado"],
                 "reintento": _fecha(d["reintento"], pet.d.TZ_EC),
                 "actualizado": _fecha(d["actualizado"], pet.d.TZ_EC), "alta": d["alta"],
                 "hallazgos": salida}


def publicas(pet):
    return 200, {"ok": True, "redes": pet.d.cargar_publicas(), "origen": pet.d.origen_publicas()}


def publicas_entradas(pet):
    entrada = pet.cuerpo.get("entrada", "")
    if not isinstance(entrada, str) or not entrada.strip():
        raise ErrorApi(422, "DATOS_INVALIDOS", "Indica una entrada.", {"entrada": "Indica una entrada."})
    rid = pet.params["rid"]
    if pet.metodo == "POST":
        resultado = pet.d.accion_publicas_agregar(rid, entrada.strip())
        if resultado is None:
            raise ErrorApi(404, "NO_EXISTE", "El punto no existe.")
        nuevas, mal = resultado
        if mal:
            raise ErrorApi(422, "DATOS_INVALIDOS", mal[0], {"entrada": mal[0]})
        return 200, {"ok": True, "nuevas": nuevas}
    if not pet.d.accion_publicas_quitar(rid, entrada.strip()):
        raise ErrorApi(404, "NO_EXISTE", "El punto no existe.")
    return 200, {"ok": True}


def publicas_revisar(pet):
    pet.d.accion_publicas_revisar()
    return 200, {"ok": True}


def publicas_detectar(pet):
    resultado = pet.d.accion_publicas_detectar(pet.params["rid"])
    if resultado is None:
        raise ErrorApi(404, "NO_EXISTE", "El punto no existe.")
    if resultado.get("error"):
        raise ErrorApi(503, "NO_DISPONIBLE", resultado["mensaje"])
    return 200, {"ok": True, **resultado}


def reputacion_denunciar(pet):
    if not pet.h._sin_limite():
        pet.d.bitacora("SIN-PERMISO", "POST /reputacion/denunciar (usuario con puntos asignados)")
        raise ErrorApi(403, "PROHIBIDO", "Denunciar requiere acceso a todos los puntos.")
    c = pet.cuerpo
    ip = c.get("ip", "")
    if not isinstance(ip, str):
        raise ErrorApi(422, "DATOS_INVALIDOS", "IP inválida.", {"ip": "IP inválida."})
    if any(not isinstance(c.get(k, ""), str) for k in ("firma", "proto")):
        raise ErrorApi(422, "DATOS_INVALIDOS", "Los datos de la denuncia no son válidos.", {})
    n = c.get("n", "0") or "0"
    if not str(n).isdigit():
        raise ErrorApi(422, "DATOS_INVALIDOS", "El número de alertas no es válido.", {"n": "Número no válido."})
    ok, mensaje = pet.d.aidb_denunciar(ip.strip(), firma=c.get("firma", ""),
        dport=c.get("dport", ""), proto=c.get("proto", ""), n=n,
        quien=getattr(pet.d.CTX, "user", "?"))
    if not ok:
        raise ErrorApi(422, "DATOS_INVALIDOS", mensaje, {})
    return 200, {"ok": True, "mensaje": mensaje}


def atacantes_enviar(pet):
    estado, resultado = pet.d.accion_atacantes_enviar()
    if not resultado.get("ok"):
        raise ErrorApi(409 if estado == 409 else 503,
                       "CONFLICTO" if estado == 409 else "NO_DISPONIBLE", resultado["mensaje"])
    return estado, resultado


def exclusiones(pet):
    reglas = pet.d.cargar_exclusiones(incluir_vencidas=True)
    return 200, {"ok": True, "exclusiones": [
        dict(r, id=pet.d.huella_exclusion(r)) if r.get("motivo") != "(conf)" else r
        for r in reglas]}


def exclusiones_exportar(pet):
    reglas = [r for r in pet.d.cargar_exclusiones() if r.get("motivo") != "(conf)"]
    datos = json.dumps(reglas, ensure_ascii=False, indent=2).encode("utf-8")
    return Binario(200, datos, "application/json; charset=utf-8", "exclusiones.json")


def exclusiones_nunca(pet):
    """«Nunca bloquear» (allowlist de IP/CIDR, una por línea, `pid|ip` para un solo punto): el texto tal cual."""
    if pet.metodo == "GET":
        return 200, {"ok": True, "texto": pet.d.cargar_nunca()}
    texto = pet.cuerpo.get("texto")
    if not isinstance(texto, str):
        raise ErrorApi(422, "DATOS_INVALIDOS", "Falta el texto de «Nunca bloquear».", {"texto": "Debe ser texto."})

    def respuesta(mensaje, ok, _edit):
        # con líneas descartadas lo guardado vale igual: se avisa sin tratarlo como error
        return 200, {"ok": True, "mensaje": mensaje, "advertencia": not ok, "texto": pet.d.cargar_nunca()}

    return pet.h._post_exclusiones({"accion": ["nunca"], "nunca": [texto]}, respuesta=respuesta)


def exclusiones_accion(pet):
    q = {}
    for clave, valor in pet.cuerpo.items():
        if clave in ("accion", "editar", "huella"):
            continue
        if clave == "puertos" and isinstance(valor, list):
            valor = ",".join(str(x) for x in valor)
        q[clave] = [str(valor) if valor is not None else ""]
    if pet.ruta.endswith("/importar"):
        q = {"accion": ["import"], "json": [json.dumps(pet.cuerpo.get("exclusiones"))]}
    elif pet.metodo == "DELETE":
        q = {"accion": ["del"], "huella": [pet.params["id"]]}
    elif pet.metodo == "PUT":
        q["editar"] = [pet.params["id"]]

    def respuesta(texto, ok, edit):
        if not ok and pet.ruta.endswith("/importar") and texto.startswith("Importadas "):
            return 200, {"ok": True, "mensaje": texto, "advertencia": True}
        if not ok:
            raise ErrorApi(422, "DATOS_INVALIDOS", texto, {})
        return (201 if pet.metodo == "POST" and not pet.ruta.endswith("/importar") else 200,
                {"ok": True, "mensaje": texto})

    return pet.h._post_exclusiones(q, respuesta=respuesta)


RUTAS = [
    Ruta("GET", "/api/v1/cuarentena", "cuarentena.ver", cuarentena),
    Ruta("GET", "/api/v1/cuarentena/ficha", "cuarentena.ver", cuarentena_ficha),
    Ruta("DELETE", "/api/v1/cuarentena/ips", "cuarentena.ver", cuarentena_quitar),
    Ruta("POST", "/api/v1/cuarentena/ips", "cuarentena.ver", cuarentena_enviar),
    Ruta("POST", "/api/v1/cuarentena/enviar-confirmados", "cuarentena.masivo", cuarentena_enviar_confirmados),
    Ruta("POST", "/api/v1/cuarentena/destinos-confianza", "cuarentena.confianza", cuarentena_confianza),
    Ruta("DELETE", "/api/v1/cuarentena/destinos-confianza", "cuarentena.confianza", cuarentena_confianza),
    Ruta("POST", "/api/v1/cuarentena/destinos-bloqueados", "cuarentena.destinos", cuarentena_destinos),
    Ruta("DELETE", "/api/v1/cuarentena/destinos-bloqueados", "cuarentena.destinos", cuarentena_destinos),
    Ruta("GET", "/api/v1/reputacion", "reputacion.ver", reputacion),
    Ruta("POST", "/api/v1/reputacion/denuncias", "reputacion.denunciar", reputacion_denunciar),
    Ruta("GET", "/api/v1/reputacion/{ip}", "reputacion.consultar", reputacion_ficha),
    Ruta("GET", "/api/v1/hallazgos-red", "reputacion.ver", hallazgos_red),
    Ruta("GET", "/api/v1/redes-publicas", "ajustes.publicas", publicas),
    Ruta("GET", "/api/v1/redes-publicas/estado", "ajustes.publicas", publicas_estado),
    Ruta("POST", "/api/v1/redes-publicas/revisar", "ajustes.publicas", publicas_revisar),
    Ruta("POST", "/api/v1/redes-publicas/{rid}/entradas", "ajustes.publicas", publicas_entradas),
    Ruta("DELETE", "/api/v1/redes-publicas/{rid}/entradas", "ajustes.publicas", publicas_entradas),
    Ruta("POST", "/api/v1/redes-publicas/{rid}/detectar", "ajustes.publicas", publicas_detectar),
    Ruta("POST", "/api/v1/atacantes/enviar", "puntos.atacantes", atacantes_enviar),
    Ruta("GET", "/api/v1/exclusiones", "ajustes.exclusiones", exclusiones),
    Ruta("GET", "/api/v1/exclusiones/exportar", "ajustes.exclusiones", exclusiones_exportar),
    # antes que /api/v1/exclusiones/{id}: el primer patrón que casa con el método gana
    Ruta("GET", "/api/v1/exclusiones/nunca", "ajustes.exclusiones", exclusiones_nunca),
    Ruta("PUT", "/api/v1/exclusiones/nunca", "ajustes.exclusiones", exclusiones_nunca),
    Ruta("POST", "/api/v1/exclusiones/importar", "ajustes.exclusiones", exclusiones_accion),
    Ruta("POST", "/api/v1/exclusiones", "ajustes.exclusiones", exclusiones_accion),
    Ruta("PUT", "/api/v1/exclusiones/{id}", "ajustes.exclusiones", exclusiones_accion),
    Ruta("DELETE", "/api/v1/exclusiones/{id}", "ajustes.exclusiones", exclusiones_accion),
]
