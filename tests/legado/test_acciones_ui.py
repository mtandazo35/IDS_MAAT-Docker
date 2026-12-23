# -*- coding: utf-8 -*-
"""Acciones por categoria: la UI de Ajustes y las rutas que hablan con el router.

Lo que se protege:
  - la tarjeta trae, por categoria, la lista, el select de accion con la accion guardada
    marcada, el bloque de reglas propias (visible solo con 'propias' y con lo guardado
    dentro), el limite solo en P2P/minado y el resolutor solo en DNS; los botones de ver/
    aplicar/quitar; con varios routers, el selector de router;
  - la ruta de guardado acepta solo acciones de la clase, valida el limite y el resolutor,
    y guarda las reglas propias (si no parsean, lo dice y no las guarda);
  - las rutas plan/aplicar/quitar exigen admin, rechazan una clase desconocida y un router
    sin conexion, eligen el router por id, responden "OK cabecera\\nrsc" y dejan bitacora;
  - nada en la tarjeta o el modal usa dialogos nativos.

Adaptada al panel portado (CONTRATO-F2 §1, §3, §4, §10.1, §10.2): los routers son los
puntos p001/p002 (id = pid); el destino de plan/aplicar/quitar es SIEMPRE el `rid` del
formulario validado (`_router_de_pid` real con `nodos.py` real): `router_defecto`
desaparece y sin rid no se toca ningun router; por eso el selector de router sale tambien
con un solo punto. Las rutas `/routers/*` se quitaron (§4) y la denegacion es `_prohibido`.
"""
import ast
import os
import re
import sys
import unittest
import tempfile
import textwrap

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _comun  # noqa: E402  (pone tests/legado en sys.path)
import extraer  # noqa: E402
RAIZ = extraer.RAIZ
DASH = extraer.fuente("DASH")
ARBOL = extraer.arbol("DASH")
TMP = tempfile.TemporaryDirectory()

fallos = 0


def check(d, c, e=""):
    global fallos
    print(("  OK   " if c else " FALLA ") + d + ("" if c else "  -> " + str(e)))
    if not c:
        fallos += 1


def piezas(nombres, extra=None):
    ns = {"html": __import__("html"), "re": re, "os": os}
    ns.update(extra or {})
    for n in ARBOL.body:
        noms = set()
        if getattr(n, "name", None):
            noms.add(n.name)
        elif isinstance(n, ast.Assign):
            for tg in n.targets:
                for el in (tg.elts if isinstance(tg, ast.Tuple) else [tg]):
                    if isinstance(el, ast.Name):
                        noms.add(el.id)
        if noms & set(nombres):
            exec(ast.get_source_segment(DASH, n) or "", ns)
    return ns


def cuerpo_ruta_in(rutas):
    """El cuerpo del `if ruta in (...)` que contiene esas rutas."""
    for n in ast.walk(ARBOL):
        if (isinstance(n, ast.If) and isinstance(n.test, ast.Compare)
                and getattr(n.test.left, "id", "") == "ruta" and isinstance(n.test.comparators[0], ast.Tuple)
                and rutas[0] in [getattr(e, "value", "") for e in n.test.comparators[0].elts]):
            ls = DASH.split("\n")[n.body[0].lineno - 1:n.body[-1].end_lineno]
            return textwrap.dedent("\n".join(ls))
    raise SystemExit("no se encontro la ruta " + rutas[0])


def cuerpo_ruta_eq(ruta):
    """El cuerpo del `if ruta == "..."` de esa ruta."""
    for n in ast.walk(ARBOL):
        if (isinstance(n, ast.If) and isinstance(n.test, ast.Compare)
                and getattr(n.test.left, "id", "") == "ruta" and isinstance(n.test.ops[0], ast.Eq)
                and getattr(n.test.comparators[0], "value", None) == ruta):
            ls = DASH.split("\n")[n.body[0].lineno - 1:n.body[-1].end_lineno]
            return textwrap.dedent("\n".join(ls))
    raise SystemExit("no se encontro la ruta " + ruta)


def main():
    nod, _sec = _comun.panel(TMP.name)   # nodos.py real: puntos p001 y p002 (CONTRATO-F2 §1)
    # ---------- la tarjeta ----------
    ns = piezas(("CAT_CPE", "CAT_OTROS", "ACCIONES", "ACCIONES_POR_CAT", "ACCION_DEFECTO", "accion_de_clase", "_card_listas"),
                {"nodos": nod,
                 "cargar_routers": lambda: [{"id": "p001", "HOST": "unix:/run/p001/api.sock", "nombre": "Centro"}],
                 "cargar_reglas_propias": lambda c: "/ip firewall raw\nadd chain=prerouting action=drop src-address-list={LISTA}" if c == "botnet" else "",
                 "_mk_globales": lambda: {}})
    h = ns["_card_listas"]({"ACCION_BOTNET": "propias", "ACCION_P2P": "limitar", "ACCION_LIMITE_P2P": "2M",
                            "ACCION_DNS": "redirigir-dns", "ACCION_DNS_IP": "192.0.2.53"})
    # (adaptada 2026-10-28) tras las 7 clases va la lista de atacantes de internet, con sus mismos
    # botones: los conteos por clase se hacen en el tramo de las clases (hc) y la de atacantes, aparte
    ha = h[h.index("<label>Atacantes de internet</label>"):]
    hc = h[:h.index("<label>Atacantes de internet</label>")]
    check("la lista de atacantes, con su accion (de fabrica, cortar) y sus botones",
          "<select name=accion_atacantes " in ha and "<option value='cortar-entrada' selected>" in ha
          and "reglasQuitar('atacantes')" in ha and "id=accest_atacantes" in ha
          and 'value="suricata-atacantes" readonly' in ha, ha[:300])
    check("un select de accion por categoria (7, sin Otros)", hc.count("<select name=accion_") == 7, hc.count("<select name=accion_"))
    def sel(cat):   # el <select> de esa categoria (el JS tambien menciona 'accion_dns_ip')
        i = h.index("<select name=accion_%s " % cat); return h[i:h.index("</select>", i)]
    check("la accion guardada sale marcada", "<option value='propias' selected>" in sel("botnet"), sel("botnet"))
    check("el defecto se marca cuando no hay nada guardado (escaneo -> frenar, la del ISP)",
          "<option value='frenar-escaneo' selected>" in sel("escaneo"), sel("escaneo"))
    check("la lista WAN se ve y se puede cambiar (defecto WAN)", 'name=accion_wan_list value="WAN"' in h, "")
    hw = ns["_card_listas"]({"ACCION_WAN_LIST": "ninguna"})
    check("con 'ninguna' el campo sale vacio", 'name=accion_wan_list value=""' in hw, "")
    tb = h[h.index("id=reglas_botnet"):]
    check("las reglas propias guardadas van en su textarea, visible", "style='display:block'" in tb[:200]
          and "src-address-list={LISTA}" in tb[:400], tb[:300])
    te = h[h.index("id=reglas_escaneo"):]
    check("sin 'propias' el textarea esta oculto", "style='display:none'" in te[:200], te[:200])
    check("el limite solo en P2P/minado, visible si 'limitar'", "name=limite_p2p" in h and "name=limite_minado" in h
          and "name=limite_botnet" not in h and 'name=limite_p2p class=acclim value="2M"' in h, "")
    check("el resolutor solo en DNS, visible si 'redirigir-dns'", h.count("<input type=text name=accion_dns_ip") == 1
          and 'value="192.0.2.53"' in h, "")
    # 7 clases: «Otros» ya no sale en Ajustes (el user, 2026-10-20: «saca eso de otros»)
    check("botones de ver/aplicar y quitar por categoria", hc.count("reglasPlan('") == 7 and hc.count("reglasQuitar('") == 7, "")
    check("  y ninguno de Otros", "id=accest_otros" not in h and "name=accion_otros" not in h, "")
    # el user (2026-10-18): tres botones con nombre propio y el estado en su propia fila
    check("  se llaman «Ver reglas», «Aplicar reglas» y «Quitar reglas», uno de cada por clase",
          # (el modal de «Ver reglas» lleva otro «Aplicar reglas»: se cuentan los de la fila)
          hc.count("')\">Ver reglas</button>") == 7 and hc.count("')\">Aplicar reglas</button>") == 7
          and hc.count("')\">Quitar reglas</button>") == 7 and hc.count("reglasVer('") == 7
          and "Ver / aplicar en el router" not in h, "")
    check("  «Ver reglas» llama a la ruta que solo lee", "_accPost('/mikrotik/reglas/ver',cat," in h, "")
    check("  el estado va en su fila, con su etiqueta, debajo de los botones",
          hc.count("<div class=accestrow><span class=acclbl>Estado en el router:</span><span class=accest id=accest_") == 7
          and h.index(">Quitar reglas</button>") < h.index("id=accest_botnet"), "")
    check("quitar pasa por el modal propio (ask), nunca confirm()", "ask(this,'Quitar del router" in h and "confirm(" not in h, "")
    # CONTRATO-F2 §3/§10.1: el destino va SIEMPRE explicito (rid en cada peticion, sin
    # router por defecto): el selector sale tambien con un solo punto, con ese punto
    check("con un solo router el selector sale igual (destino explicito, sin router por defecto)",
          "id=accrid" in h and "<option value='p001'" in h, "")
    ns["cargar_routers"] = lambda: [{"id": "p001", "HOST": "unix:/run/p001/api.sock", "nombre": "Centro"},
                                    {"id": "p002", "HOST": "unix:/run/p002/api.sock", "nombre": "Norte"}]
    h2 = ns["_card_listas"]({})
    check("con dos routers, selector de router", "id=accrid" in h2 and "Norte" in h2, "")
    nod.poner_nodo("p002")
    h3 = ns["_card_listas"]({})
    nod.quitar_nodo()
    check("  preseleccionado el nodo que se mira (solo preselecciona: el rid viaja en la peticion)",
          "<option value='p002' selected>" in h3 and "<option value='p001' selected>" not in h3, "")
    check("boton 'Verificar mis reglas' por categoria, visible solo con 'propias'",
          h.count("reglasVerificar('") == 7 and "id=verif_botnet style='display:block" in h
          and "id=verif_escaneo style='display:none" in h, "")
    check("la vista previa ensena la verificacion y sin errores deja aplicar", "_accVer(V)" in h and "(L.length&&!hayE)" in h, "")
    check("el modal usa fromCharCode, no escapes que se rompen al incrustar", "String.fromCharCode(10)" in h and "\\n" not in h[h.index("<script>"):h.index("</script>")], "")

    # ---------- la ruta de guardado ----------
    ruta = DASH[DASH.index('if ruta == "/mikrotik":'):]
    # las rutas /routers/* se quitaron (CONTRATO-F2 §4): el tramo acaba en la siguiente ruta
    ruta = ruta[:ruta.index('if ruta == "/mikrotik/reglas/verificar"')]
    check("guarda la accion solo si es de esa clase", '_a in ACCIONES_POR_CAT.get(_cat, ())' in ruta, "")
    check("valida el limite con una expresion", 'ACCION_LIMITE_' in ruta and "re.match(" in ruta, "")
    check("valida el resolutor como IP", 'ipaddress.ip_address(_dip)' in ruta, "")
    check("la lista WAN: solo si viene el campo; vacio se guarda como 'ninguna'",
          'if "accion_wan_list" in q:' in ruta and '"ninguna"' in ruta, "")
    check("guarda las reglas propias y avisa si no parsean",
          "guardar_reglas_propias(_cat" in ruta and "_err_reglas.append" in ruta and "NO se guardaron (el" in ruta
          and "_av_reglas.append" in ruta and "El verificador avisa" in ruta, "")

    # ---------- plan / aplicar / quitar ----------
    llamadas = []; logs = []; vistos = []
    def _ver(r, cat, m=None, motivo=""):
        vistos.append(((r or {}).get("id"), cat, motivo))
        return {"accion": "solo-web", "lista": "clientes-" + cat, "aviso": "", "leido": motivo,
                "verificacion": [{"nivel": "aviso", "donde": "router", "msg": "lista vacía"}],
                "reglas": [("ok", "DNS UDP", "/ip firewall raw add chain=SURICATA-BOTNET action=return"),
                           ("falta", "HTTP3 QUIC", "/ip firewall raw add chain=SURICATA-BOTNET action=return"),
                           ("sobra", "Viejo", "/ip firewall raw add chain=prerouting action=drop")]}
    def ejecutar(ruta_, campos, admin=True, cuerpo_=None):
        visto = {}
        class Self:
            def _admin(self): return admin
            def _puede(self, permiso): return admin      # (adaptada, permisos fase 6)
            def _deny(self): visto["deny"] = True
            def _prohibido(self): visto["deny"] = True     # el _deny del original (§10.2)
            def send_response(self, *a): pass
            def send_header(self, *a): pass
            def end_headers(self, *a): pass
            wfile = type("W", (), {"write": lambda self, b: visto.update({"texto": b.decode("utf-8")})})()
        # _router_de_pid REAL: el router es el del rid validado con nodos.exigir_pid, sin
        # router_defecto (CONTRATO-F2 §3, §10.1)
        # F1 (auditoria A-08): una reconciliacion de reglas a la vez por router (cerrojo REAL)
        n2 = piezas(("ACCIONES", "ACCIONES_POR_CAT", "lineas_verificacion", "_router_de_pid",
                     "_OPS_CERROJOS", "_OPS_CERROJOS_LOCK", "OperacionEnCurso", "cerrojo_operacion",
                     "_resultado_perfil_prohibido", "responder_accion_ajustes", "responder_mikrotik",
                     "accion_mikrotik"),
                    {"nodos": nod, "threading": __import__("threading"),
                     "contextlib": __import__("contextlib")})
        n2.update({"self": Self(), "q": {k: [v] for k, v in campos.items()}, "ruta": ruta_,
                   "CTX": type("C", (), {"user": "admin"})(),
                   "cargar_routers": lambda: [{"id": "p001", "HOST": "unix:h", "USER": "u", "PASS": "p", "nombre": "Centro"},
                                              {"id": "p002", "HOST": "unix:h2", "USER": "", "PASS": ""}],
                   "plan_reglas": lambda r, cat: {"cambios": 2, "accion": "cortar", "lista": "clientes-" + cat, "aviso": "",
                                                  "rsc": ["# ADD /ip firewall raw add chain=prerouting action=drop"], "acciones": []},
                   "aplicar_reglas": lambda r, cat, quien="?": (llamadas.append(("aplicar", r["id"], cat, quien)) or (True, "aplicado: 1 nueva(s)", {})),
                   "quitar_reglas": lambda r, cat, quien="?": (llamadas.append(("quitar", r["id"], cat, quien)) or (True, "aplicado: 0 nueva(s), 0 corregida(s), 1 quitada(s)", {})),
                   "ver_reglas": _ver,
                   "bitacora": lambda a, d="": logs.append((a, d))})
        resultado = n2["accion_mikrotik"](n2["self"], ruta_, n2["q"])
        n2["responder_mikrotik"](n2["self"], resultado)
        return visto
    v = ejecutar("/mikrotik/reglas/plan", {"cat": "botnet", "rid": ""}, admin=False)
    check("sin admin: denegado", v.get("deny") is True, v)
    v = ejecutar("/mikrotik/reglas/plan", {"cat": "zzz", "rid": ""})
    check("clase desconocida: ERR", v.get("texto", "").startswith("ERR: clase desconocida"), v)
    v = ejecutar("/mikrotik/reglas/plan", {"cat": "botnet", "rid": "p002"})
    check("router sin conexion: ERR claro", "ERR:" in v.get("texto", "") and "guarda primero" in v["texto"], v)
    # CONTRATO-F2 §3/§10.1: sin rid (antes: router_defecto), con un punto que no existe o con
    # un id del multi-nodo viejo no hay destino inequivoco: ERR y no se llama al motor
    for _rid in ("", "p009", "r1"):
        n_ll = len(llamadas)
        v = ejecutar("/mikrotik/reglas/aplicar", {"cat": "botnet", "rid": _rid})
        check("sin destino inequivoco (rid=%r): ERR y no se toca ningun router" % _rid,
              v.get("texto", "").startswith("ERR:") and len(llamadas) == n_ll, (v, llamadas[n_ll:]))
    v = ejecutar("/mikrotik/reglas/plan", {"cat": "botnet", "rid": "p001"})
    check("plan: OK, cabecera con cambios/accion/lista y las lineas RSC debajo",
          v.get("texto", "").startswith("OK 2 cambio(s) en Centro") and "lista: clientes-botnet" in v["texto"]
          and v["texto"].split("\n")[1].startswith("# ADD /ip firewall raw"), v)
    v = ejecutar("/mikrotik/reglas/aplicar", {"cat": "spam", "rid": "p001"})
    check("aplicar: llama al motor con el router elegido y quien lo hizo",
          v.get("texto", "").startswith("OK aplicado") and ("aplicar", "p001", "spam", "admin") in llamadas, (v, llamadas))
    v = ejecutar("/mikrotik/reglas/quitar", {"cat": "spam", "rid": "p001"})
    check("quitar: idem", ("quitar", "p001", "spam", "admin") in llamadas and "quitada" in v.get("texto", ""), v)
    check("queda en la bitacora", any(a == "REGLAS-ROUTER" and "spam" in d for a, d in logs), logs)

    # ---------- «Ver reglas»: solo lee; sin la API del router ensena la plantilla ----------
    cver = cuerpo_ruta_eq("/mikrotik/reglas/ver")
    n_ll = len(llamadas); n_lg = len(logs)
    v = ejecutar("/mikrotik/reglas/ver", {"cat": "botnet", "rid": "p001"}, admin=False, cuerpo_=cver)
    check("ver: sin admin, denegado", v.get("deny") is True and not vistos, v)
    v = ejecutar("/mikrotik/reglas/ver", {"cat": "zzz", "rid": "p001"}, cuerpo_=cver)
    check("ver: clase desconocida, ERR", v.get("texto", "").startswith("ERR: clase desconocida") and not vistos, v)
    v = ejecutar("/mikrotik/reglas/ver", {"cat": "botnet", "rid": "p001"}, cuerpo_=cver)
    L = v.get("texto", "").split("\n")
    check("ver: OK con cuantas reglas (sin contar las que sobran), accion, lista y router",
          L[0].startswith("OK 2 regla(s) · acción: Solo navegación") and "lista: clientes-botnet" in L[0]
          and "router: Centro" in L[0] and "sin comparar" not in L[0] and vistos[-1] == ("p001", "botnet", ""), L)
    check("  la verificacion (!W) y una linea por regla: @estado<TAB>descripcion<TAB>linea",
          L[1] == "!W router: lista vacía"
          and L[2:] == ["@ok\tDNS UDP\t/ip firewall raw add chain=SURICATA-BOTNET action=return",
                        "@falta\tHTTP3 QUIC\t/ip firewall raw add chain=SURICATA-BOTNET action=return",
                        "@sobra\tViejo\t/ip firewall raw add chain=prerouting action=drop"], L)
    v = ejecutar("/mikrotik/reglas/ver", {"cat": "botnet", "rid": "p002"}, cuerpo_=cver)
    check("  router sin la API: OK igual (la plantilla), sin comparar y diciendo por que; sin conectar",
          v.get("texto", "").startswith("OK ") and vistos[-1][0] is None
          and "usuario y clave de la API" in vistos[-1][2] and "sin comparar con el router" in v["texto"], (v, vistos[-1]))
    check("  ver nunca aplica ni quita nada", len(llamadas) == n_ll and len(logs) == n_lg, (llamadas[n_ll:], logs[n_lg:]))

    # ---------- la etiqueta "Reglas aplicadas" ----------
    check("cada clase tiene su etiqueta de estado junto a los botones",
          "<span class=accest id=accest_%s></span></div>" in DASH, "")
    i = DASH.index('if ruta == "/mikrotik/reglas/estado":')
    tramo = DASH[i:DASH.index('if ruta == "/mikrotik/reglas/ver":', i)]
    respuesta = DASH[DASH.index("def responder_mikrotik("):DASH.index("def accion_mikrotik(")]
    check("la ruta de estado es solo de admin y contesta JSON (con _error si el router no responde)",
          # (adaptada 2026-10-28) estado_reglas(r, apagadas=...): la de atacantes con el punto apagado
          'self._puede("ajustes.mikrotik")' in tramo and "estado_reglas(r, apagadas=" in tramo and '"_error"' in tramo
          and "application/json" in respuesta, "")
    check("se mira al abrir MikroTik (no al cargar Ajustes), al cambiar de router y tras aplicar/quitar",
          "if(id==='mikrotik'&&typeof accEstado==='function')accEstado();" in DASH
          and "<select id=accrid onchange=accEstado()>" in DASH
          and "var ok=t.indexOf('OK')===0;accEstado();" in DASH, "")
    # el user (2026-10-18): punto verde = aplicada, punto rojo = no aplicada
    check("verde 'Aplicadas'; rojo 'No aplicadas' con lo que falta; 'Sin guardar' si se cambio la accion",
          "_accEt(cat,'ok','Aplicadas')" in DASH and "_accEt(cat,'pend','No aplicadas \\u00b7 faltan '+e.cambios+' cambio(s)')" in DASH
          and "'Sin guardar: guarda y vuelve a mirar'" in DASH, "")
    check("  el punto: verde en 'ok', rojo en 'pend' (del color del texto)",
          ".accest::before{content:'';width:9px;height:9px;border-radius:50%;background:currentColor" in DASH
          and ".accest.ok{display:inline-flex;background:#e6f4ea;color:#1a7f37" in DASH
          and ".accest.pend{display:inline-flex;background:#fdecea;color:#b42318" in DASH, "")
    check("  sin poder comprobar dice el motivo, no solo «no se pudo»",
          "'Sin comprobar: '+(j._error||(e&&e.msg)||" in DASH
          and "el router no tiene usuario y clave de la API" in tramo, "")
    # de 'accest_botnet' sale la clase cortando el prefijo: con un caracter de mas salia
    # 'otnet', ninguna etiqueta se encontraba y todas se quedaban en "Comprobando..."
    cortes = re.findall(r"\.id\.slice\((\d+)\)", DASH[DASH.index("function accEstado()"):])
    check("la clase se saca del id cortando EXACTAMENTE 'accest_'",
          cortes and all(int(c) == len("accest_") for c in cortes), cortes)
    # el modal escapa la cabecera: una entidad HTML ahi salia como texto ("&middot;")
    cabs = [l for l in DASH.split("\n") if "cab = " in l or "cab += " in l]
    check("las cabeceras de vista previa/verificacion no llevan entidades HTML (el modal las escapa)",
          cabs and not any("&middot;" in l for l in cabs), [l for l in cabs if "&middot;" in l])

    print("\n" + ("TODO OK" if not fallos else "%d fallo(s)" % fallos))
    return 1 if fallos else 0



class Legado(unittest.TestCase):
    def test_legado(self):
        """Tipo: conservacion, adaptada (CONTRATO-F2 §3, §4, §10.1, §10.2): routers = puntos p001/p002, destino = rid del formulario validado (_router_de_pid real), sin router_defecto (sin rid: ERR y nada se toca; selector siempre), sin /routers/*. Acciones por categoria: la UI de Ajustes y las rutas que hablan con el router."""
        _comun.correr_main(self, main)


if __name__ == "__main__":
    unittest.main()
