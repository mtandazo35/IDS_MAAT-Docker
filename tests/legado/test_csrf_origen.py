# -*- coding: utf-8 -*-
"""Un formulario de OTRA web no puede mandar acciones al panel (CSRF).

La cookie de sesion va con SameSite=Strict, pero sin usuarios (modo sin-auth, tras VPN o
proxy) _auth_ok() y _admin() dicen que si a todo: cualquier pagina abierta en el navegador
del operador podia hacer un POST a /vpn/sensor-aplicar y lanzar el instalador como root.
(IDS_MAAT-Docker no tiene modo sin autenticacion ni esa ruta; el control por Origin sigue
siendo la defensa de cualquier POST con sesion abierta.)

Lo que se protege, ejecutando el despacho REAL de POST de la clase del panel (do_POST y lo
que llama), con el resto de dobles:
  - mismo origen (lo que hacen el login y los fetch del propio panel): pasa;
  - Origin de otro sitio: 403 y la accion NO se ejecuta; Referer de otro sitio sin Origin:
    igual; Origin "null" (iframe con sandbox): igual; mismo nombre y otro puerto: igual;
  - sin Origin ni Referer (curl, scripts): pasa;
  - detras de un proxy: Host sin puerto (nginx manda $host) o X-Forwarded-Host: pasa.
  - Sec-Fetch-Site (lo pone el navegador): cross-site/same-site -> 403 siempre;
    same-origin -> pasa aunque Host no cuadre (proxy que no reenvia el Host original);
  - Origin "null" de un proxy con Referrer-Policy: no-referrer: pasa con Sec-Fetch-Site
    same-origin (o none); con cross-site o SIN Sec-Fetch-Site, 403 (decision: un null sin
    esa cabecera no se distingue de un iframe con sandbox);
  - un proxy sin Host original ni X-Forwarded-Host: pasa con Forwarded: host= (RFC 7239)
    o si el Origin es exactamente el PANEL_URL de la configuracion.
"""
import ast
import os
import sys
import unittest
import traceback
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _comun  # noqa: E402  (pone tests/legado en sys.path)
import extraer  # noqa: E402
RAIZ = extraer.RAIZ
DASH = extraer.fuente("DASH")
ARBOL = extraer.arbol("DASH")

fallos = 0


def check(d, c, e=""):
    global fallos
    print(("  OK   " if c else " FALLA ") + d + ("" if c else "  -> " + str(e)[:400]))
    if not c:
        fallos += 1


def clase(nod):
    """do_POST y lo que llama, de la clase H real; _post (las acciones) es un doble que
    apunta si llego a ejecutarse.

    Panel portado: _seguro limpia el contexto (usuario y nodo del hilo) con el
    _limpiar_ctx REAL antes y despues de cada peticion (CONTRATO-F2 §10.1), asi que se
    extrae tambien, con el `nodos` real y un CTX por hilo. _post_mismo_origen quita las
    cabeceras de proxy si el par TCP no es de confianza (_Cabeceras, _origen_con_proxy) y
    la confianza la decide proxy_confiable() sobre PROXIES_OK, que ahora son redes (IDS_PROXY
    admite CIDR, §7): se cargan esas piezas reales."""
    import html
    import ipaddress
    import threading
    ns = {"urllib": urllib, "sys": sys, "traceback": traceback, "html": html,
          "ipaddress": ipaddress, "nodos": nod, "CTX": threading.local(),
          "bitacora": lambda *a, **k: None,
          # la configuracion del panel: PANEL_URL es la unica clave que se mira aqui
          "conf_dash_get": lambda k, d="": CONF.get(k, d)}
    _comun.piezas(ns, ("origen_ajeno", "_host_puerto", "_forwarded_host", "_redes_proxy",
                       "proxy_confiable", "_Cabeceras", "_origen_con_proxy"))
    # (adaptada, CONTRATO-F2 §7) las cabeceras de un proxy solo cuentan si el par TCP es
    # un proxy de confianza: el proxy de estas pruebas es 127.0.0.1 (lo que daria IDS_PROXY)
    ns["PROXIES_OK"] = ns["_redes_proxy"]("127.0.0.1")
    cls = next(n for n in ARBOL.body if isinstance(n, ast.ClassDef) and n.name == "H")
    metodos = {}
    for m in cls.body:
        if isinstance(m, ast.FunctionDef) and m.name in ("do_POST", "_post_mismo_origen", "_motivo_origen_ajeno", "_seguro",
                                                           "_peer_ip", "_proxy_confiable",
                                                           "_limpiar_ctx"):
            exec(compile(ast.Module(body=[m], type_ignores=[]), "<H.%s>" % m.name, "exec"), ns)
            metodos[m.name] = ns[m.name]
    return type("HPrueba", (object,), metodos)


CONF = {}
H = None        # la clase de prueba; la construye main() con el nodos real


class _Err(object):
    def write(self, _t):
        pass

    def flush(self):
        pass


def post(cabeceras, ruta="/cuarentena/enviar"):
    # (adaptada) /vpn/sensor-aplicar ya no existe (OpenVPN propio retirado): la accion de
    # ejemplo es enviar a cuarentena; _post es un doble, solo importa si se llega a ejecutar.
    # El par TCP: el proxy 127.0.0.1 cuando el Host es el del upstream; si no, un navegador.
    p = H()
    p.client_address = ("127.0.0.1" if cabeceras.get("Host", "").startswith("127.0.0.1")
                        else "198.51.100.20", 50000)
    p.path, p.command = ruta, "POST"
    p.headers = dict(cabeceras)
    p.close_connection = False
    p.ejecutado = []
    p.resp = []
    p._html = lambda s, code=200: p.resp.append(code)
    p._post = lambda: (p.ejecutado.append(ruta), p.resp.append(200))
    viejo = sys.stderr
    sys.stderr = _Err()
    try:
        p.do_POST()
    finally:
        sys.stderr = viejo
    return p


def main():
    import tempfile
    global H
    nod, _sec = _comun.panel(tempfile.mkdtemp(prefix="legado-csrf-"))
    H = clase(nod)
    panel = "192.0.2.10:5637"
    casos_ok = [
        ("mismo origen (fetch del propio panel)", {"Host": panel, "Origin": "http://192.0.2.10:5637"}),
        ("mismo origen solo con Referer", {"Host": panel, "Referer": "http://192.0.2.10:5637/ajustes#vpn"}),
        ("sin Origin ni Referer (curl, scripts)", {"Host": panel}),
        ("por la VPN", {"Host": "100.64.0.1:5637", "Origin": "http://100.64.0.1:5637"}),
        ("detras de un proxy HTTPS (Host sin puerto)", {"Host": "ids.example.com", "Origin": "https://ids.example.com"}),
        ("proxy en otro puerto que manda $host sin puerto",
         {"Host": "ids.example.com", "Origin": "https://ids.example.com:8443"}),
        ("proxy que reescribe Host pero manda X-Forwarded-Host",
         {"Host": "127.0.0.1:5637", "X-Forwarded-Host": "ids.example.com", "Origin": "https://ids.example.com"}),
        ("mayusculas en el nombre", {"Host": "IDS.example.com", "Origin": "https://ids.EXAMPLE.com"}),
    ]
    for nombre, cab in casos_ok:
        p = post(cab)
        check("pasa: %s" % nombre, p.ejecutado and p.resp == [200], (p.resp, cab))
    casos_mal = [
        ("Origin de otro sitio", {"Host": panel, "Origin": "https://ataque.example.net"}),
        ("Referer de otro sitio (sin Origin)", {"Host": panel, "Referer": "https://ataque.example.net/x.html"}),
        ("Origin null (iframe con sandbox)", {"Host": panel, "Origin": "null"}),
        ("mismo nombre, otro puerto", {"Host": panel, "Origin": "http://192.0.2.10:8080"}),
        ("otro sitio que se parece", {"Host": "ids.example.com", "Origin": "https://ids.example.com.ataque.example.net"}),
        ("esquema raro", {"Host": panel, "Origin": "file://"}),
        ("Origin ajeno aunque el Referer sea el bueno",
         {"Host": panel, "Origin": "https://ataque.example.net", "Referer": "http://192.0.2.10:5637/"}),
    ]
    for nombre, cab in casos_mal:
        p = post(cab)
        check("403 y NO se ejecuta: %s" % nombre, not p.ejecutado and p.resp == [403], (p.resp, cab))
    p = post({"Host": panel, "Origin": "https://ataque.example.net"}, ruta="/login")
    check("tambien el login (no se puede forzar a entrar con otra cuenta)", not p.ejecutado and p.resp == [403], p.resp)
    p = post({"Host": panel, "Origin": "https://ataque.example.net"})
    check("el rechazo cierra la conexion (el cuerpo no se leyo)", p.close_connection is True, "")

    # --- Sec-Fetch-Site y proxies que no pasan el Host original -----------------------------
    # nginx sin proxy_set_header Host: el panel recibe el Host del upstream
    upstream = "127.0.0.1:5637"
    casos_ok2 = [
        ("Origin null + Sec-Fetch-Site same-origin (proxy con Referrer-Policy: no-referrer)",
         {"Host": panel, "Origin": "null", "Sec-Fetch-Site": "same-origin"}, "/cuarentena/enviar"),
        ("  tambien el login", {"Host": panel, "Origin": "null", "Sec-Fetch-Site": "same-origin"},
         "/login"),
        ("Origin null + Sec-Fetch-Site none (lo inicia el usuario)",
         {"Host": panel, "Origin": "null", "Sec-Fetch-Site": "none"}, "/cuarentena/enviar"),
        ("Origin distinto de Host pero Sec-Fetch-Site same-origin (proxy sin Host original)",
         {"Host": upstream, "Origin": "https://ids.example.com", "Sec-Fetch-Site": "same-origin"},
         "/cuarentena/enviar"),
        ("proxy que manda Forwarded: host= (RFC 7239)",
         {"Host": upstream, "Forwarded": 'for=192.0.2.60;proto=https;host="ids.example.com"',
          "Origin": "https://ids.example.com"}, "/cuarentena/enviar"),
        ("Forwarded con varios saltos: cuenta el primero",
         {"Host": upstream,
          "Forwarded": "for=192.0.2.60;host=ids.example.com, for=10.0.0.2;host=10.0.0.5:5637",
          "Origin": "https://ids.example.com"}, "/cuarentena/enviar"),
    ]
    for nombre, cab, ruta in casos_ok2:
        p = post(cab, ruta=ruta)
        check("pasa: %s" % nombre, p.ejecutado and p.resp == [200], (p.resp, cab))
    casos_mal2 = [
        ("Origin null + Sec-Fetch-Site cross-site",
         {"Host": panel, "Origin": "null", "Sec-Fetch-Site": "cross-site"}),
        ("Origin null + Sec-Fetch-Site same-site (otra app del mismo dominio)",
         {"Host": panel, "Origin": "null", "Sec-Fetch-Site": "same-site"}),
        ("Origin null SIN Sec-Fetch-Site (decision: se rechaza)",
         {"Host": panel, "Origin": "null"}),
        ("Origin ajeno + Sec-Fetch-Site cross-site",
         {"Host": panel, "Origin": "https://ataque.example.net", "Sec-Fetch-Site": "cross-site"}),
        ("Sec-Fetch-Site cross-site aunque el Origin coincida con Host",
         {"Host": panel, "Origin": "http://192.0.2.10:5637", "Sec-Fetch-Site": "cross-site"}),
        ("Sec-Fetch-Site cross-site sin Origin ni Referer",
         {"Host": panel, "Sec-Fetch-Site": "cross-site"}),
        ("proxy sin Host original ni PANEL_URL: el Origin no cuadra con nada",
         {"Host": upstream, "Origin": "https://ids.example.com"}),
        ("Forwarded: host= de otro sitio",
         {"Host": upstream, "Forwarded": "for=192.0.2.60;host=ids.example.com",
          "Origin": "https://ataque.example.net"}),
        ("Forwarded sin host= no vale como comodin",
         {"Host": upstream, "Forwarded": "for=192.0.2.60;proto=https",
          "Origin": "https://ids.example.com"}),
        # (adaptada, CONTRATO-F2 §7) X-Forwarded-Host/Forwarded solo cuentan si el par TCP es
        # un proxy de confianza: desde un navegador cualquiera (198.51.100.20) no blanquean
        # un Origin ajeno
        ("X-Forwarded-Host puesto por un cliente que no es proxy de confianza",
         {"Host": panel, "X-Forwarded-Host": "ataque.example.net",
          "Origin": "https://ataque.example.net"}),
        ("Forwarded: host= puesto por un cliente que no es proxy de confianza",
         {"Host": panel, "Forwarded": "for=192.0.2.60;host=ataque.example.net",
          "Origin": "https://ataque.example.net"}),
    ]
    for nombre, cab in casos_mal2:
        p = post(cab)
        check("403 y NO se ejecuta: %s" % nombre, not p.ejecutado and p.resp == [403], (p.resp, cab))

    # PANEL_URL: la URL publica del panel en /etc/suricata-dashboard.conf
    CONF["PANEL_URL"] = "https://ids.example.com/"
    try:
        p = post({"Host": upstream, "Origin": "https://ids.example.com"})
        check("pasa: proxy sin Host original, Origin igual al PANEL_URL de la configuracion",
              p.ejecutado and p.resp == [200], p.resp)
        p = post({"Host": upstream, "Referer": "https://ids.example.com/ajustes"})
        check("  tambien solo con Referer", p.ejecutado and p.resp == [200], p.resp)
        for nombre, org in (("otro puerto", "https://ids.example.com:8443"),
                            ("otro esquema", "http://ids.example.com"),
                            ("otro sitio", "https://ataque.example.net")):
            p = post({"Host": upstream, "Origin": org})
            check("403 con PANEL_URL puesto: %s" % nombre, not p.ejecutado and p.resp == [403],
                  (p.resp, org))
    finally:
        CONF.clear()

    print("\n" + ("TODO OK" if not fallos else "%d fallo(s)" % fallos))
    return 1 if fallos else 0



class Legado(unittest.TestCase):
    def test_legado(self):
        """Tipo: conservacion, adaptada a proxy de confianza (prueba heredada de suricata-ids-lab). Un formulario de OTRA web no puede mandar acciones al panel (CSRF).

        Adaptada: accion de ejemplo /cuarentena/enviar (OpenVPN propio retirado, §1); el
        proxy 127.0.0.1 es de confianza via PROXIES_OK = _redes_proxy() real y las
        cabeceras de proxy de un par no confiable no cuentan (CONTRATO-F2 §7); el _seguro
        real limpia el contexto con el _limpiar_ctx real (§10.1)."""
        _comun.correr_main(self, main)


if __name__ == "__main__":
    unittest.main()
