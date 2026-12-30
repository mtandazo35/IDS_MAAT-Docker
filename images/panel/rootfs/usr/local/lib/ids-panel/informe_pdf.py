"""Informe de seguridad en PDF (uso interno del ISP): que clientes hay en cada categoria, cuando
cayeron en ella y que hicieron.

Lo pidio el user (2026-10-13): «Generar reporte» solo mandaba a imprimir la pagina. Este modulo
SOLO dibuja: recibe los datos ya calculados por el panel (`dashboard.informe_datos`) y devuelve
los bytes del PDF. Asi se prueba aislado y no sabe nada de la base ni de los nodos.

Hay dos tipos (TIPOS): «ejecutivo», el de por defecto («Para el cliente»: que tiene cada equipo,
desde cuando, que puede causar, que hacer y la guia para atender al abonado; el user aprobo ese
diseño, 2026-12-30), y «detallado», el de uso interno con todo.

En el detallado, la ficha sale solo para los TOPE_FICHAS abonados mas graves: con miles de fichas el PDF
tardaba mas de lo que la web espera y no llegaba a descargarse (2026-12-28). Las tablas por
categoria listan a TODOS.

Usa reportlab (python3-reportlab de Debian en la imagen, como python3-cryptography).
"""

import base64
import io
import time

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.lib.utils import ImageReader
from reportlab.platypus import (CondPageBreak, Image, KeepTogether, PageBreak, Paragraph,
                                SimpleDocTemplate, Spacer, Table, TableStyle)

import informe_amenazas as amz

TINTA = colors.HexColor("#141b24")
SUAVE = colors.HexColor("#5b6675")
LINEA = colors.HexColor("#dfe3e8")
FONDO = colors.HexColor("#f4f6f9")
AZUL = colors.HexColor("#2a78d6")

TOPE_FICHAS = 200       # fichas detalladas como maximo en un informe
TIPOS = ("ejecutivo", "detallado")
URGENTES = ("botnet", "escaneo", "fuerza")    # las categorias que piden actuar ya
TOPE_URGENTES = 40      # equipos con ficha en el informe para el cliente; el resto, en tabla
TOPE_LISTA = 8          # equipos que se nombran por amenaza entre los no urgentes

_E = {
    "titulo": ParagraphStyle("titulo", fontName="Helvetica-Bold", fontSize=19, leading=23, textColor=TINTA),
    "sub": ParagraphStyle("sub", fontName="Helvetica", fontSize=9.5, leading=13, textColor=SUAVE),
    "h1": ParagraphStyle("h1", fontName="Helvetica-Bold", fontSize=14, leading=18, textColor=TINTA,
                         spaceBefore=10, spaceAfter=4),
    "h2": ParagraphStyle("h2", fontName="Helvetica-Bold", fontSize=11.5, leading=15, textColor=TINTA,
                         spaceBefore=6, spaceAfter=2),
    "txt": ParagraphStyle("txt", fontName="Helvetica", fontSize=9, leading=12.5, textColor=TINTA),
    "nota": ParagraphStyle("nota", fontName="Helvetica", fontSize=8, leading=11, textColor=SUAVE),
    "celda": ParagraphStyle("celda", fontName="Helvetica", fontSize=8, leading=10, textColor=TINTA,
                            alignment=TA_LEFT),
    "celdab": ParagraphStyle("celdab", fontName="Helvetica-Bold", fontSize=8, leading=10, textColor=TINTA),
    "cab": ParagraphStyle("cab", fontName="Helvetica-Bold", fontSize=7.5, leading=9.5,
                          textColor=SUAVE),
    "kpin": ParagraphStyle("kpin", fontName="Helvetica-Bold", fontSize=18, leading=21, textColor=TINTA),
    "kpil": ParagraphStyle("kpil", fontName="Helvetica", fontSize=8, leading=10, textColor=SUAVE),
}


def _x(t):
    """Texto seguro para Paragraph (que interpreta <, > y &)."""
    return (str(t if t is not None else "").replace("&", "&amp;").replace("<", "&lt;")
            .replace(">", "&gt;"))


def fecha(ts, con_hora=True, zona=None):
    if not ts:
        return "-"
    fmt = "%d/%m/%Y %H:%M" if con_hora else "%d/%m/%Y"
    if zona is not None:
        from datetime import datetime
        return datetime.fromtimestamp(ts, zona).strftime(fmt)
    return time.strftime(fmt, time.localtime(ts))


def _cuando(par, zona=None):
    """(ts, aproximado) -> «13/10/2026 09:42», o «12/10/2026 (aprox.)» si solo se sabe el dia."""
    ts, aprox = par
    return fecha(ts, con_hora=not aprox, zona=zona) + (" (aprox.)" if aprox and ts else "")


def _tabla(cabecera, filas, anchos, zebra=True, centrar_desde=1):
    datos = [[Paragraph(_x(c).upper(), _E["cab"]) for c in cabecera]]
    for f in filas:
        datos.append([c if hasattr(c, "wrap") else Paragraph(_x(c), _E["celda"]) for c in f])
    t = Table(datos, colWidths=anchos, repeatRows=1)
    est = [("BACKGROUND", (0, 0), (-1, 0), FONDO),
           ("LINEBELOW", (0, 0), (-1, -1), 0.4, LINEA),
           ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
           ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
           ("LEFTPADDING", (0, 0), (-1, -1), 5), ("RIGHTPADDING", (0, 0), (-1, -1), 5)]
    if zebra:
        for i in range(2, len(datos), 2):
            est.append(("BACKGROUND", (0, i), (-1, i), colors.HexColor("#fafbfc")))
    t.setStyle(TableStyle(est))
    return t


def _kpis(pares, ancho):
    celdas = [[Paragraph(_x(n), _E["kpin"]), Paragraph(_x(lbl), _E["kpil"])] for n, lbl in pares]
    t = Table([[Table([[a], [b]], colWidths=[ancho / len(pares) - 8]) for a, b in celdas]],
              colWidths=[ancho / len(pares)] * len(pares))
    t.setStyle(TableStyle([("BOX", (0, 0), (-1, -1), 0.6, LINEA),
                           ("INNERGRID", (0, 0), (-1, -1), 0.6, LINEA),
                           ("TOPPADDING", (0, 0), (-1, -1), 8), ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
                           ("LEFTPADDING", (0, 0), (-1, -1), 8)]))
    return t


def _pie(datos):
    def dibujar(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(SUAVE)
        izq = "%s · Informe de seguridad · Uso interno, confidencial" % (datos.get("empresa") or "IDS")
        canvas.drawString(doc.leftMargin, 10 * mm, izq)
        canvas.drawRightString(A4[0] - doc.rightMargin, 10 * mm, "Página %d" % doc.page)
        canvas.setStrokeColor(LINEA)
        canvas.line(doc.leftMargin, 13 * mm, A4[0] - doc.rightMargin, 13 * mm)
        canvas.restoreState()
    return dibujar


def _con_ficha(cats, tope):
    """[(categoria, abonados)] con ficha: hasta `tope`, por gravedad de la categoria (el orden en que
    llegan) y, dentro, los de mas alertas. Los elegidos quedan ordenados por cuando cayeron."""
    salida = []
    for c in cats:
        if tope <= 0:
            break
        elegidos = sorted(c["abonados"], key=lambda a: -(a.get("alertas") or 0))[:tope]
        tope -= len(elegidos)
        salida.append((c, sorted(elegidos, key=lambda a: (a.get("desde") or 9e18))))
    return salida


def generar(datos, comprimir=True):
    """Bytes del PDF. `datos` (lo arma dashboard.informe_datos):
      empresa, nodo, desde, hasta, dias, generado, usuario, zona (tzinfo o None),
      totales: {abonados, alertas, cortar},
      categorias: [{clave, nombre, gravedad, color, que_es, que_hacer,
                    abonados: [{ip, cliente, nodo, desde, hasta, aprox, alertas, dias,
                                repetido, firmas: [[categoria, firma, n, primera, ultima, aprox]],
                                destinos: [[dest, n]], puertos: [[p, n]], malos: [[dom, n]]}]}],
      metodologia: [str]."""
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=15 * mm, rightMargin=15 * mm,
                            topMargin=15 * mm, bottomMargin=18 * mm,
                            title="Informe de seguridad", author=datos.get("empresa") or "",
                            subject="Conducta por abonado", pageCompression=1 if comprimir else 0)
    ancho = A4[0] - 30 * mm
    z = datos.get("zona")
    h = []

    # --- portada / cabecera --------------------------------------------------------------
    h.append(Paragraph("Informe de seguridad" + (" — " + _x(datos["empresa"]) if datos.get("empresa") else ""),
                       _E["titulo"]))
    h.append(Spacer(1, 3))
    h.append(Paragraph(
        "<b>Punto:</b> %s &nbsp;·&nbsp; <b>Período:</b> %s a %s (%d día%s)<br/>"
        "<b>Generado:</b> %s%s" % (
            _x(datos.get("nodo", "")), fecha(datos.get("desde"), zona=z), fecha(datos.get("hasta"), zona=z),
            datos.get("dias", 0), "" if datos.get("dias") == 1 else "s",
            fecha(datos.get("generado"), zona=z),
            (" por " + _x(datos["usuario"])) if datos.get("usuario") else ""), _E["sub"]))
    h.append(Spacer(1, 10))

    # --- resumen ---------------------------------------------------------------------------
    tot = datos.get("totales", {})
    h.append(_kpis([("{:,}".format(tot.get("abonados", 0)).replace(",", "."), "abonados con alertas"),
                    ("{:,}".format(tot.get("alertas", 0)).replace(",", "."), "alertas reales en el período"),
                    ("{:,}".format(tot.get("cortar", 0)).replace(",", "."),
                     "para cortar (botnet, escaneo, fuerza bruta)")], ancho))
    h.append(Spacer(1, 10))
    cats = [c for c in datos.get("categorias", []) if c.get("abonados")]
    h.append(Paragraph("Resumen por categoría", _E["h1"]))
    if cats:
        h.append(_tabla(["Categoría", "Gravedad", "Abonados", "Alertas", "Primer caso", "Último caso"],
                        [[Paragraph("<b>%s</b>" % _x(c["nombre"]), _E["celda"]), c["gravedad"],
                          len(c["abonados"]), "{:,}".format(sum(a["alertas"] for a in c["abonados"])).replace(",", "."),
                          _cuando(min(((a["desde"], a.get("aprox")) for a in c["abonados"] if a.get("desde")),
                                      default=(None, False)), z),
                          fecha(max((a["hasta"] or a["desde"] for a in c["abonados"] if a.get("desde")), default=None), zona=z)]
                         for c in cats],
                        [ancho * w for w in (.27, .13, .12, .12, .18, .18)]))
    else:
        h.append(Paragraph("Ningún abonado con alertas reales en el período.", _E["txt"]))

    # --- por categoria: quien y desde cuando ------------------------------------------------
    for c in cats:
        bloque = [Paragraph("%s &nbsp;<font size=9 color='%s'>%s · %d abonado%s</font>" % (
            _x(c["nombre"]), c.get("color", "#5b6675"), _x(c["gravedad"]).upper(), len(c["abonados"]),
            "" if len(c["abonados"]) == 1 else "s"), _E["h1"]),
            Paragraph("%s <b>Qué hacer:</b> %s" % (_x(c.get("que_es", "")), _x(c.get("que_hacer", ""))),
                      _E["txt"]),
            Spacer(1, 5)]
        filas = []
        for a in sorted(c["abonados"], key=lambda a: (a.get("desde") or 9e18)):
            cayo = _cuando((a["desde"], a.get("aprox")), z)
            filas.append([Paragraph("<b>%s</b>" % _x(a["ip"]), _E["celda"]), a.get("cliente") or "-",
                          a.get("nodo", ""), cayo, fecha(a.get("hasta"), zona=z),
                          "{:,}".format(a["alertas"]).replace(",", "."), a.get("dias", 0),
                          a.get("repetido") or "-"])
        bloque.append(_tabla(["Abonado", "Cliente", "Punto", "Cayó en la categoría", "Última vez",
                              "Alertas", "Días", "Lo más repetido"], filas,
                             [ancho * w for w in (.12, .16, .10, .15, .13, .10, .06, .18)]))
        h.append(KeepTogether(bloque[:3]))
        h.extend(bloque[3:])

    # --- ficha de cada abonado: que paso y cuando -------------------------------------------
    if cats:
        h.append(PageBreak())
        h.append(Paragraph("Ficha de cada abonado", _E["h1"]))
        h.append(Paragraph("Qué hizo cada cliente en el período, firma por firma, con la primera y la "
                           "última vez que se vio. Ordenado por gravedad y, dentro, por cuándo cayó.",
                           _E["nota"]))
        total = sum(len(c["abonados"]) for c in cats)
        if total > TOPE_FICHAS:
            h.append(Spacer(1, 4))
            h.append(Paragraph(
                "<b>Aquí salen %d fichas de %s abonados: los más graves.</b> Las tablas por categoría "
                "los listan a todos. El informe de un solo punto lleva las fichas de sus %d abonados "
                "más graves." % (TOPE_FICHAS, "{:,}".format(total).replace(",", "."), TOPE_FICHAS),
                _E["txt"]))
    for c, elegidos in _con_ficha(cats, TOPE_FICHAS):
        for a in elegidos:
            ficha = [Paragraph("%s &nbsp;<font size=9 color='#5b6675'>%s · %s · %s</font>" % (
                _x(a["ip"]), _x(a.get("cliente") or "cliente sin identificar"), _x(a.get("nodo", "")),
                _x(c["nombre"])), _E["h2"]),
                Paragraph("Cayó en <b>%s</b> el %s; última vez %s. %s alertas reales en %d día%s." % (
                    _x(c["nombre"]), _cuando((a.get("desde"), a.get("aprox")), z), fecha(a.get("hasta"), zona=z),
                    "{:,}".format(a["alertas"]).replace(",", "."), a.get("dias", 0),
                    "" if a.get("dias") == 1 else "s"), _E["txt"]),
                Spacer(1, 4)]
            if a.get("firmas"):
                ficha.append(_tabla(["Categoría", "Firma", "Veces", "Primera vez", "Última vez"],
                                    [[f[0], f[1], f[2], _cuando((f[3], f[5] if len(f) > 5 else False), z),
                                      fecha(f[4], zona=z)] for f in a["firmas"]],
                                    [ancho * w for w in (.16, .44, .08, .16, .16)]))
            otros = []
            for titulo, clave in (("Destinos", "destinos"), ("Puertos", "puertos"),
                                  ("Dominios sospechosos", "malos")):
                if a.get(clave):
                    otros.append("<b>%s:</b> %s" % (titulo, ", ".join(
                        "%s (%s)" % (_x(k), n) for k, n in a[clave][:6])))
            if otros:
                ficha.append(Spacer(1, 3))
                ficha.append(Paragraph("<br/>".join(otros), _E["nota"]))
            ficha.append(Spacer(1, 8))
            h.append(KeepTogether(ficha))

    # --- metodologia ------------------------------------------------------------------------
    h.append(Paragraph("Cómo se calcula", _E["h1"]))
    for p in datos.get("metodologia", []):
        h.append(Paragraph(_x(p), _E["txt"]))
        h.append(Spacer(1, 3))

    doc.build(h, onFirstPage=_pie(datos), onLaterPages=_pie(datos))
    return buf.getvalue()


def tipo_valido(tipo):
    """El tipo pedido; cualquier otra cosa es el de por defecto."""
    return tipo if tipo in TIPOS else TIPOS[0]


def nombre_archivo(tipo, nodo, dias, ts=None):
    marca = "detallado-" if tipo_valido(tipo) == "detallado" else ""
    return "informe-%s%s-%dd-%s.pdf" % (marca, nodo, dias, time.strftime("%Y%m%d-%H%M", time.localtime(ts)))


def segun(tipo, datos, comprimir=True):
    """Bytes del PDF del tipo pedido."""
    hacer = generar if tipo_valido(tipo) == "detallado" else generar_ejecutivo
    return hacer(datos, comprimir)




# --- para el cliente: que tiene cada equipo, desde cuando, que causa y como atenderlo -----------

NAVY = colors.HexColor("#14284b")
ROJO = colors.HexColor("#c0392b")
NARANJA = colors.HexColor("#d9822b")
_COLOR_CERTEZA = {amz.DETECTADO: ROJO, amz.POSIBLE: NARANJA}


def _miles(n):
    return "{:,}".format(int(n)).replace(",", ".")


def _corto(t, tope):
    """Recorta lo que venga de fuera (nombres, dominios)."""
    t = str(t or "")
    return t if len(t) <= tope else t[:tope - 1].rstrip() + "\u2026"


def _st(nombre, size=9, color=TINTA, negrita=False, leading=None, **k):
    return ParagraphStyle(nombre, fontName="Helvetica-Bold" if negrita else "Helvetica", fontSize=size,
                          leading=leading or size * 1.33,
                          textColor=colors.HexColor(color) if isinstance(color, str) else color, **k)


_T = _st("c-t")
_P = _st("c-p", spaceAfter=3)
_S = _st("c-s", 7.8, SUAVE, leading=10)
_W = _st("c-w", 9, colors.white, True)
_H = _st("c-h", 13, NAVY, True, 16, spaceBefore=8, spaceAfter=5)
_H2 = _st("c-h2", 10, NAVY, True, 13, spaceBefore=6, spaceAfter=2)


def _p(t, estilo=_T):
    return Paragraph(t, estilo)


def _marca(certeza):
    return "<font color='#%s'><b>%s</b></font>" % (_COLOR_CERTEZA.get(certeza, SUAVE).hexval()[2:], certeza)


def _rejilla(filas, anchos, cabecera=True, extra=()):
    t = Table(filas, colWidths=anchos, repeatRows=1 if cabecera else 0)
    est = [("VALIGN", (0, 0), (-1, -1), "TOP"), ("LINEBELOW", (0, 0), (-1, -1), .5, LINEA),
           ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4)]
    if cabecera:
        est.append(("BACKGROUND", (0, 0), (-1, 0), NAVY))
    t.setStyle(TableStyle(est + list(extra)))
    return t


def _logo(uri):
    """El logo de la empresa (data URI de Ajustes -> Empresa) sobre fondo blanco, o None: sin logo,
    SVG o cualquier cosa que reportlab no sepa leer."""
    try:
        cabecera, datos = str(uri or "").split(",", 1)
        if not cabecera.startswith("data:image/") or "svg" in cabecera or "base64" not in cabecera:
            return None
        crudo = base64.b64decode(datos)
        lector = ImageReader(io.BytesIO(crudo))
        ancho, alto = lector.getSize()
        lector.getRGBData()             # decodifica ya: una imagen rota no puede tumbar el informe
        k = min(34 * mm / ancho, 17 * mm / alto)
        caja = Table([[Image(io.BytesIO(crudo), ancho * k, alto * k)]], colWidths=[ancho * k + 8])
    except Exception:                   # el logo es adorno: el informe sale sin el
        return None
    caja.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), colors.white),
                              ("ALIGN", (0, 0), (-1, -1), "CENTER")]))
    return caja


def _banda(datos, ancho, inicio):
    """Cabecera oscura: empresa, titulo, periodo y logo."""
    z = datos.get("zona")
    texto = []
    if datos.get("empresa"):
        texto.append(_p(_x(_corto(datos["empresa"], 60)), _st("c-marca", 12, "#ffffff", True)))
    titulo = ("Informe semanal de seguridad de su red" if datos.get("dias") == 7
              else "Informe de seguridad de su red")
    texto.append(_p(titulo, _st("c-titulo", 18, "#ffffff", True, 23)))
    periodo = "Período: %s al %s." % (fecha(datos.get("desde"), False, z), fecha(datos.get("hasta"), False, z))
    if inicio:
        periodo += " Historial revisado: desde el %s." % _dm(inicio)
    texto.append(_p(periodo, _st("c-fechas", 9.5, "#c9d6e8")))
    logo = _logo(datos.get("logo"))
    t = Table([[texto, logo] if logo else [texto]],
              colWidths=[ancho - 45 * mm, 45 * mm] if logo else [ancho])
    est = [("BACKGROUND", (0, 0), (-1, -1), NAVY), ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
           ("LEFTPADDING", (0, 0), (-1, -1), 14), ("TOPPADDING", (0, 0), (-1, -1), 11),
           ("BOTTOMPADDING", (0, 0), (-1, -1), 11)]
    if logo:
        est.append(("ALIGN", (1, 0), (1, 0), "RIGHT"))
    t.setStyle(TableStyle(est))
    return t


def _dm(dia):
    return dia[8:10] + "/" + dia[5:7] if dia else "-"


def _desde(e, inicio):
    """«dd/mm», o «dd/mm o antes» si ya estaba cuando empieza el historial."""
    return _dm(e.get("desde")) + (" o antes" if inicio and e.get("desde") == inicio else "")


def _dias_historial(inicio, hasta, zona):
    from datetime import date, datetime
    if not inicio or not hasta:
        return 0
    fin = (datetime.fromtimestamp(hasta, zona) if zona else datetime.fromtimestamp(hasta)).date()
    return (fin - date.fromisoformat(inicio)).days + 1


def _en_periodo(dias):
    return {1: "Veces desde ayer", 7: "Veces en la semana"}.get(dias, "Veces en %s días" % dias)


def _equipos(cats):
    """(urgentes, resto): cada uno con su categoria y sus amenazas. Urgente = categoria que pide
    cortar (URGENTES) o alguna amenaza «Detectado», venga de la categoria que venga."""
    urg, resto = [], []
    for c in cats:
        for a in c["abonados"]:
            e = {"a": a, "cat": c["clave"], "amz": amz.del_abonado(a, c["clave"])}
            (urg if e["amz"] and (c["clave"] in URGENTES or amz.detectado(e["amz"])) else resto).append(e)
    urg.sort(key=lambda e: (amz._peso(e["amz"][0]["clave"]), amz.ORDEN[e["amz"][0]["clave"]],
                            -(e["a"].get("alertas") or 0)))
    return urg, resto


def _quien(a, todos, separador=" · "):
    partes = [_x(a["ip"])]
    if a.get("cliente"):
        partes.append(_x(_corto(a["cliente"], 34)))
    if todos and a.get("nodo"):
        partes.append(_x(_corto(a["nodo"], 30)))
    return separador.join(partes)


def _conclusion(urg, resto, ancho, dias):
    graves = sum(1 for e in urg if amz.detectado(e["amz"]))
    revisar = len(urg) - graves
    if graves:
        frase = "<b>%s %s de su red %s una amenaza detectada.</b>" % (
            _miles(graves), "equipo" if graves == 1 else "equipos", "tiene" if graves == 1 else "tienen")
        if revisar:
            frase += " %s %s %s revisión." % ("Otro" if revisar == 1 else "Otros", _miles(revisar),
                                             "requiere" if revisar == 1 else "requieren")
    elif revisar:
        frase = "<b>%s %s de su red %s revisión.</b>" % (
            _miles(revisar), "equipo" if revisar == 1 else "equipos",
            "requiere" if revisar == 1 else "requieren")
    elif resto:
        frase = "<b>No hay equipos que requieran atención inmediata %s.</b>" % (
            "esta semana" if dias == 7 else "en este período")
    else:
        frase = "<b>No se registraron alertas en su red durante el período.</b>"
    if resto:
        frase += " Además, %s %s señales menores (visitas sospechosas, programas a confirmar o descargas)." % (
            _miles(len(resto)), "equipo muestra" if len(resto) == 1 else "equipos muestran")
    fondo, borde = (("#fdeceb", ROJO) if graves else ("#fdf3e7", NARANJA) if revisar
                    else ("#e8f6ee", colors.HexColor("#1f8f55")))
    t = Table([[_p(frase, _st("c-frase", 12, TINTA, leading=16))]], colWidths=[ancho])
    t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), colors.HexColor(fondo)),
                           ("LINEBEFORE", (0, 0), (0, -1), 4, borde),
                           ("TOPPADDING", (0, 0), (-1, -1), 8), ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
                           ("LEFTPADDING", (0, 0), (-1, -1), 12)]))
    return t


def _ficha(n, e, datos, ancho):
    a, todos = e["a"], datos.get("todos")
    inicio = a.get("inicio") or ""
    total = _dias_historial(inicio, datos.get("hasta"), datos.get("zona"))
    principal = amz.CATALOGO[e["amz"][0]["clave"]]
    color = _COLOR_CERTEZA.get(principal["certeza"], SUAVE)
    filas = [[_p("%d. %s — %s: %s" % (n, _quien(a, todos), principal["certeza"], _x(principal["nombre"])), _W),
              "", "", ""],
             [_p("<b>Qué se vio</b>"), _p("<b>Desde</b>"), _p("<b>Días con actividad</b>"),
              _p("<b>%s</b>" % _en_periodo(datos.get("dias")))]]
    for x in e["amz"]:
        info = amz.CATALOGO[x["clave"]]
        dias = "%d de %d" % (min(x["dias"], total), total) if total else str(x["dias"])
        filas.append([_p("%s <font size=7>%s</font>" % (_x(info["nombre"]), _marca(info["certeza"]))),
                      _p(_desde(x, inicio)), _p(dias), _p(_miles(x["veces"]))])
    extra = [("SPAN", (0, 0), (-1, 0)), ("BACKGROUND", (0, 0), (-1, 0), color),
             ("BACKGROUND", (0, 1), (-1, 1), FONDO), ("BOX", (0, 0), (-1, -1), .8, color)]
    malos = ", ".join(_x(_corto(m[0], 60)) for m in (a.get("malos") or [])[:3])
    if malos:
        extra.append(("SPAN", (0, len(filas)), (-1, len(filas))))
        filas.append([_p("<b>Direcciones que contactó:</b> " + malos, _S), "", "", ""])
    extra.append(("SPAN", (0, len(filas)), (-1, len(filas))))
    filas.append([_p("<b>Qué hacer:</b> " + _x(principal["hacer"])), "", "", ""])
    return KeepTogether([_rejilla(filas, [ancho * w for w in (.52, .16, .16, .16)], False, extra), Spacer(1, 7)])


def _resto_urgentes(urg, datos, ancho):
    """Los urgentes que no caben como ficha, uno por fila. En tablas de 200: reportlab tarda
    muchisimo en partir una tabla enorme."""
    todos = datos.get("todos")
    salida = [_p("Los demás equipos que requieren atención", _H2)]
    for i in range(0, len(urg), 200):
        filas = [[_p("Equipo", _W), _p("Qué tiene", _W), _p("Certeza", _W), _p("Desde", _W)]]
        for e in urg[i:i + 200]:
            x = e["amz"][0]
            info = amz.CATALOGO[x["clave"]]
            filas.append([_p(_quien(e["a"], todos, "<br/>")), _p(_x(info["nombre"])), _p(_marca(info["certeza"])),
                          _p(_desde(x, e["a"].get("inicio")))])
        salida.append(_rejilla(filas, [ancho * w for w in (.30, .40, .14, .16)]))
    return salida


# Guia para quien atiende al abonado (el ISP): (titulo, [parrafos]). Sin IPs ni datos de nadie.
GUIA = [
    ("Antes de llamar", [
        "• Confirme que la dirección pertenecía a ese abonado en la fecha del hallazgo. Si la comparten "
        "varios (traducción de direcciones), use también el puerto y la hora.",
        "• Verifique la cuenta y los datos de contacto."]),
    ("Informar sin alarmar ni acusar", [
        "• Diga qué se observó, desde qué fecha y con qué frecuencia.",
        "• El análisis identifica una conexión, no siempre el aparato ni quién lo usa.",
        "• Si el informe dice «Posible», «Señal» o «Uso a confirmar», no afirme que tiene un virus."]),
    ("Qué pedirle al abonado", [
        "1. Que identifique los aparatos conectados a su red.",
        "2. Que revise primero los que no reconoce, las cajas de televisión, las cámaras y los teléfonos Android.",
        "3. Que actualice el aparato y cambie su contraseña.",
        "4. Que desinstale las aplicaciones desconocidas.",
        "5. Que no entregue códigos de verificación ni deje que otra persona controle su teléfono o computadora.",
        "6. Que se comunique con usted si necesita ayuda para identificar el equipo."]),
    ("Mensaje sugerido", [
        "<i>«Buenos días/tardes. En el monitoreo de su servicio observamos actividad inusual asociada a "
        "un equipo conectado a su red. No sabemos por sí solos qué aparato es ni quién lo usa. La "
        "actividad aparece desde [fecha] y se observó [días o veces]. Le recomendamos revisar sus "
        "teléfonos, computadoras, cámaras, router y cajas de televisión, en especial lo que no "
        "reconozca. Podemos orientarle para identificar el aparato.»</i>"]),
    ("Si continúa", [
        "• Coordine una revisión técnica. Puede aplicar medidas temporales y proporcionales para proteger "
        "la red, dejando anotado el motivo, la duración y el resultado, y avisando al abonado."]),
    ("Registrar y cerrar", [
        "• Anote fecha y medio del contacto, resultado, aparatos identificados, recomendaciones dadas, "
        "acciones confirmadas y fecha de la siguiente revisión.",
        "• Marque cada caso como «resuelto», «la actividad continúa», «pendiente de revisión» o «señal "
        "no confirmada».",
        "• Ciérrelo cuando el abonado corrija el aparato, la señal deje de aparecer en el seguimiento o "
        "se confirme que era un uso legítimo."]),
]


def generar_ejecutivo(datos, comprimir=True):
    """Bytes del PDF para el cliente del IDS (el proveedor): resumen, una ficha por equipo urgente,
    las amenazas explicadas, el resto y la guia para atender al abonado. Los mismos `datos` que
    generar(), mas `logo` y, por abonado, `amenazas` e `inicio`."""
    empresa = datos.get("empresa") or ""
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=15 * mm, rightMargin=15 * mm,
                            topMargin=14 * mm, bottomMargin=16 * mm,
                            title="Informe de seguridad de su red", author=empresa,
                            subject="Informe para el cliente", pageCompression=1 if comprimir else 0)
    ancho = A4[0] - 30 * mm
    dias, todos = datos.get("dias"), datos.get("todos")
    cats = [c for c in datos.get("categorias", []) if c.get("abonados")]
    urg, resto = _equipos(cats)
    inicio = min((a["inicio"] for c in cats for a in c["abonados"] if a.get("inicio")), default="")
    cuantos = {}
    for e in urg + resto:
        for x in e["amz"]:
            cuantos.setdefault(x["clave"], []).append((e, x))
    presentes = sorted(cuantos, key=amz.ORDEN.get)

    h = [_banda(datos, ancho, inicio), Spacer(1, 10), _conclusion(urg, resto, ancho, dias)]
    if presentes:
        filas = [[_p("Amenaza o actividad", _W), _p("Certeza", _W), _p("Equipos", _W),
                  _p("Qué puede causar en su red", _W)]]
        for k in presentes:
            info = amz.CATALOGO[k]
            filas.append([_p("<b>%s</b>" % _x(info["nombre"])), _p(_marca(info["certeza"])),
                          _p("<b>%s</b>" % _miles(len(cuantos[k]))), _p(_x(info["causa"]), _S)])
        h += [_p("Qué se encontró", _H), _rejilla(filas, [ancho * w for w in (.27, .13, .11, .49)]), Spacer(1, 4),
              _p("<b>Detectado</b>: el equipo contactó direcciones propias de esa amenaza o hizo la acción. "
                 "<b>Posible</b>: hay un parecido que conviene comprobar. <b>Señal</b> y <b>uso</b>: no son "
                 "virus por sí mismos. Un equipo puede aparecer en varias filas.", _S),
              _p("Qué le recomendamos, en orden", _H)]
        pasos = []
        if urg:
            pasos.append("<b>Primero:</b> atender los equipos marcados como «Detectado» y contactar a esos abonados.")
            pasos.append("<b>Después:</b> revisar los marcados como «Posible».")
        pasos += ["<b>Preventivo:</b> cambiar la clave de fábrica de los routers que entrega, desactivar su "
                  "administración desde internet y desaconsejar las cajas de TV genéricas.",
                  "<b>Seguimiento:</b> en el próximo informe, comprobar que los equipos atendidos ya no aparecen."]
        h += [_p("%d. %s" % (i, t), _P) for i, t in enumerate(pasos, 1)]

    if urg:
        h += [CondPageBreak(120 * mm), _p("Equipos que requieren su atención", _H),
              _p("Cada dirección es la conexión de un abonado: el aparato puede ser el router, un teléfono, "
                 "una computadora, una cámara o una caja de TV de ese domicilio. «Desde» y «días con "
                 "actividad» salen del historial; «o antes» significa que ya estaba así cuando empieza. "
                 "Las «veces» son solo del período informado.", _P)]
        h += [_ficha(i, e, datos, ancho) for i, e in enumerate(urg[:TOPE_URGENTES], 1)]
        if urg[TOPE_URGENTES:]:
            h += _resto_urgentes(urg[TOPE_URGENTES:], datos, ancho)

    if presentes:
        h += [CondPageBreak(60 * mm), _p("Las amenazas, explicadas", _H)]
        for k in presentes:
            info = amz.CATALOGO[k]
            h.append(KeepTogether([_p("%s &nbsp; %s" % (_x(info["nombre"]), _marca(info["certeza"])), _H2),
                                   _p("<b>Qué es:</b> " + _x(info["que"])),
                                   _p("<b>Qué puede causar:</b> " + _x(info["causa"])),
                                   _p("<b>Qué hacer:</b> " + _x(info["hacer"]))]))

    urgentes = {id(e) for e in urg}
    filas = [[_p("Tipo", _W), _p("Equipos", _W), _p("Los que llevan más tiempo (desde · días)", _W)]]
    for k in presentes:
        if k in ("tld", "remoto", "archivos"):      # no son amenazas: basta con la cuenta de arriba
            continue
        suyos = sorted(((e, x) for e, x in cuantos[k] if id(e) not in urgentes),
                       key=lambda p: (-p[1]["dias"], -p[1]["veces"]))
        if not suyos:
            continue
        lista = "<br/>".join("%s &nbsp; %s · %d %s" % (_quien(e["a"], todos), _desde(x, e["a"].get("inicio")),
                                                      x["dias"], "día" if x["dias"] == 1 else "días")
                             for e, x in suyos[:TOPE_LISTA])
        info = amz.CATALOGO[k]
        filas.append([_p("<b>%s</b><br/>%s" % (_x(info["nombre"]), _marca(info["certeza"]))),
                      _p(_miles(len(suyos))), _p(lista)])
    if len(filas) > 1:
        h += [CondPageBreak(60 * mm), _p("Otros equipos que conviene seguir", _H),
              _p("No son urgentes como los anteriores. De cada tipo se nombran los que llevan más días.", _P),
              _rejilla(filas, [ancho * w for w in (.32, .11, .57)])]

    h += [PageBreak(), _p("Anexo. Guía de atención al abonado", _H),
          _p("Este informe completo es para usted, como proveedor: contiene datos de varios abonados. "
             "A cada abonado comuníquele únicamente su propio caso.", _P)]
    for titulo, parrafos in GUIA:
        h.append(KeepTogether([_p(titulo, _H2)] + [_p(t, _P) for t in parrafos]))

    def pie(canvas, d):
        canvas.saveState()
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(SUAVE)
        partes = [_corto(empresa, 40)] if empresa else []
        partes += ["Confidencial", "Los datos salen del análisis automático del tráfico de su red."]
        canvas.drawString(d.leftMargin, 9 * mm, " · ".join(partes))
        canvas.drawRightString(A4[0] - d.rightMargin, 9 * mm, "Página %d" % d.page)
        canvas.restoreState()

    doc.build(h, onFirstPage=pie, onLaterPages=pie)
    return buf.getvalue()
