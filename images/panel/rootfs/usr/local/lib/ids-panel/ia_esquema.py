"""La respuesta de la IA, validada con un esquema cerrado (issue #13).

Antes se aceptaba cualquier JSON que trajera la clave esperada. Ahora cada llamada tiene su esquema:
claves obligatorias, valores permitidos (enum), largos máximos y listas acotadas. Lo que no está en
el esquema no se usa, y un dominio que no se pidió se descarta: un modelo que se equivoca, o un
texto de un registro que intenta dar órdenes, no puede colar un veredicto sobre algo que nadie
preguntó (pesa más porque «Bloqueados por la IA» escribe en la RPZ).

Esquemas (tuplas, para poder declararlos como constantes):
  ("texto", max, tope, minimo)   cadena; se recorta a `max`; más de `tope` caracteres => inválida
  ("enum", (valores...))         cadena, en minúsculas y sin espacios, que esté en la lista
  ("clave",)                     número o cadena corta (un puerto, «25/tcp»), devuelto como cadena
  ("lista", item, max)           lista; los elementos inválidos se descartan; como mucho `max`
  ("mapa", item, max)            objeto clave(cadena) -> item; las claves inválidas se descartan
  ("objeto", {campo: (esq, obligatorio)})   las claves desconocidas se ignoran (y se cuentan)
"""
import json


class Invalida(ValueError):
    """La respuesta no cumple el esquema: no se usa."""


def texto(maximo, tope=None, minimo=0):
    return ("texto", maximo, tope or maximo * 10, minimo)


def enum(*valores):
    return ("enum", tuple(valores))


CLAVE = ("clave",)


def lista(item, maximo):
    return ("lista", item, maximo)


def mapa(item, maximo):
    return ("mapa", item, maximo)


def objeto(campos):
    return ("objeto", campos)


def _validar(valor, esq, ruta, descartes):
    tipo = esq[0]
    if tipo == "texto":
        _, maximo, tope, minimo = esq
        if not isinstance(valor, str):
            raise Invalida("«%s» no es texto" % ruta)
        if len(valor) > tope:
            raise Invalida("«%s» demasiado largo (%d caracteres)" % (ruta, len(valor)))
        valor = valor.strip()[:maximo]
        if len(valor) < minimo:
            raise Invalida("«%s» vacío" % ruta)
        return valor
    if tipo == "enum":
        if not isinstance(valor, str) or valor.strip().lower() not in esq[1]:
            raise Invalida("«%s» fuera de los valores permitidos" % ruta)
        return valor.strip().lower()
    if tipo == "clave":
        if isinstance(valor, bool) or not isinstance(valor, (int, str)):
            raise Invalida("«%s» no es un número ni un texto corto" % ruta)
        valor = str(valor).strip()
        if not valor or len(valor) > 40:
            raise Invalida("«%s» vacío o demasiado largo" % ruta)
        return valor
    if tipo == "lista":
        _, item, maximo = esq
        if not isinstance(valor, list):
            raise Invalida("«%s» no es una lista" % ruta)
        out = []
        for i, x in enumerate(valor):
            if len(out) >= maximo:
                descartes.append("%s: %d elementos de más" % (ruta, len(valor) - i))
                break
            try:
                out.append(_validar(x, item, "%s[%d]" % (ruta, i), descartes))
            except Invalida as error:
                descartes.append(str(error))
        return out
    if tipo == "mapa":
        _, item, maximo = esq
        if not isinstance(valor, dict):
            raise Invalida("«%s» no es un objeto" % ruta)
        out = {}
        for k, x in valor.items():
            if len(out) >= maximo:
                descartes.append("%s: claves de más" % ruta)
                break
            try:
                out[str(k).strip()] = _validar(x, item, "%s.%s" % (ruta, str(k)[:60]), descartes)
            except Invalida as error:
                descartes.append(str(error))
        return out
    if tipo == "objeto":
        if not isinstance(valor, dict):
            raise Invalida("«%s» no es un objeto" % ruta)
        out = {}
        for campo, (sub, obligatorio) in esq[1].items():
            if campo not in valor or valor[campo] is None:
                if obligatorio:
                    raise Invalida("falta «%s%s»" % ((ruta + ".") if ruta else "", campo))
                continue
            out[campo] = _validar(valor[campo], sub, (ruta + "." if ruta else "") + campo, descartes)
        sobran = [k for k in valor if k not in esq[1]]
        if sobran:
            descartes.append("claves fuera del esquema en «%s»: %s" % (ruta or "respuesta",
                                                                     ", ".join(str(k)[:40] for k in sobran[:5])))
        return out
    raise ValueError("esquema desconocido: %r" % (tipo,))


def validar(valor, esq):
    """(limpio, descartes). Lanza Invalida si lo obligatorio no cumple."""
    descartes = []
    return _validar(valor, esq, "", descartes), descartes


def _objeto(txt):
    """Texto del modelo -> el objeto JSON. Lanza Invalida si no lo es."""
    txt = (txt or "").strip()
    if txt.startswith("```"):            # algunos modelos devuelven el JSON en un bloque
        txt = txt.strip("`")
        txt = txt.split("\n", 1)[1] if "\n" in txt else txt
    try:
        d = json.loads(txt)
    except ValueError:
        raise Invalida("el modelo no devolvió JSON")
    if not isinstance(d, dict):
        raise Invalida("el modelo no devolvió un objeto")
    return d


def es_objeto_json(txt):
    """¿El texto del modelo es un objeto JSON (también dentro de un bloque de código)?"""
    try:
        _objeto(txt)
        return True
    except Invalida:
        return False


def leer(txt, esq):
    """Texto del modelo -> (limpio, descartes). Lanza Invalida con un motivo legible."""
    return validar(_objeto(txt), esq)


def pedir(chat, peticion, esq, intentos=2):
    """Pregunta con `chat(peticion) -> (texto, ranura)` y valida. Una respuesta fuera del esquema se
    pide una vez más como mucho (issue #13). Devuelve (limpio, error): limpio None si no hay nada
    válido; error None si el fallo ya lo apuntó `chat` (red, cuota, HTTP).
    Si `chat.excluye`, el reintento le pasa `excluir` con la IA que contestó mal, para que vaya a
    otra del reparto si la hay."""
    error = None
    excluir = set()
    for _ in range(max(1, intentos)):
        if excluir and getattr(chat, "excluye", False):
            txt, ranura = chat(peticion, excluir=frozenset(excluir))
        else:
            txt, ranura = chat(peticion)
        if txt is None:
            return None, None
        try:
            limpio, _descartes = leer(txt, esq)
            return limpio, None
        except Invalida as e:
            error = str(e)
            quien = ranura.get("ranura") if isinstance(ranura, dict) else ranura
            if quien:
                excluir.add(quien)
    return None, error


def dominios_pedidos(limpio, lote):
    """De {"dominios": {...}} ya validado, solo los dominios del lote (normalizados: minúsculas y sin
    punto final). Devuelve (veredictos por dominio del lote, dominios descartados por no pedidos)."""
    pedidos = {str(d).strip().lower().rstrip("."): d for d in lote}
    out, ajenos = {}, []
    for k, v in (limpio.get("dominios") or {}).items():
        original = pedidos.get(str(k).strip().lower().rstrip("."))
        if original is None:
            ajenos.append(str(k)[:80])
        elif original not in out:
            out[original] = v
    return out, ajenos


# --- esquemas de cada llamada --------------------------------------------------------------------

FICHA = objeto({
    "veredicto": (enum("infectado", "sospechoso", "falso_positivo"), True),
    "explicacion": (texto(800, minimo=1), True),
    "accion": (texto(300), False),
    "motivo_falso_positivo": (texto(400), False),
})

DENUNCIA = objeto({
    "puertos": (lista(CLAVE, 20), False),
    "comportamientos": (lista(texto(80, minimo=1), 20), False),
    "resumen": (texto(400), False),
})

PLAN = objeto({
    "orden": (lista(CLAVE, 40), True),
    "motivo": (mapa(texto(300), 40), False),
    "resumen": (texto(800, minimo=1), True),
})

DOMINIOS = objeto({
    "dominios": (mapa(objeto({
        "veredicto": (enum("malicioso", "legitimo", "dudoso"), True),
        "motivo": (texto(200, tope=2000), True),
    }), 60), True),
})
