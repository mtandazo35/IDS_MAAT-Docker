"""Descarte REAL de la captura de un Suricata, con diferencias entre muestras (issue #12).

El panel daba el % de descarte como kernel_drops / kernel_packets acumulados desde que arrancó el
Suricata: un pico de hace tres días seguía pesando hoy, y un descarte nuevo se diluía en millones de
paquetes viejos. Aquí se compara cada evento «stats» con el anterior DE LA MISMA instancia.

Qué cuenta el denominador: la imagen captura con --af-packet, y en Linux capture.kernel_packets
(tp_packets de PACKET_STATISTICS) YA INCLUYE los descartados (el kernel suma tp_drops a tp_packets).
Por eso el % es drops / packets, no drops / (packets + drops).

Reglas: reinicio (uptime que baja), contador que baja, contador ausente o denominador cero dan N/D
(None), nunca 0 % ni un número negativo. Avisar exige que el descarte se SOSTENGA durante la ventana
(de serie 5 min): un intervalo malo suelto no despierta a nadie.

Antes de la captura (2026-12-26): el espejo llega como TZSP (UDP) al contenedor vpn y tzsp-decap lo
reinyecta en la veth que Suricata captura. Lo que se pierde ahí no sale en kernel_drops. tzsp.json
trae `udp_drops` (sk_drops del socket TZSP: llegó y el kernel lo tiró, sobre todo por búfer lleno) y
`muy_grandes` (envíos a la veth que fallaron, incluido lo que tira veth_xmit). Con eso, el mismo
cálculo por diferencias: perdidos = udp_drops + muy_grandes sobre llegados = rx + udp_drops.
`muestra_tzsp` lo pone en la misma forma {t, up, kp, kd} y `evaluar` sirve tal cual; el nivel del
punto es el PEOR de los dos (`peor`): son dos etapas en serie y cada una tiene sus umbrales; sumarlas
apenas cambia nada con porcentajes pequeños y escondería dónde está el problema.

Sin dependencias del panel: se prueba con muestras sintéticas (tests/test_descarte_sensor.py).
"""
import os
from datetime import datetime

AVISO_PCT = 1.0       # % sostenido que pasa a aviso
CRITICO_PCT = 5.0     # % sostenido que pasa a crítico
VENTANA_S = 300       # cuánto tiene que sostenerse
HISTORIA_S = 1800     # cuánto historial se guarda en sensor.json


def _num_env(nombre, defecto, minimo, maximo):
    """Umbral configurable por variable de entorno; fuera de rango o ilegible, el de serie."""
    try:
        v = float((os.environ.get(nombre) or "").strip())
    except ValueError:
        return defecto
    return v if minimo <= v <= maximo else defecto


def umbrales():
    """(aviso %, crítico %, ventana s) con IDS_DESCARTE_AVISO, IDS_DESCARTE_CRITICO, IDS_DESCARTE_VENTANA."""
    aviso = _num_env("IDS_DESCARTE_AVISO", AVISO_PCT, 0.01, 100)
    critico = _num_env("IDS_DESCARTE_CRITICO", CRITICO_PCT, 0.01, 100)
    if critico < aviso:
        aviso, critico = AVISO_PCT, CRITICO_PCT
    return aviso, critico, int(_num_env("IDS_DESCARTE_VENTANA", VENTANA_S, 60, 3600))


def _entero(v):
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return None
    try:
        v = int(v)
    except (ValueError, OverflowError):
        return None
    return v if v >= 0 else None


def epoch_suricata(txt):
    """Marca de eve.json («2026-12-26T20:00:00.123456+0000») a epoch, o None."""
    for formato in ("%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z"):
        try:
            return int(datetime.strptime(str(txt or ""), formato).timestamp())
        except (ValueError, TypeError):
            continue
    return None


def muestra(stats, t):
    """La muestra que se guarda de un evento «stats»: {t, up, kp, kd}. None si no hay stats o marca."""
    if not isinstance(stats, dict) or not stats or not isinstance(t, (int, float)):
        return None
    cap = stats.get("capture") if isinstance(stats.get("capture"), dict) else {}
    return {"t": int(t), "up": _entero(stats.get("uptime")),
            "kp": _entero(cap.get("kernel_packets")), "kd": _entero(cap.get("kernel_drops"))}


def muestra_tzsp(d):
    """La muestra de un tzsp.json del receptor: {t, up, kp, kd} como las de Suricata.

    - t: su `ts`; up: segundos desde su `inicio` (baja si el receptor reinicia → N/D);
    - kp (llegados): rx + udp_drops; kd (perdidos antes de la captura): udp_drops + muy_grandes.
    Un receptor viejo sin `udp_drops` (o que no lo pudo leer, null) deja kp/kd en None → N/D, nunca
    0 %. None si no hay tzsp.json o no trae marca."""
    if not isinstance(d, dict) or not d:
        return None
    t, inicio = _entero(d.get("ts")), _entero(d.get("inicio"))
    if not t:
        return None
    rx, udp, mg = _entero(d.get("rx")), _entero(d.get("udp_drops")), _entero(d.get("muy_grandes"))
    up = t - inicio if inicio is not None and inicio <= t else None
    if None in (rx, udp, mg):
        return {"t": t, "up": up, "kp": None, "kd": None}
    return {"t": t, "up": up, "kp": rx + udp, "kd": udp + mg}


NIVELES = ("nd", "ok", "aviso", "critico")


def peor(captura, antes):
    """El nivel del punto con las dos etapas: el peor de los dos `evaluar` (nd < ok < aviso < crítico).
    Devuelve (nivel, cuál: "captura" | "antes" | None)."""
    def rango(e):
        n = (e or {}).get("nivel")
        return NIVELES.index(n) if n in NIVELES else 0
    rc, ra = rango(captura), rango(antes)
    if max(rc, ra) == 0:
        return "nd", None
    return (NIVELES[rc], "captura") if rc >= ra else (NIVELES[ra], "antes")


def agregar(historial, m, ahora, historia=HISTORIA_S):
    """El historial con la muestra nueva (una por marca de tiempo), ordenado y sin lo más viejo."""
    lista = [x for x in (historial or []) if isinstance(x, dict) and isinstance(x.get("t"), int)]
    if m and all(x["t"] != m["t"] for x in lista):
        lista.append(m)
    lista.sort(key=lambda x: x["t"])
    return [x for x in lista if ahora - x["t"] <= historia]


def delta_pct(a, b):
    """% descartado entre la muestra a (vieja) y b (nueva) del mismo Suricata, o None (N/D)."""
    if not a or not b or b["t"] <= a["t"]:
        return None
    if None in (a.get("kp"), a.get("kd"), b.get("kp"), b.get("kd")):
        return None
    if a.get("up") is not None and b.get("up") is not None and b["up"] < a["up"]:
        return None                                   # reinició entre las dos
    dkp, dkd = b["kp"] - a["kp"], b["kd"] - a["kd"]
    if dkp <= 0 or dkd < 0 or dkd > dkp:
        return None                                   # contador que baja o denominador cero
    return round(100.0 * dkd / dkp, 2)


def evaluar(historial, ahora, aviso=None, critico=None, ventana=None):
    """Lo que se enseña y se avisa del descarte.

    Devuelve {pct, pct_ventana, nivel, cubierto_s, aviso, critico, ventana}:
    - pct: el último intervalo (None = N/D);
    - pct_ventana: el agregado de la ventana (descartados / paquetes) si la cadena la cubre entera;
    - nivel: «nd» (no se puede calcular o la última muestra es vieja), «ok», «aviso» o «critico»
      (todos los intervalos de la ventana por encima del umbral, y la ventana cubierta entera)."""
    u_aviso, u_critico, u_ventana = umbrales()
    aviso = u_aviso if aviso is None else aviso
    critico = u_critico if critico is None else critico
    ventana = u_ventana if ventana is None else ventana
    out = {"pct": None, "pct_ventana": None, "nivel": "nd", "cubierto_s": 0,
           "aviso": aviso, "critico": critico, "ventana": ventana}
    lista = sorted((x for x in (historial or []) if isinstance(x, dict) and isinstance(x.get("t"), int)),
                   key=lambda x: x["t"])
    if len(lista) < 2 or ahora - lista[-1]["t"] > ventana:
        return out
    out["pct"] = delta_pct(lista[-2], lista[-1])
    if out["pct"] is None:
        return out
    # hacia atrás mientras la cadena siga siendo de la misma instancia, hasta cubrir la ventana
    pcts, i = [], len(lista) - 1
    while i > 0:
        p = delta_pct(lista[i - 1], lista[i])
        if p is None:
            break
        pcts.append(p)
        i -= 1
        if lista[-1]["t"] - lista[i]["t"] >= ventana:
            break
    inicio = lista[i]
    out["cubierto_s"] = lista[-1]["t"] - inicio["t"]
    out["nivel"] = "ok"
    if out["cubierto_s"] >= ventana:
        out["pct_ventana"] = round(100.0 * (lista[-1]["kd"] - inicio["kd"]) / (lista[-1]["kp"] - inicio["kp"]), 2)
        if all(p > critico for p in pcts):
            out["nivel"] = "critico"
        elif all(p > aviso for p in pcts):
            out["nivel"] = "aviso"
    return out
