#!/usr/bin/env python3
"""Licencias de los clientes (issue #28). Se usa en el equipo de quien vende, nunca en un servidor.

  licencia.py clave  --privada RUTA                       crea la clave de firma (una sola vez)
  licencia.py emitir --privada RUTA --cliente «Empresa» --instalacion XXXX-… --puntos 3 --meses 1
  licencia.py ver    «IDSMAAT1.…»                         enseña lo que dice una licencia

La clave privada va cifrada con una frase y FUERA del repositorio: quien la tenga puede emitir licencias, y si se
pierde hay que crear otra y actualizar a los clientes. Guarda una copia en lugar seguro. `clave` añade la pública a
suscripcion-claves.json: hay que publicar esa versión antes de entregar licencias.
"""
import argparse
import base64
import calendar
import datetime
import getpass
import hashlib
import json
import os
import re
import sys
import time
import uuid
from pathlib import Path

from cryptography.hazmat.primitives import serialization as S
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

REPO = Path(__file__).resolve().parents[1]
CLAVES = REPO / "images/panel/rootfs/usr/local/share/ids-panel/suscripcion-claves.json"
PREFIJO = "IDSMAAT1"
RE_INSTALACION = re.compile(r"\A[0-9A-F]{4}(?:-[0-9A-F]{4}){4}\Z")


def b64(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def frase(repetir=False):
    f = os.environ.get("IDS_LICENCIA_FRASE") or getpass.getpass("Frase de la clave: ")
    if len(f) < 12:
        sys.exit("La frase debe tener al menos 12 caracteres.")
    if repetir and not os.environ.get("IDS_LICENCIA_FRASE") and getpass.getpass("Repítela: ") != f:
        sys.exit("Las frases no coinciden.")
    return f.encode("utf-8")


def publica_de(privada):
    b = privada.public_key().public_bytes(S.Encoding.Raw, S.PublicFormat.Raw)
    return hashlib.sha256(b).hexdigest()[:8], b64(b)


def crear_clave(ruta, claves=CLAVES):
    ruta = Path(ruta).resolve()
    if REPO in ruta.parents:
        sys.exit("La clave privada no puede ir dentro del repositorio.")
    if ruta.exists():
        sys.exit("Ya existe %s: no se sobrescribe." % ruta)
    privada = Ed25519PrivateKey.generate()
    pem = privada.private_bytes(S.Encoding.PEM, S.PrivateFormat.PKCS8, S.BestAvailableEncryption(frase(True)))
    fd = os.open(ruta, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(pem)
    kid, pub = publica_de(privada)
    datos = json.loads(Path(claves).read_text(encoding="utf-8"))
    datos["claves"][kid] = pub
    with open(claves, "w", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(datos, indent=2, ensure_ascii=False) + "\n")
    print("OK clave %s creada en %s\nPública añadida a %s" % (kid, ruta, claves))


def sumar_meses(dia, meses):
    n = dia.month - 1 + meses
    ano, mes = dia.year + n // 12, n % 12 + 1
    return dia.replace(year=ano, month=mes, day=min(dia.day, calendar.monthrange(ano, mes)[1]))


def firmar(privada, **datos):
    d = dict({"id": str(uuid.uuid4()), "emitida": int(time.time()), "clave": publica_de(privada)[0]}, **datos)
    cuerpo = PREFIJO + "." + b64(json.dumps(d, ensure_ascii=False, sort_keys=True).encode("utf-8"))
    return cuerpo + "." + b64(privada.sign(cuerpo.encode("ascii")))


def emitir(a):
    if not RE_INSTALACION.match(a.instalacion.strip().upper()):
        sys.exit("El código de instalación no es válido: cópialo de Ajustes › Suscripción del cliente.")
    if a.puntos < 1 or not 0 <= a.gracia <= 60 or not a.cliente.strip():
        sys.exit("Revisa el cliente, los puntos (1 o más) y la gracia (0 a 60 días).")
    try:
        desde = datetime.date.fromisoformat(a.desde) if a.desde else datetime.date.today()
        vence = datetime.date.fromisoformat(a.vence) if a.vence else sumar_meses(desde, a.meses)
    except ValueError:
        sys.exit("Las fechas van como AAAA-MM-DD.")
    if vence < datetime.date.today():
        sys.exit("Esa licencia nacería vencida (%s)." % vence)
    try:
        privada = S.load_pem_private_key(Path(a.privada).read_bytes(), frase())
    except (OSError, ValueError) as e:
        sys.exit("No se pudo abrir la clave privada: %s" % e)
    if publica_de(privada)[0] not in json.loads(CLAVES.read_text(encoding="utf-8"))["claves"]:
        print("AVISO: la clave pública no está en %s: los servidores rechazarán esta licencia." % CLAVES.name, file=sys.stderr)
    print("%s · %d punto(s) · vence %s" % (a.cliente.strip(), a.puntos, vence), file=sys.stderr)
    print(firmar(privada, cliente=a.cliente.strip(), instalacion=a.instalacion.strip().upper(), plan=a.plan,
                 puntos=a.puntos, gracia=a.gracia, vence=vence.isoformat()))


def ver(texto):
    try:
        cuerpo = "".join(texto.split()).split(".")[1]
        d = json.loads(base64.urlsafe_b64decode(cuerpo + "=" * (-len(cuerpo) % 4)))
    except (IndexError, ValueError):
        sys.exit("Eso no es una licencia.")
    print(json.dumps(d, indent=2, ensure_ascii=False) + "\n(no se ha comprobado la firma)")


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("clave")
    c.add_argument("--privada", required=True)
    e = sub.add_parser("emitir")
    e.add_argument("--privada", required=True)
    e.add_argument("--cliente", required=True)
    e.add_argument("--instalacion", required=True)
    e.add_argument("--puntos", type=int, required=True)
    e.add_argument("--plan", default="mensual")
    e.add_argument("--gracia", type=int, default=15)
    e.add_argument("--desde", help="AAAA-MM-DD; para renovar, el vencimiento anterior (por defecto, hoy)")
    g = e.add_mutually_exclusive_group()
    g.add_argument("--meses", type=int, default=1)
    g.add_argument("--vence", help="AAAA-MM-DD")
    v = sub.add_parser("ver")
    v.add_argument("licencia")
    a = p.parse_args(argv)
    if a.cmd == "clave":
        crear_clave(a.privada)
    elif a.cmd == "emitir":
        emitir(a)
    else:
        ver(a.licencia)


if __name__ == "__main__":
    main()
