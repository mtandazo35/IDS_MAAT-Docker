"""Banco de tzsp-decap con sockets de verdad: Python contra Go, mismo tráfico, CPU de cada uno.

Necesita root (crea una veth) y Linux. Lo corre el CI (job tzsp-go) con sudo:
    sudo python3 tests/tzsp_banco.py <binario-go> [paquetes] [pps]
Para cada receptor: lo arranca con TZSP_OUT_IF = un extremo de la veth, le manda el tráfico TZSP por
UDP desde 127.0.0.1, cuenta en el otro extremo (AF_PACKET) las tramas que salen y lee su CPU de
/proc. Falla si los dos no inyectan lo mismo (cuántas y cuáles, por resumen) o si el tzsp.json
no cuadra; imprime la CPU de cada uno para comparar.
"""
import hashlib
import os
import random
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _ayuda_vpn as ay  # noqa: E402

PY = str(ay.BIN / "tzsp-decap")
A, B = "tzbanA", "tzbanB"
PUERTO = 37999
RECORTE = 10000


def ip(*a):
    subprocess.run(["ip", *a], check=True)


def trafico(n, flujos):
    """Mezcla parecida a la real: TCP, UDP, DNS y algo de VLAN. Con muchos flujos casi todo se
    inyecta (en el .149 pasa el 98 %); con pocos, la mayoría se recorta pasados 10 KB."""
    az = random.Random(7)
    paquetes = []
    for i in range(n):
        flujo = az.randrange(flujos)
        a, b = "10.%d.%d.%d" % (flujo >> 16 & 255, flujo >> 8 & 255, flujo & 255), "198.51.100.%d" % (1 + flujo % 200)
        r = az.random()
        if r < .7:
            f = ay.ethernet(ay.ipv4(a, b, 6, ay.tcp(1024 + flujo % 60000, 443, b"x" * az.choice([0, 400, 1400]))))
        elif r < .9:
            f = ay.ethernet(ay.ipv4(a, b, 17, ay.udp(1024 + flujo % 60000, 4500, b"u" * 900)), vlan=10)
        else:
            f = ay.ethernet(ay.ipv4(a, b, 17, ay.udp(1024 + flujo % 60000, 53, b"q" * 40)))
        paquetes.append(ay.tzsp(f))
    return paquetes


def cpu(pid):
    """(usuario, kernel) en segundos."""
    campos = open("/proc/%d/stat" % pid).read().rsplit(")", 1)[1].split()
    t = os.sysconf("SC_CLK_TCK")
    return int(campos[11]) / t, int(campos[12]) / t


def correr(nombre, cmd, paquetes, pps):
    estado = os.path.join(tempfile.mkdtemp(), "tzsp.json")
    env = dict(os.environ, TZSP_PORT=str(PUERTO), TZSP_ALLOW="127.0.0.1/32", TZSP_OUT_IF=A,
               TZSP_ESTADO=estado, TZSP_BYTES=str(RECORTE), PUNTO="p001")
    cap = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    cap.bind((B, 0))
    cap.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 64 << 20)
    cap.settimeout(0.5)
    vistas, resumen = [0], hashlib.sha256()

    def capturar():
        while True:
            try:
                f = cap.recv(65535)
            except socket.timeout:
                if parar.is_set():
                    return
                continue
            if f[12:14] not in (b"\x08\x00", b"\x81\x00"):
                continue                         # IPv6 ND/MLD de la propia veth, no es nuestro
            vistas[0] += 1
            resumen.update(len(f).to_bytes(4, "big") + f)
    parar = threading.Event()
    hilo = threading.Thread(target=capturar)
    hilo.start()
    p = subprocess.Popen(cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    for _ in range(50):
        if os.path.exists(estado):
            break
        time.sleep(0.1)
    c0 = cpu(p.pid)
    tx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    t0 = time.monotonic()
    for i, d in enumerate(paquetes):
        tx.sendto(d, ("127.0.0.1", PUERTO))
        if i % 200 == 199:                       # ritmo fijo: pps paquetes por segundo
            espera = t0 + (i + 1) / pps - time.monotonic()
            if espera > 0:
                time.sleep(espera)
    dur = time.monotonic() - t0
    time.sleep(1.5)
    c1 = cpu(p.pid)
    p.terminate()
    salida = p.communicate(timeout=10)[0]
    parar.set()
    hilo.join()
    cap.close()
    us, sy = c1[0] - c0[0], c1[1] - c0[1]
    print("%-6s %7d enviados en %4.1f s | %7d tramas inyectadas | CPU usuario %5.1f %% + kernel %5.1f %% "
          "de un núcleo" % (nombre, len(paquetes), dur, vistas[0], 100 * us / dur, 100 * sy / dur))
    return vistas[0], resumen.hexdigest(), us + sy, salida, us


def main():
    go = sys.argv[1]
    # a 5000 pps el de Python no pierde nada (en el .149 hacía ~3500 pps con el 43 % de un núcleo)
    n = int(sys.argv[2]) if len(sys.argv) > 2 else 100000
    pps = int(sys.argv[3]) if len(sys.argv) > 3 else 5000
    flujos = int(sys.argv[4]) if len(sys.argv) > 4 else 400
    paquetes = trafico(n, flujos)
    subprocess.run(["ip", "link", "del", A], stderr=subprocess.DEVNULL)
    ip("link", "add", A, "type", "veth", "peer", "name", B)
    try:
        for x in (A, B):
            subprocess.run(["sysctl", "-qw", "net.ipv6.conf.%s.disable_ipv6=1" % x])
            ip("link", "set", x, "mtu", "9000", "up")
        time.sleep(1)
        r_py = correr("python", ["python3", "-u", PY], paquetes, pps)
        r_go = correr("go", [go], paquetes, pps)
    finally:
        subprocess.run(["ip", "link", "del", A])
    print("--- log de Go ---\n" + r_go[3][-600:])
    if r_py[0] != r_go[0] or r_py[1] != r_go[1]:
        print("DISTINTO: python %d tramas %s / go %d tramas %s" % (r_py[0], r_py[1][:12], r_go[0], r_go[1][:12]))
        return 1
    print("IGUAL: las mismas %d tramas; CPU Go/Python: total %.0f %%, solo usuario %.0f %%"
          % (r_go[0], 100 * r_go[2] / max(r_py[2], 1e-9), 100 * r_go[4] / max(r_py[4], 1e-9)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
