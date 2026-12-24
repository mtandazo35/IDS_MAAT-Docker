// tzsp-decap (Go): recibe TZSP (UDP) del MikroTik y reinyecta las tramas Ethernet en `ids-in`.
//
// Sustituye al de Python (images/vpn/rootfs/usr/local/bin/tzsp-decap, que queda de reserva con
// TZSP_IMPL=python) por CPU: el de Python ocupaba ~1,8 núcleos con los 8 puntos del .149
// (2026-12-24). Mismo entorno, mismo tzsp.json (esquema v1), mismas líneas de log. Lo nuevo es
// cómo se mueve el paquete: recvmmsg/sendmmsg en tandas de 64, sin copias ni memoria por paquete.
//
// Entorno (lo pone el `run` de s6): TZSP_PORT, TZSP_ALLOW, TZSP_OUT_IF, TZSP_ESTADO, TZSP_BYTES,
// PUNTO.
//
// --vectores: sin sockets; lee «t origen datagrama-hex» por stdin y escribe lo que inyectaría y el
// estado final. Lo usa tests/test_vpn_tzsp_go.py para comparar con el de Python.
package main

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

func ahoraS() float64 { return float64(time.Now().UnixNano()) / 1e9 }

func main() {
	if len(os.Args) > 1 && os.Args[1] == "--vectores" {
		os.Exit(vectores())
	}
	cfg, err := configDesdeEntorno(os.LookupEnv)
	if err != nil {
		fmt.Fprintf(os.Stderr, "tzsp-decap: %s\n", err)
		os.Exit(2)
	}
	os.Exit(servir(cfg))
}

func vectores() int {
	cfg, err := configDesdeEntorno(os.LookupEnv)
	if err != nil {
		fmt.Fprintf(os.Stderr, "tzsp-decap: %s\n", err)
		return 2
	}
	t0, _ := strconv.ParseFloat(os.Getenv("TZSP_T0"), 64)
	falla, _ := strconv.Atoi(os.Getenv("TZSP_FALLA_MAS_DE"))
	r := nuevoReceptor(cfg.allow, cfg.recorte, "", cfg.punto, t0)
	r.escribirEstado(t0)
	t := t0
	sal := bufio.NewWriter(os.Stdout)
	defer sal.Flush()
	ent := bufio.NewScanner(os.Stdin)
	ent.Buffer(make([]byte, 1<<20), 1<<20)
	for ent.Scan() {
		campos := strings.Fields(ent.Text())
		if len(campos) < 2 {
			continue
		}
		t, _ = strconv.ParseFloat(campos[0], 64)
		ip := net.ParseIP(campos[1]).To4()
		var d []byte
		if len(campos) > 2 {
			d, _ = hex.DecodeString(campos[2])
		}
		f, v := r.procesar(d, binary.BigEndian.Uint32(ip), t)
		if v == vEnviar {
			if falla > 0 && len(f) > falla {
				r.fallido()
			} else {
				r.enviado(len(f))
				fmt.Fprintf(sal, "E %x\n", f)
			}
		}
		if t-r.ultimaEscrit >= latidoS {
			r.escribirEstado(t)
		}
	}
	e, _ := json.Marshal(r.estado(t))
	origen := "-"
	if r.hayOrigen {
		origen = ipTexto(r.ultimoOrigen)
	}
	fmt.Fprintf(sal, "ESTADO %s\nFLUJOS %d\nORIGEN %s\n", e, len(r.flujos), origen)
	return 0
}
