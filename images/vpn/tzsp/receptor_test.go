package main

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

const mk = 0x64400302 // 100.64.3.2

func tzsp(f []byte) []byte { return append([]byte{1, 0, 0, 1, 1}, f...) }

// trama Ethernet + IPv4 (IHL 5) + cabecera TCP/UDP mínima.
func trama(proto byte, src, dst [4]byte, sp, dp int, datos int) []byte {
	f := make([]byte, 14+20+8+datos)
	f[12], f[13] = 0x08, 0x00
	ip := f[14:]
	ip[0] = 0x45
	ip[9] = proto
	copy(ip[12:16], src[:])
	copy(ip[16:20], dst[:])
	l4 := ip[20:]
	l4[0], l4[1], l4[2], l4[3] = byte(sp>>8), byte(sp), byte(dp>>8), byte(dp)
	return f
}

func receptor(t *testing.T, allow string, recorte int) *Receptor {
	t.Helper()
	redes, err := leerAllow(allow)
	if err != nil {
		t.Fatal(err)
	}
	return nuevoReceptor(redes, recorte, "", "p003", 1000)
}

func TestDecap(t *testing.T) {
	f := trama(6, [4]byte{10, 0, 0, 1}, [4]byte{192, 0, 2, 1}, 40000, 443, 10)
	if string(decap(tzsp(f))) != string(f) {
		t.Fatal("trama con solo END")
	}
	conTags := append([]byte{1, 1, 0, 1, 0, 0, 0x0a, 4, 'A', 'B', 'C', 'D', 0, 1}, f...)
	if string(decap(conTags)) != string(f) {
		t.Fatal("tags de padding y con longitud")
	}
	malos := map[string][]byte{
		"versión 2": append([]byte{2, 0, 0, 1, 1}, f...), "tipo 5": append([]byte{1, 5, 0, 1, 1}, f...),
		"no Ethernet": append([]byte{1, 0, 0, 18, 1}, f...), "corto": {1, 0, 0}, "vacío": {},
		"sin END": {1, 0, 0, 1, 0x0a, 2, 'A', 'B'}, "tag truncado": {1, 0, 0, 1, 0x0a},
		"tag que se sale": {1, 0, 0, 1, 0x0a, 0xff, 'A', 'B'}, "END sin trama": {1, 0, 0, 1, 1},
	}
	for nombre, d := range malos {
		if decap(d) != nil {
			t.Errorf("%s: debía ser nil", nombre)
		}
	}
}

func TestFlujoIgualEnLosDosSentidosYSinDNS(t *testing.T) {
	a, b := [4]byte{10, 0, 0, 1}, [4]byte{198, 51, 100, 1}
	k1, ok1 := claveDe(trama(6, a, b, 40000, 443, 0))
	k2, ok2 := claveDe(trama(6, b, a, 443, 40000, 0))
	if !ok1 || !ok2 || k1 != k2 {
		t.Fatal("los dos sentidos tienen que ser el mismo flujo")
	}
	if _, ok := claveDe(trama(17, a, b, 40000, 53, 0)); ok {
		t.Fatal("el DNS no se recorta nunca")
	}
	frag := trama(6, a, b, 1, 2, 0)
	frag[14+6] = 0x20 // MF
	if _, ok := claveDe(frag); ok {
		t.Fatal("un fragmento no tiene puertos fiables")
	}
}

func TestRecorteYFiltro(t *testing.T) {
	r := receptor(t, "100.64.3.2/32", 100)
	f := trama(6, [4]byte{10, 0, 0, 1}, [4]byte{198, 51, 100, 1}, 40000, 443, 40) // 82 B
	veredictos := []int{}
	for i := 0; i < 3; i++ {
		_, v := r.procesar(tzsp(f), mk, 1000)
		veredictos = append(veredictos, v)
	}
	if veredictos[0] != vEnviar || veredictos[1] != vEnviar || veredictos[2] != vRecortado {
		t.Fatalf("recorte: %v", veredictos)
	}
	if _, v := r.procesar(tzsp(f), 0xC0000209, 1000); v != vRechazado || r.rechazados != 1 {
		t.Fatal("un origen no autorizado no se inyecta")
	}
	if _, v := r.procesar([]byte{1, 0, 0, 1, 1, 0}, mk, 1000); v != vDescartado {
		t.Fatal("basura del MikroTik se descarta")
	}
	if _, v := r.procesar(tzsp(f), mk, 1000+recorteTTL+31); v != vEnviar {
		t.Fatal("un flujo callado se olvida")
	}
}

func TestConfigFailClosed(t *testing.T) {
	malos := []map[string]string{
		{"TZSP_ALLOW": ""}, {"TZSP_ALLOW": "/32"}, {"TZSP_ALLOW": "100.64.3.2/32,basura"},
		{"TZSP_ALLOW": "100.64.3.2", "TZSP_PORT": "0"}, {"TZSP_ALLOW": "100.64.3.2", "TZSP_PORT": ""},
		{"TZSP_ALLOW": "100.64.3.2", "TZSP_BYTES": "-1"}, {"TZSP_ALLOW": "100.64.3.2", "TZSP_BYTES": "x"},
	}
	for _, env := range malos {
		_, err := configDesdeEntorno(func(k string) (string, bool) { v, ok := env[k]; return v, ok })
		if err == nil {
			t.Errorf("tenía que fallar: %v", env)
		}
	}
	c, err := configDesdeEntorno(func(k string) (string, bool) {
		v, ok := map[string]string{"TZSP_ALLOW": "0.0.0.0/0"}[k]
		return v, ok
	})
	if err != nil || c.puerto != 37008 || c.outIf != "ids-in" || c.estado != "/run/ids/tzsp.json" {
		t.Fatalf("valores por defecto: %+v %v", c, err)
	}
}

func TestEstadoSinNulos(t *testing.T) {
	r := receptor(t, "100.64.3.2/32", 0)
	b, _ := json.Marshal(r.escribirEstado(1000))
	s := string(b)
	for _, k := range []string{`"v":1`, `"aceptados":{}`, `"rechazados":{}`, `"ultimo_visto":{}`,
		`"esperados":["100.64.3.2/32"]`, `"segundos":0`} {
		if !strings.Contains(s, k) {
			t.Errorf("falta %s en %s", k, s)
		}
	}
	if !strings.HasPrefix(r.resumen(), "tzsp-decap: rx=0 tx=0 ") || !strings.HasSuffix(r.resumen(), "ultimo_origen=-") {
		t.Fatal(r.resumen())
	}
}

// Pérdidas antes de la captura: la columna «drops» de /proc/net/udp de NUESTRO puerto (37008 = 0x9090).
func TestDropsUDP(t *testing.T) {
	dir := t.TempDir()
	ruta := dir + "/udp"
	contenido := "   sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n" +
		"  101: 00000000:9090 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 4242 2 0000000000000000 17\n" +
		"  102: 00000000:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 4243 2 0000000000000000 99\n"
	if err := os.WriteFile(ruta, []byte(contenido), 0o600); err != nil {
		t.Fatal(err)
	}
	if v := dropsUDP(ruta, 37008); v == nil || *v != 17 {
		t.Fatalf("drops de nuestro socket: %v", v)
	}
	if v := dropsUDP(ruta, 4789); v != nil {
		t.Fatal("un puerto que no está da nil, no 0")
	}
	if v := dropsUDP(dir+"/no-existe", 37008); v != nil {
		t.Fatal("sin archivo, nil")
	}
	if err := os.WriteFile(dir+"/tx", []byte("5\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if v := leerContador(dir + "/tx"); v == nil || *v != 5 {
		t.Fatalf("tx_dropped: %v", v)
	}
}

// Sin sockets (--vectores, pruebas) los contadores del kernel van a null en tzsp.json.
func TestEstadoSinSocketsLlevaNull(t *testing.T) {
	r := receptor(t, "100.64.3.2/32", 0)
	b, _ := json.Marshal(r.estado(1000))
	if !strings.Contains(string(b), `"udp_drops":null`) || !strings.Contains(string(b), `"veth_tx_dropped":null`) {
		t.Fatalf("esperaba null: %s", b)
	}
}
