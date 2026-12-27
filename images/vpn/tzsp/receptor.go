// Receptor TZSP: el mismo comportamiento que images/vpn/rootfs/usr/local/bin/tzsp-decap (Python),
// datagrama a datagrama. Lo comprueba tests/test_vpn_tzsp_go.py con el modo --vectores.
//
// Formato TZSP: version(1)=1 | type(1) 0=recibido,1=tx | encap(2) 1=Ethernet |
// tags: 0x00=padding (sin longitud), 0x01=END (sin longitud), otros: tipo(1)+len(1)+data |
// payload = trama Ethernet completa.
package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"os"
	"strconv"
	"strings"
)

const (
	latidoS       = 30     // tzsp.json se reescribe cada 30 s (lo usa salud-vpn: < 90 s)
	resumenS      = 60     // una línea "tzsp-decap: ..." por stdout cada 60 s
	recorteTTL    = 120    // un flujo callado este tiempo se olvida
	recorteMax    = 200000 // tope de flujos vivos; si se pasa, se limpia todo
	rechazadosMax = 256    // tope de orígenes distintos en ventana.rechazados
	origenesMax   = 4096   // tope de orígenes con el veredicto recordado
)

// Veredictos de un datagrama.
const (
	vEnviar = iota
	vRechazado
	vDescartado
	vRecortado
)

// decap saca la trama Ethernet de un datagrama TZSP; nil si no es TZSP Ethernet válido.
func decap(d []byte) []byte {
	n := len(d)
	if n < 5 || d[0] != 1 || d[1] > 1 {
		return nil
	}
	if binary.BigEndian.Uint16(d[2:4]) != 1 {
		return nil
	}
	i := 4
	for i < n {
		tag := d[i]
		if tag == 0x01 {
			i++
			break
		}
		if tag == 0x00 {
			i++
			continue
		}
		if i+1 >= n {
			return nil
		}
		i += 2 + int(d[i+1])
	}
	if i < n {
		return d[i:]
	}
	return nil
}

type claveFlujo [13]byte

// claveDe: identidad del flujo, igual en los dos sentidos. ok=false si no es IPv4/TCP/UDP legible
// (eso se reenvía siempre), si es un fragmento o si es DNS (no se recorta nunca).
func claveDe(f []byte) (k claveFlujo, ok bool) {
	if len(f) < 34 {
		return k, false
	}
	et := int(f[12])<<8 | int(f[13])
	off := 14
	if et == 0x8100 && len(f) >= 38 { // VLAN
		et = int(f[16])<<8 | int(f[17])
		off = 18
	}
	if et != 0x0800 {
		return k, false
	}
	ihl := int(f[off]&0x0F) * 4
	if ihl < 20 || len(f) < off+ihl+4 {
		return k, false
	}
	if (int(f[off+6])<<8|int(f[off+7]))&0x3FFF != 0 { // MF + desplazamiento
		return k, false
	}
	proto := f[off+9]
	if proto != 6 && proto != 17 {
		return k, false
	}
	l4 := off + ihl
	sp := int(f[l4])<<8 | int(f[l4+1])
	dp := int(f[l4+2])<<8 | int(f[l4+3])
	if proto == 17 && (sp == 53 || dp == 53) {
		return k, false
	}
	var a, b [6]byte
	copy(a[:4], f[off+12:off+16])
	copy(a[4:], f[l4:l4+2])
	copy(b[:4], f[off+16:off+20])
	copy(b[4:], f[l4+2:l4+4])
	k[0] = proto
	if bytes.Compare(a[:], b[:]) <= 0 {
		copy(k[1:7], a[:])
		copy(k[7:], b[:])
	} else {
		copy(k[1:7], b[:])
		copy(k[7:], a[:])
	}
	return k, true
}

type flujo struct {
	bytes int
	visto float64
}

// red IPv4 autorizada; las IPv6 se guardan solo para «esperados» (el socket es IPv4).
type red struct {
	texto string
	v4    bool
	base  uint32
	mask  uint32
}

// ErrorConfig: configuración inválida, no se arranca (fail-closed).
type ErrorConfig struct{ msg string }

func (e ErrorConfig) Error() string { return e.msg }

// leerAllow: redes separadas por coma; una inválida invalida la lista entera.
func leerAllow(texto string) ([]red, error) {
	var redes []red
	for _, c := range strings.Split(strings.ReplaceAll(texto, " ", ""), ",") {
		if c == "" {
			continue
		}
		cidr := c
		if !strings.Contains(c, "/") {
			if strings.Contains(c, ":") {
				cidr = c + "/128"
			} else {
				cidr = c + "/32"
			}
		}
		_, n, err := net.ParseCIDR(cidr)
		if err != nil {
			return nil, ErrorConfig{fmt.Sprintf("TZSP_ALLOW contiene un origen inválido: '%s'", c)}
		}
		r := red{texto: n.String()}
		if ip4 := n.IP.To4(); ip4 != nil && len(n.Mask) == 4 {
			r.v4 = true
			r.base = binary.BigEndian.Uint32(ip4)
			r.mask = binary.BigEndian.Uint32(n.Mask)
		}
		redes = append(redes, r)
	}
	return redes, nil
}

func ipTexto(ip uint32) string {
	return strconv.Itoa(int(ip>>24)) + "." + strconv.Itoa(int(ip>>16&255)) + "." +
		strconv.Itoa(int(ip>>8&255)) + "." + strconv.Itoa(int(ip&255))
}

// Receptor: filtro de origen, recorte por flujo, contadores y tzsp.json.
type Receptor struct {
	allow      []red
	recorte    int
	estadoJSON string
	punto      string
	inicio     int64

	rx, tx, descartados, muyGrandes uint64
	rxBytes, txBytes                uint64
	rechazados, recortados          uint64

	flujos        map[claveFlujo]flujo
	ultimaLimpia  float64
	ventanaAcept  map[uint32]uint64
	ventanaRechaz map[uint32]uint64
	ultimoVisto   map[uint32]int64
	ultimoOrigen  uint32
	hayOrigen     bool
	ultimaEscrit  float64
	hayEscritura  bool
	ultimoResumen float64
	permitidos    map[uint32]bool
	salidaErrores *os.File

	// Pérdidas ANTES de la captura (lo que el descarte de Suricata no ve). Solo con sockets de
	// verdad: en --vectores quedan a 0/"" y tzsp.json lleva null (como el de Python).
	puertoUDP int    // puerto del socket TZSP, para buscar su línea en /proc/net/udp
	ifSalida  string // interfaz donde se inyecta (ids-in), para su tx_dropped
}

func nuevoReceptor(allow []red, recorte int, estadoJSON, punto string, ahora float64) *Receptor {
	return &Receptor{
		allow: allow, recorte: recorte, estadoJSON: estadoJSON, punto: punto,
		inicio:        int64(ahora),
		flujos:        map[claveFlujo]flujo{},
		ultimaLimpia:  ahora,
		ventanaAcept:  map[uint32]uint64{},
		ventanaRechaz: map[uint32]uint64{},
		ultimoVisto:   map[uint32]int64{},
		ultimoResumen: ahora,
		permitidos:    map[uint32]bool{},
		salidaErrores: os.Stderr,
	}
}

func (r *Receptor) permitido(ip uint32) bool {
	ok, visto := r.permitidos[ip]
	if visto {
		return ok
	}
	if len(r.permitidos) >= origenesMax { // punto directo: cualquiera puede escribir
		clear(r.permitidos)
	}
	ok = false
	for _, n := range r.allow {
		if n.v4 && ip&n.mask == n.base&n.mask {
			ok = true
			break
		}
	}
	r.permitidos[ip] = ok
	return ok
}

func (r *Receptor) limpiarFlujos(ahora float64) {
	r.ultimaLimpia = ahora
	for k, v := range r.flujos {
		if ahora-v.visto > recorteTTL {
			delete(r.flujos, k)
		}
	}
	if len(r.flujos) > recorteMax {
		clear(r.flujos) // mejor perder la cuenta que la memoria
	}
}

// recortar: true = este paquete NO hace falta, su flujo ya superó `recorte` bytes.
func (r *Receptor) recortar(f []byte, ahora float64) bool {
	if r.recorte == 0 {
		return false
	}
	k, ok := claveDe(f)
	if !ok {
		return false
	}
	if ahora-r.ultimaLimpia > 30 {
		r.limpiarFlujos(ahora)
	}
	v, ya := r.flujos[k] // por valor: un flujo nuevo no reserva memoria aparte
	if !ya {
		r.flujos[k] = flujo{bytes: len(f), visto: ahora}
		return false
	}
	v.visto = ahora
	if v.bytes >= r.recorte {
		r.flujos[k] = v
		return true
	}
	v.bytes += len(f)
	r.flujos[k] = v
	return false
}

// procesar un datagrama de `origen`. Con vEnviar devuelve la trama (un trozo de d) que hay que
// inyectar; quien llama apunta enviado() o fallido() según salga el envío.
func (r *Receptor) procesar(d []byte, origen uint32, ahora float64) ([]byte, int) {
	r.rx++
	r.rxBytes += uint64(len(d))
	r.ultimoOrigen, r.hayOrigen = origen, true
	if !r.permitido(origen) {
		r.rechazados++
		if _, ya := r.ventanaRechaz[origen]; ya || len(r.ventanaRechaz) < rechazadosMax {
			r.ventanaRechaz[origen]++
		}
		return nil, vRechazado
	}
	r.ventanaAcept[origen]++
	r.ultimoVisto[origen] = int64(ahora)
	f := decap(d)
	if f == nil || len(f) < 14 {
		r.descartados++
		return nil, vDescartado
	}
	if r.recortar(f, ahora) {
		r.recortados++
		return nil, vRecortado
	}
	return f, vEnviar
}

func (r *Receptor) enviado(n int) {
	r.tx++
	r.txBytes += uint64(n)
}

func (r *Receptor) fallido() { r.muyGrandes++ }

type ventanaJSON struct {
	Segundos   int64             `json:"segundos"`
	Aceptados  map[string]uint64 `json:"aceptados"`
	Rechazados map[string]uint64 `json:"rechazados"`
}

type estadoJSON struct {
	V            int              `json:"v"`
	Punto        string           `json:"punto"`
	Ts           int64            `json:"ts"`
	Inicio       int64            `json:"inicio"`
	Rx           uint64           `json:"rx"`
	Tx           uint64           `json:"tx"`
	RxBytes      uint64           `json:"rx_bytes"`
	TxBytes      uint64           `json:"tx_bytes"`
	Descartados  uint64           `json:"descartados"`
	MuyGrandes   uint64           `json:"muy_grandes"`
	Rechazados   uint64           `json:"rechazados"`
	Recortados   uint64           `json:"recortados"`
	RecorteBytes int              `json:"recorte_bytes"`
	Ventana      ventanaJSON      `json:"ventana"`
	UltimoVisto  map[string]int64 `json:"ultimo_visto"`
	Esperados    []string         `json:"esperados"`
	// null = no se pudo leer (o modo --vectores). Ver contadoresKernel.
	UDPDrops      *uint64 `json:"udp_drops"`
	VethTxDropped *uint64 `json:"veth_tx_dropped"`
}

// Contadores del kernel de lo que se pierde antes de que Suricata capture (issue del descarte TZSP):
//
//   - udp_drops: última columna «drops» de la línea de NUESTRO socket en /proc/net/udp, que es
//     sk_drops (udp4_format_sock en net/ipv4/udp.c:
//     https://github.com/torvalds/linux/blob/master/net/ipv4/udp.c). Sube cuando el datagrama llega
//     al socket pero el kernel lo tira: búfer de recepción lleno (__udp_enqueue_schedule_skb →
//     udp_drops_inc; es lo que también suma UDP_MIB_RCVBUFERRORS) o checksum/filtro. Es por socket:
//     vuelve a 0 cuando el receptor reinicia (lo detecta el panel por `inicio`).
//   - veth_tx_dropped: /sys/class/net/<ids-in>/statistics/tx_dropped (priv->dropped de veth_xmit en
//     drivers/net/veth.c, https://github.com/torvalds/linux/blob/master/drivers/net/veth.c;
//     significado en https://www.kernel.org/doc/html/latest/networking/statistics.html). Solo
//     informativo: cuando veth_xmit tira, AF_PACKET devuelve -ENOBUFS a sendmmsg y ese paquete ya
//     cuenta en muy_grandes; sumarlo sería contarlo dos veces.
func (r *Receptor) contadoresKernel() (udp, veth *uint64) {
	if r.puertoUDP > 0 {
		udp = dropsUDP("/proc/net/udp", r.puertoUDP)
	}
	if r.ifSalida != "" && !strings.ContainsAny(r.ifSalida, "/.") {
		veth = leerContador("/sys/class/net/" + r.ifSalida + "/statistics/tx_dropped")
	}
	return udp, veth
}

// dropsUDP: suma de la columna «drops» de los sockets con puerto local `puerto` (solo hay uno: el
// nuestro, en el netns del contenedor vpn). nil si el archivo no se lee o no aparece.
func dropsUDP(ruta string, puerto int) *uint64 {
	b, err := os.ReadFile(ruta)
	if err != nil {
		return nil
	}
	sufijo := fmt.Sprintf(":%04X", puerto)
	var total uint64
	visto := false
	for i, linea := range strings.Split(string(b), "\n") {
		campos := strings.Fields(linea)
		if i == 0 || len(campos) < 13 || !strings.HasSuffix(campos[1], sufijo) {
			continue
		}
		v, err := strconv.ParseUint(campos[len(campos)-1], 10, 64)
		if err != nil {
			continue
		}
		total += v
		visto = true
	}
	if !visto {
		return nil
	}
	return &total
}

func leerContador(ruta string) *uint64 {
	b, err := os.ReadFile(ruta)
	if err != nil {
		return nil
	}
	v, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	if err != nil {
		return nil
	}
	return &v
}

func porTexto[V any](m map[uint32]V) map[string]V {
	out := make(map[string]V, len(m))
	for k, v := range m {
		out[ipTexto(k)] = v
	}
	return out
}

func (r *Receptor) estado(ahora float64) estadoJSON {
	var seg int64
	if r.hayEscritura {
		seg = int64(math.RoundToEven(ahora - r.ultimaEscrit))
		if seg < 0 {
			seg = 0
		}
	}
	esperados := make([]string, 0, len(r.allow))
	for _, n := range r.allow {
		esperados = append(esperados, n.texto)
	}
	e := estadoJSON{
		V: 1, Punto: r.punto, Ts: int64(ahora), Inicio: r.inicio,
		Rx: r.rx, Tx: r.tx, RxBytes: r.rxBytes, TxBytes: r.txBytes,
		Descartados: r.descartados, MuyGrandes: r.muyGrandes, Rechazados: r.rechazados,
		Recortados: r.recortados, RecorteBytes: r.recorte,
		Ventana: ventanaJSON{Segundos: seg, Aceptados: porTexto(r.ventanaAcept),
			Rechazados: porTexto(r.ventanaRechaz)},
		UltimoVisto: porTexto(r.ultimoVisto),
		Esperados:   esperados,
	}
	e.UDPDrops, e.VethTxDropped = r.contadoresKernel()
	return e
}

// escribirEstado: tzsp.json de forma atómica (tmp + rename) y ventana nueva.
func (r *Receptor) escribirEstado(ahora float64) estadoJSON {
	datos := r.estado(ahora)
	if r.estadoJSON != "" {
		b, _ := json.Marshal(datos)
		tmp := r.estadoJSON + ".tmp"
		err := os.WriteFile(tmp, b, 0o666) // umask 027 del run: 0640
		if err == nil {
			err = os.Rename(tmp, r.estadoJSON)
		}
		if err != nil {
			fmt.Fprintf(r.salidaErrores, "tzsp-decap: no se pudo escribir %s: %s\n", r.estadoJSON, causa(err))
		}
	}
	clear(r.ventanaAcept)
	clear(r.ventanaRechaz)
	r.ultimaEscrit, r.hayEscritura = ahora, true
	return datos
}

func causa(err error) string {
	if pe, ok := err.(*os.PathError); ok {
		return pe.Err.Error()
	}
	if le, ok := err.(*os.LinkError); ok {
		return le.Err.Error()
	}
	return err.Error()
}

func (r *Receptor) resumen() string {
	rec := ""
	if r.recorte != 0 {
		rec = fmt.Sprintf(" recortados=%d", r.recortados)
	}
	origen := "-"
	if r.hayOrigen {
		origen = ipTexto(r.ultimoOrigen)
	}
	return fmt.Sprintf("tzsp-decap: rx=%d tx=%d descartados=%d muy_grandes=%d rechazados_origen=%d%s ultimo_origen=%s",
		r.rx, r.tx, r.descartados, r.muyGrandes, r.rechazados, rec, origen)
}

// tic: latido y resumen cuando toca (después de cada tanda o de cada espera sin tráfico).
func (r *Receptor) tic(ahora float64, salida *os.File) {
	if ahora-r.ultimaEscrit >= latidoS {
		r.escribirEstado(ahora)
	}
	if ahora-r.ultimoResumen >= resumenS {
		fmt.Fprintln(salida, r.resumen())
		r.ultimoResumen = ahora
	}
}

type config struct {
	puerto  int
	allow   []red
	recorte int
	outIf   string
	estado  string
	punto   string
}

// entero como int() de Python: sin espacios alrededor y con signo opcional.
func entero(nombre, defecto string, env func(string) (string, bool)) (int, error) {
	v, ok := env(nombre)
	if !ok {
		v = defecto
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil {
		return 0, ErrorConfig{fmt.Sprintf("%s='%s' no es un entero", nombre, v)}
	}
	return n, nil
}

func configDesdeEntorno(env func(string) (string, bool)) (config, error) {
	var c config
	p, err := entero("TZSP_PORT", "37008", env)
	if err != nil {
		return c, err
	}
	if p < 1 || p > 65535 {
		return c, ErrorConfig{fmt.Sprintf("TZSP_PORT=%d fuera de rango", p)}
	}
	allowTxt, _ := env("TZSP_ALLOW")
	allow, err := leerAllow(allowTxt)
	if err != nil {
		return c, err
	}
	if len(allow) == 0 {
		return c, ErrorConfig{"TZSP_ALLOW vacío o inválido: sin orígenes autorizados cualquiera " +
			"podría inyectar tráfico forjado en el IDS, así que no se arranca"}
	}
	rec, err := entero("TZSP_BYTES", "0", env)
	if err != nil {
		return c, err
	}
	if rec < 0 {
		return c, ErrorConfig{fmt.Sprintf("TZSP_BYTES=%d es negativo", rec)}
	}
	get := func(k, def string) string {
		if v, ok := env(k); ok {
			return v
		}
		return def
	}
	return config{puerto: p, allow: allow, recorte: rec, outIf: get("TZSP_OUT_IF", "ids-in"),
		estado: get("TZSP_ESTADO", "/run/ids/tzsp.json"), punto: get("PUNTO", "")}, nil
}
