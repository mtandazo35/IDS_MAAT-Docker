//go:build linux && amd64

package main

import (
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"runtime"
	"strings"
	"syscall"
	"unsafe"
)

const (
	lote          = 64       // datagramas por llamada a recvmmsg / sendmmsg
	rcvbuf        = 16 << 20 // 16 MB, como el de Python
	msgWaitForOne = 0x10000  // MSG_WAITFORONE: vuelve con lo que haya tras el primero
	// números de llamada de Linux x86_64 (el paquete syscall no trae SYS_SENDMMSG; la imagen
	// solo se construye para amd64, como el s6-overlay)
	sysRecvmmsg = 299
	sysSendmmsg = 307
)

// struct mmsghdr de Linux (amd64): msghdr + msg_len, alineado a 8.
type mmsghdr struct {
	hdr syscall.Msghdr
	n   uint32
	_   [4]byte
}

func abrirRx(puerto int) (int, error) {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
	// ignora net.core.rmem_max (no es por netns) cuando hay CAP_NET_ADMIN
	if syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUFFORCE, rcvbuf) != nil {
		_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, rcvbuf)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrInet4{Port: puerto}); err != nil {
		syscall.Close(fd)
		return -1, err
	}
	// sin tráfico, recvmmsg vuelve cada segundo (EAGAIN) para escribir el latido igual
	tv := syscall.Timeval{Sec: 1}
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv); err != nil {
		syscall.Close(fd)
		return -1, err
	}
	return fd, nil
}

func abrirTx(nombre string) (int, error) {
	ifz, err := net.InterfaceByName(nombre)
	if err != nil {
		return -1, err
	}
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{Ifindex: ifz.Index}); err != nil {
		syscall.Close(fd)
		return -1, err
	}
	return fd, nil
}

func servir(cfg config) int {
	runtime.LockOSThread() // un solo hilo hace todo: el bucle no salta de hilo en hilo
	rx, err := abrirRx(cfg.puerto)
	if err != nil {
		fmt.Fprintf(os.Stderr, "tzsp-decap: no se pudo abrir UDP %d: %s\n", cfg.puerto, err)
		return 1
	}
	tx, err := abrirTx(cfg.outIf)
	if err != nil {
		fmt.Fprintf(os.Stderr, "tzsp-decap: no se pudo abrir %s: %s\n", cfg.outIf, err)
		return 1
	}
	esperados := make([]string, 0, len(cfg.allow))
	for _, n := range cfg.allow {
		esperados = append(esperados, n.texto)
	}
	fmt.Printf("tzsp-decap: escuchando UDP %d -> %s (solo desde %s, recorte %d B) [go]\n",
		cfg.puerto, cfg.outIf, strings.Join(esperados, ","), cfg.recorte)

	ahora := ahoraS()
	r := nuevoReceptor(cfg.allow, cfg.recorte, cfg.estado, cfg.punto, ahora)
	r.puertoUDP, r.ifSalida = cfg.puerto, cfg.outIf // pérdidas antes de la captura en tzsp.json
	r.escribirEstado(ahora)

	// Todo se reserva una vez: los búferes, sus iovec, las direcciones de origen y las cabeceras.
	bufs := make([][65536]byte, lote)
	iovs := make([]syscall.Iovec, lote)
	nombres := make([]syscall.RawSockaddrInet4, lote)
	msgs := make([]mmsghdr, lote)
	for i := range msgs {
		iovs[i].Base = &bufs[i][0]
		iovs[i].SetLen(len(bufs[i]))
		msgs[i].hdr.Iov = &iovs[i]
		msgs[i].hdr.Iovlen = 1
		msgs[i].hdr.Name = (*byte)(unsafe.Pointer(&nombres[i]))
	}
	txIovs := make([]syscall.Iovec, lote)
	txMsgs := make([]mmsghdr, lote)
	txLargo := make([]int, lote)
	for i := range txMsgs {
		txMsgs[i].hdr.Iov = &txIovs[i]
		txMsgs[i].hdr.Iovlen = 1
	}

	for {
		for i := range msgs {
			msgs[i].hdr.Namelen = syscall.SizeofSockaddrInet4
			msgs[i].hdr.Flags = 0
		}
		// RawSyscall6: sin avisar al planificador de Go. Con Syscall6, cada espera en recvmmsg hacía
		// que sysmon le quitara el procesador y lo devolviera, con despertares y cambios de hilo
		// que duplicaban el tiempo de kernel (banco del CI, 2026-12-24). Hay una sola goroutine, así
		// que no hay nadie a quien ceder; una señal del runtime corta la espera con EINTR.
		n, _, e := syscall.RawSyscall6(sysRecvmmsg, uintptr(rx), uintptr(unsafe.Pointer(&msgs[0])),
			lote, msgWaitForOne, 0, 0)
		if e != 0 {
			if e != syscall.EAGAIN && e != syscall.EINTR {
				fmt.Fprintf(os.Stderr, "tzsp-decap: recvmmsg: %s\n", e)
				return 1
			}
			n = 0 // venció SO_RCVTIMEO: no hay tráfico
		}
		ahora = ahoraS()
		j := 0
		for i := 0; i < int(n); i++ {
			d := bufs[i][:msgs[i].n]
			origen := binary.BigEndian.Uint32(nombres[i].Addr[:])
			f, v := r.procesar(d, origen, ahora)
			if v != vEnviar {
				continue
			}
			txIovs[j].Base = &f[0]
			txIovs[j].SetLen(len(f))
			txLargo[j] = len(f)
			j++
		}
		// sendmmsg devuelve cuántos salieron; el que falla (p. ej. EMSGSIZE) se cuenta y se salta
		for k := 0; k < j; {
			s, _, e := syscall.RawSyscall6(sysSendmmsg, uintptr(tx),
				uintptr(unsafe.Pointer(&txMsgs[k])), uintptr(j-k), 0, 0, 0)
			if e != 0 || s == 0 {
				if e == syscall.EINTR {
					continue
				}
				r.fallido()
				k++
				continue
			}
			for m := k; m < k+int(s); m++ {
				r.enviado(txLargo[m])
			}
			k += int(s)
		}
		r.tic(ahora, os.Stdout)
	}
}
