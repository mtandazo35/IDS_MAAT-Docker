//go:build !(linux && amd64)

package main

import (
	"fmt"
	"os"
)

// Solo Linux amd64 tiene recvmmsg/sendmmsg y AF_PACKET; en otro sistema solo vale --vectores.
func servir(cfg config) int {
	fmt.Fprintln(os.Stderr, "tzsp-decap: solo funciona en Linux (usa --vectores para probar)")
	return 1
}
