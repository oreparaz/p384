// Generate fixtures using Go's independent P-384 and SHA-384 implementations.
package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"fmt"
)

func main() {
	boundaries := []int{0, 1, 2, 110, 111, 112, 113, 127, 128, 129, 239, 240, 255, 256, 257, 512, 4096}
	curve := elliptic.P384()
	fmt.Println("# case valid message signature uncompressed-key")
	for i := 0; i < 1000; i++ {
		key, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			panic(err)
		}
		length := 1 + i%80
		if i < len(boundaries) {
			length = boundaries[i]
		}
		msg := make([]byte, length)
		if _, err := rand.Read(msg); err != nil {
			panic(err)
		}
		digest := sha512.Sum384(msg)
		r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
		if err != nil {
			panic(err)
		}
		sig := append(r.FillBytes(make([]byte, 48)), s.FillBytes(make([]byte, 48))...)
		pk := elliptic.Marshal(curve, key.X, key.Y)

		// Check the message mutation also used by the C test runner.
		changed := bytes.Clone(msg)
		if len(changed) == 0 {
			changed = []byte{1}
		} else {
			changed[0] ^= 1
		}
		badDigest := sha512.Sum384(changed)
		if !ecdsa.Verify(&key.PublicKey, digest[:], r, s) ||
			ecdsa.Verify(&key.PublicKey, badDigest[:], r, s) {
			panic("fixture verification failed")
		}
		msgHex := fmt.Sprintf("%x", msg)
		if msgHex == "" {
			msgHex = "-"
		}
		fmt.Printf("go-%04d 1 %s %x %x\n", i+1, msgHex, sig, pk)
	}
}
