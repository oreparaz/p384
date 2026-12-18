// Deterministic public test inputs only. Never use these keys or nonces for signing.
package main

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha512"
	"fmt"
	"math/big"
	"os"
)

var (
	curve = elliptic.P384()
	n     = curve.Params().N
	p     = curve.Params().P
	one   = big.NewInt(1)
	out   = bufio.NewWriter(os.Stdout)
)

func sub(a, b *big.Int) *big.Int     { return new(big.Int).Sub(a, b) }
func add(a, b *big.Int) *big.Int     { return new(big.Int).Add(a, b) }
func mul(a, b *big.Int) *big.Int     { return new(big.Int).Mul(a, b) }
func inv(a *big.Int) *big.Int        { return new(big.Int).ModInverse(a, n) }
func scalar(a *big.Int) *big.Int     { return new(big.Int).Mod(a, n) }
func number(b []byte) *big.Int       { return new(big.Int).SetBytes(b) }
func digest(m []byte) []byte         { h := sha512.Sum384(m); return h[:] }
func fixed(a *big.Int) []byte        { return a.FillBytes(make([]byte, 48)) }
func signature(r, s *big.Int) []byte { return append(fixed(r), fixed(s)...) }

// Require agreement with the construction, including for every mutation.
func emit(name string, want bool, msg, sig, key []byte) {
	writeCase(name, want, msg, fmt.Sprintf("%x", msg), sig, key)
}

func writeCase(name string, want bool, msg []byte, m string, sig, key []byte) {
	var x, y *big.Int
	if len(key) == 49 {
		x, y = elliptic.UnmarshalCompressed(curve, key)
	} else {
		x, y = elliptic.Unmarshal(curve, key)
	}
	ok := x != nil && ecdsa.Verify(&ecdsa.PublicKey{Curve: curve, X: x, Y: y}, digest(msg), number(sig[:48]), number(sig[48:]))
	if ok != want {
		panic(name)
	}
	result := 0
	if ok {
		result = 1
	}

	if m == "" {
		m = "-"
	}
	fmt.Fprintf(out, "%s %d %s %x %x\n", name, result, m, sig, key)
}

func keys(x, y *big.Int) [][]byte {
	return [][]byte{elliptic.Marshal(curve, x, y), elliptic.MarshalCompressed(curve, x, y)}
}

func ordinary(i int, msg []byte, d, k *big.Int) {
	x, y := curve.ScalarBaseMult(d.Bytes())
	rx, _ := curve.ScalarBaseMult(k.Bytes())
	r := scalar(rx)
	s := scalar(mul(inv(k), add(number(digest(msg)), mul(d, r))))
	sig := signature(r, s)
	for j, key := range keys(x, y) {
		id := fmt.Sprintf("sign-%d-%d", i, j)
		emit(id, true, msg, sig, key)
		emit(id+"-twin", true, msg, signature(r, sub(n, s)), key)
		otherX, otherY := curve.ScalarBaseMult(add(d, big.NewInt(5)).Bytes())
		emit(id+"-wrong-key", false, msg, sig, keys(otherX, otherY)[j])
		emit(id+"-swap", false, msg, signature(s, r), key)
		emit(id+"-append", false, append(msg, 0), sig, key)
		if len(msg) > 0 {
			emit(id+"-truncate", false, msg[:len(msg)-1], sig, key)
		}
		if i == 129 {
			for field, b := range [][]byte{msg, sig, key} {
				for bit := 0; bit < len(b)*8; bit++ {
					b[bit/8] ^= 1 << (bit % 8)
					emit(fmt.Sprintf("%s-flip-%d-%d", id, field, bit), false, msg, sig, key)
					b[bit/8] ^= 1 << (bit % 8)
				}
			}
		}
	}
}

// Choose a verification point R and solve Q = (sR - H(m)G)/r.
// This exercises x >= n, which random signing almost never reaches.
func special(x *big.Int, tag byte, s *big.Int) {
	rx, ry := elliptic.UnmarshalCompressed(curve, append([]byte{tag}, fixed(x)...))
	if rx == nil {
		return
	}
	msg := []byte("P-384 reduction")
	r := scalar(x)
	u := scalar(mul(inv(r), s))
	v := scalar(mul(inv(r), sub(n, number(digest(msg)))))
	ax, ay := curve.ScalarMult(rx, ry, u.Bytes())
	bx, by := curve.ScalarBaseMult(v.Bytes())
	qx, qy := curve.Add(ax, ay, bx, by)
	for j, key := range keys(qx, qy) {
		id := fmt.Sprintf("point-%x-%d-%x-%d", x, tag, s, j)
		emit(id, true, msg, signature(r, s), key)
		emit(id+"-wrong", false, msg, signature(add(r, one), s), key)
		if x.Cmp(n) >= 0 {
			emit(id+"-unreduced", false, msg, signature(x, s), key)
		}
		if s.Cmp(one) == 0 {
			emit(id+"-s+n", false, msg, signature(r, add(n, s)), key)
		}
	}
}

// Encode large messages as @length,flip so replay stays small. A flip
// index equal to length denotes the original, unmodified image.
func firmware(size int) {
	msg := make([]byte, size)
	for i := range msg {
		msg[i] = byte(i*37 + i/256)
	}
	r := curve.Params().Gx
	// d = k = 1 gives Q = G and s = H(m) + r mod n.
	sig := signature(r, scalar(add(number(digest(msg)), r)))
	for j, key := range keys(r, curve.Params().Gy) {
		for _, pos := range []int{size, 0, size / 2, size - 1} {
			if pos < size {
				msg[pos] ^= 1
			}
			id := fmt.Sprintf("image-%d-%d-%d", size, j, pos)
			writeCase(id, pos == size, msg, fmt.Sprintf("@%d,%d", size, pos), sig, key)
			if pos < size {
				msg[pos] ^= 1
			}
		}
	}
}

func main() {
	for _, size := range []int{65535, 65536, 65537, 1048576} {
		firmware(size)
	}
	// Every SHA-384 padding residue, with and without preceding blocks.
	for i := 0; i < 512; i++ {
		msg := make([]byte, i)
		for j := range msg {
			msg[j] = byte(i + 37*j)
		}
		d := scalar(number(digest([]byte(fmt.Sprintf("key-%d", i)))))
		k := scalar(number(digest([]byte(fmt.Sprintf("nonce-%d", i)))))
		switch i % 8 {
		case 0:
			d = one
		case 1:
			d = sub(n, one)
		case 2:
			k = one
		case 3:
			k = sub(n, one)
		case 4:
			d = new(big.Int).Lsh(one, uint(i%384))
		}
		ordinary(i, msg, d, k)
	}
	for i := int64(1); i <= 32; i++ {
		a := big.NewInt(i)
		for _, x := range []*big.Int{a, sub(n, a), add(n, a), sub(p, a)} {
			for _, s := range []*big.Int{one, sub(n, one), new(big.Int).Lsh(one, 383)} {
				special(x, 2, s)
				special(x, 3, s)
			}
		}
	}
	// Q = -H(m)G, r = 1 makes the verification sum infinity for any s.
	msg := []byte("infinity")
	x, y := curve.ScalarBaseMult(scalar(sub(n, number(digest(msg)))).Bytes())
	for j, key := range keys(x, y) {
		emit(fmt.Sprintf("infinity-%d", j), false, msg, signature(one, one), key)
	}
	if err := out.Flush(); err != nil {
		panic(err)
	}
}
