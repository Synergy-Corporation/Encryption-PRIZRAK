// Independent, test-only peer for HybridInterop.kt. No relay, files, external modules or real accounts.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"io"
	"os"
	"time"
)

func check(ok bool) {
	if !ok {
		panic("invalid synthetic hybrid exchange")
	}
}

func must[T any](value T, err error) T {
	if err != nil {
		panic(err)
	}
	return value
}

func join(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
func field(b byte, n int) []byte  { return bytes.Repeat([]byte{b}, n) }
func u64(n uint64) []byte         { return binary.BigEndian.AppendUint64(nil, n) }
func sized(data []byte) []byte {
	return join(binary.BigEndian.AppendUint16(nil, uint16(len(data))), data)
}

// Fixed synthetic account and route bytes from the v2 example. Only test keys are random.
func header(version string, id, from, source, to byte) []byte {
	return join([]byte("PZB"+version), []byte{1}, field(id, 16), field(from, 32),
		field(source, 16), u64(1), field(to, 32), u64(1))
}

// Use only Go's standard library for both primitives and the HPKE suite.
func identity(version string) ([]byte, func([]byte) []byte, func([]byte, []byte, []byte) bool) {
	ed, key, err := ed25519.GenerateKey(nil)
	check(err == nil)
	if version == "2" {
		return ed, func(m []byte) []byte { return ed25519.Sign(key, m) }, func(pk, m, s []byte) bool {
			return ed25519.Verify(pk, m, s)
		}
	}
	// RFC 10073. The ML-DSA context is always the algorithm label.
	ml := must(mldsa.GenerateKey(mldsa.MLDSA65()))
	opts := &mldsa.Options{Context: "COMPSIG-MLDSA65-Ed25519-SHA512"}
	representative := func(m []byte) []byte {
		h := sha512.Sum512(m)
		ctx := []byte("PRIZRAK private signatures v3")
		return join([]byte("CompositeAlgorithmSignatures2025"), []byte(opts.Context), []byte{byte(len(ctx))}, ctx, h[:])
	}
	sign := func(m []byte) []byte {
		input := representative(m)
		return join(must(ml.Sign(nil, input, opts)), ed25519.Sign(key, input))
	}
	verify := func(pk, m, s []byte) bool {
		if len(pk) != 1984 || len(s) != 3373 {
			return false
		}
		input := representative(m)
		peer, err := mldsa.NewPublicKey(mldsa.MLDSA65(), pk[:1952])
		return err == nil && ed25519.Verify(pk[1952:], input, s[3309:]) && mldsa.Verify(peer, input, s[:3309], opts) == nil
	}
	return join(ml.PublicKey().Bytes(), ed), sign, verify
}

func main() {
	check(len(os.Args) == 2)
	version := os.Args[1]
	check(version == "2" || version == "3")
	reference := func(pk []byte) []byte {
		if version == "2" {
			return pk
		}
		h := sha512.Sum384(join([]byte("PZF3"), pk))
		return h[:]
	}
	const keyLen, encLen = 1216, 1120
	kem, kdf, aead := hpke.MLKEM768X25519(), hpke.HKDFSHA256(), hpke.AES256GCM()
	info := []byte("PRIZRAK private message v" + version)
	receiver := must(kem.GenerateKey())
	offer := receiver.PublicKey().Bytes()
	pub, sign, verify := identity(version)
	check(len(offer) == keyLen)
	metadata := join(u64(1), u64(uint64(time.Now().Add(7*24*time.Hour).UnixMilli())))
	sig := sign(join([]byte("PZK"+version), field(4, 32), field(5, 16), offer, metadata))
	aad := join(header(version, 1, 2, 3, 4), field(5, 16), reference(offer))
	aadLen := len(aad)
	packetLen := aadLen + encLen + 256 + 16 + len(sig)
	hello := join(pub, offer, metadata, sig)
	check(must(os.Stdout.Write(hello)) == len(hello))

	// Verify the Kotlin device's signed offer and packet before opening the challenge.
	peer := make([]byte, len(hello))
	must(io.ReadFull(os.Stdin, peer))
	peerSigning := peer[:len(pub)]
	peerOffer := peer[len(pub) : len(pub)+keyLen]
	peerMeta := peer[len(pub)+keyLen : len(pub)+keyLen+16]
	check(binary.BigEndian.Uint64(peerMeta) > 0 && binary.BigEndian.Uint64(peerMeta[8:]) > uint64(time.Now().UnixMilli()))
	offerInput := join([]byte("PZK"+version), field(2, 32), field(3, 16), peerOffer, peerMeta)
	check(verify(peerSigning, offerInput, peer[len(pub)+keyLen+16:]))
	packet := must(io.ReadAll(io.LimitReader(os.Stdin, int64(packetLen+1))))
	check(len(packet) == packetLen)
	signed := packet[:packetLen-len(sig)]
	check(verify(peerSigning, signed, packet[len(signed):]))

	check(bytes.Equal(aad, signed[:aadLen]))
	enc, ciphertext := signed[aadLen:aadLen+encLen], signed[aadLen+encLen:]
	newRecipient := func() *hpke.Recipient {
		return must(hpke.NewRecipient(enc, receiver, kdf, aead, info))
	}
	_, err := newRecipient().Open(join(aad, []byte{0}), ciphertext)
	check(err != nil)
	plaintext := must(newRecipient().Open(aad, ciphertext))
	check(len(plaintext) == 256)

	// The reply proves possession of the random padded challenge, without returning it.
	hash := sha256.Sum256(plaintext)
	record := join(field(6, 16), field(4, 32), field(2, 32), field(5, 16),
		u64(1700000000000), sized([]byte(hex.EncodeToString(hash[:]))))
	padded := make([]byte, 256)
	copy(padded, sized(join([]byte{1}, record)))
	response := join(header(version, 6, 4, 5, 2), field(3, 16), reference(peerOffer))
	wrapped, sender, err := hpke.NewSender(must(kem.NewPublicKey(peerOffer)), kdf, aead, info)
	check(err == nil && len(wrapped) == encLen)
	reply := join(response, wrapped, must(sender.Seal(response, padded)))
	reply = join(reply, sign(reply))
	check(len(reply) == packetLen && must(os.Stdout.Write(reply)) == packetLen)
}
