// Independent, test-only peer for HybridInterop.kt. No relay, files, external modules or real accounts.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"io"
	"os"
)

func check(ok bool) {
	if !ok {
		panic("invalid synthetic v2 exchange")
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
func header(id, from, source, to byte) []byte {
	return join([]byte("PZB2"), []byte{1}, field(id, 16), field(from, 32),
		field(source, 16), u64(1), field(to, 32), u64(1))
}

func main() {
	const keyLen, encLen, aadLen = 1216, 1120, 117 + 16 + 1216
	const packetLen = aadLen + encLen + 256 + 16 + ed25519.SignatureSize
	kem, kdf, aead := hpke.MLKEM768X25519(), hpke.HKDFSHA256(), hpke.AES256GCM()
	info := []byte("PRIZRAK private message v2")
	receiver := must(kem.GenerateKey())
	offer := receiver.PublicKey().Bytes()
	pub, signer, err := ed25519.GenerateKey(nil)
	check(err == nil && len(offer) == keyLen)
	sig := ed25519.Sign(signer, join([]byte("PZK2"), field(4, 32), field(5, 16), offer))
	hello := join(pub, offer, sig)
	check(must(os.Stdout.Write(hello)) == len(hello))

	// Verify the Kotlin device's signed offer and packet before opening the challenge.
	peer := make([]byte, len(hello))
	must(io.ReadFull(os.Stdin, peer))
	peerSigning := ed25519.PublicKey(peer[:32])
	peerOffer := peer[32 : 32+keyLen]
	offerInput := join([]byte("PZK2"), field(2, 32), field(3, 16), peerOffer)
	check(ed25519.Verify(peerSigning, offerInput, peer[32+keyLen:]))
	packet := must(io.ReadAll(io.LimitReader(os.Stdin, packetLen+1)))
	check(len(packet) == packetLen)
	signed := packet[:packetLen-ed25519.SignatureSize]
	check(ed25519.Verify(peerSigning, signed, packet[len(signed):]))
	aad := join(header(1, 2, 3, 4), field(5, 16), offer)
	check(bytes.Equal(aad, signed[:aadLen]))
	enc, ciphertext := signed[aadLen:aadLen+encLen], signed[aadLen+encLen:]
	newRecipient := func() *hpke.Recipient {
		return must(hpke.NewRecipient(enc, receiver, kdf, aead, info))
	}
	_, err = newRecipient().Open(join(aad, []byte{0}), ciphertext)
	check(err != nil)
	plaintext := must(newRecipient().Open(aad, ciphertext))
	check(len(plaintext) == 256)

	// The reply proves possession of the random padded challenge, without returning it.
	hash := sha256.Sum256(plaintext)
	record := join(field(6, 16), field(4, 32), field(2, 32), field(5, 16),
		u64(1700000000000), sized([]byte(hex.EncodeToString(hash[:]))))
	padded := make([]byte, 256)
	copy(padded, sized(join([]byte{1}, record)))
	response := join(header(6, 4, 5, 2), field(3, 16), peerOffer)
	wrapped, sender, err := hpke.NewSender(must(kem.NewPublicKey(peerOffer)), kdf, aead, info)
	check(err == nil && len(wrapped) == encLen)
	reply := join(response, wrapped, must(sender.Seal(response, padded)))
	reply = join(reply, ed25519.Sign(signer, reply))
	check(len(reply) == packetLen && must(os.Stdout.Write(reply)) == packetLen)
}
