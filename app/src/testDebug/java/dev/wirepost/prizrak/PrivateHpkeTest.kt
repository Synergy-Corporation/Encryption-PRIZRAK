package dev.wirepost.prizrak

import org.bouncycastle.crypto.InvalidCipherTextException
import org.bouncycastle.crypto.hpke.HPKE
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class PrivateHpkeTest {
    // Published test material only. RFC 9180, Appendix A, linked CFRG test-vectors.json
    // revision 5f503c564da00b0687b3de75f1dfbdfc4079ad31, mode 0 / KEM 32 / KDF 1 / AEAD 2.
    @Test
    fun opensPublishedX25519HkdfSha256Aes256GcmVectorAndRejectsChangedContext() {
        val hpke = HPKE(HPKE.mode_base, HPKE.kem_X25519_SHA256, HPKE.kdf_HKDF_SHA256, HPKE.aead_AES_GCM256)
        val pair = hpke.deserializePrivateKey(
            hex("497b4502664cfea5d5af0b39934dac72242a74f8480451e1aee7d6a53320333d"),
            hex("430f4b9859665145a6b1ba274024487bd66f03a2dd577d7753c68d7d7d00c00c"),
        )
        val info = hex("4f6465206f6e2061204772656369616e2055726e")
        val enc = hex("6c93e09869df3402d7bf231bf540fadd35cd56be14f97178f0954db94b7fc256")
        val aad = hex("436f756e742d30")
        val sealed = hex("e5d84cd531cfb583096e7cfa9641bd3079cf3a91cda813c52deb5f512be9931980a41de125a925cdad859d5b7a")
        val expected = hex("4265617574792069732074727574682c20747275746820626561757479")
        assertArrayEquals(expected, hpke.setupBaseR(enc, pair, info).open(aad, sealed))
        assertThrows(InvalidCipherTextException::class.java) {
            hpke.setupBaseR(enc, pair, info).open(aad + 1.toByte(), sealed)
        }
        assertThrows(InvalidCipherTextException::class.java) {
            hpke.setupBaseR(enc, pair, info + 1.toByte()).open(aad, sealed)
        }
    }

    private fun hex(value: String) = ByteArray(value.length / 2) { value.substring(2 * it, 2 * it + 2).toInt(16).toByte() }
}
