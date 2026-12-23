import unittest

from Crypto.Cipher import PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Signature import pss

from crypto.asymmetric.ecc_service import ECC_CURVES, EccService
from crypto.asymmetric.number_theory import generate_prime, is_probable_prime, mod_inverse
from crypto.asymmetric.rsa_core import RsaPrivateKey, RsaPublicKey, RsaService

DATA = "Xin chào HUTECH – an toàn thông tin".encode("utf-8")


def flip_last_byte(data: bytes) -> bytes:
    return data[:-1] + bytes([data[-1] ^ 1])


class NumberTheoryTest(unittest.TestCase):
    def test_miller_rabin(self):
        for p in (2, 3, 5, 97, 7919, 2**61 - 1, 2**127 - 1):
            self.assertTrue(is_probable_prime(p), p)
        # Gồm các số Carmichael và tích hai số nguyên tố lớn
        for n in (0, 1, 4, 561, 41041, 825265, 321197185, (2**61 - 1) * (2**89 - 1)):
            self.assertFalse(is_probable_prime(n), n)

    def test_generate_prime_length(self):
        self.assertEqual(generate_prime(256).bit_length(), 256)

    def test_mod_inverse(self):
        self.assertEqual(mod_inverse(17, 3120), 2753)
        with self.assertRaises(ValueError):
            mod_inverse(6, 9)


class RsaTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.private, cls.public = RsaService.generate_key_pair(2048)

    def test_key_size(self):
        self.assertEqual(self.public.n.bit_length(), 2048)

    def test_encrypt_decrypt(self):
        for data in (b"", DATA, b"a" * 190, b"a" * 1000):
            cipher = RsaService.encrypt(data, self.public)
            self.assertEqual(RsaService.decrypt(cipher, self.private), data)

    def test_tampered_ciphertext(self):
        cipher = RsaService.encrypt(DATA, self.public)
        with self.assertRaises(ValueError):
            RsaService.decrypt(flip_last_byte(cipher), self.private)

    def test_sign_verify(self):
        signature = RsaService.sign(DATA, self.private)
        self.assertTrue(RsaService.verify(DATA, signature, self.public))
        self.assertFalse(RsaService.verify(DATA + b"!", signature, self.public))
        self.assertFalse(RsaService.verify(DATA, flip_last_byte(signature), self.public))

    def test_pem_roundtrip(self):
        self.assertEqual(RsaPrivateKey.from_pem(self.private.to_pem()), self.private)
        self.assertEqual(RsaPublicKey.from_pem(self.public.to_pem()), self.public)
        with self.assertRaises(ValueError):
            RsaPublicKey.from_pem("không phải khóa")

    def test_interop_with_pycryptodome(self):
        """Đối chiếu bản tự cài đặt với thư viện chuẩn theo cả hai chiều."""
        lib = RSA.import_key(self.private.to_pem())
        oaep = PKCS1_OAEP.new(lib, hashAlgo=SHA256)
        self.assertEqual(oaep.decrypt(RsaService.encrypt(DATA, self.public)), DATA)
        self.assertEqual(RsaService.decrypt(oaep.encrypt(DATA), self.private), DATA)

        verifier = pss.new(lib.publickey())
        verifier.verify(SHA256.new(DATA), RsaService.sign(DATA, self.private))
        lib_signature = pss.new(lib).sign(SHA256.new(DATA))
        self.assertTrue(RsaService.verify(DATA, lib_signature, self.public))


class EccTest(unittest.TestCase):
    def test_all_curves(self):
        for curve in ECC_CURVES:
            with self.subTest(curve=curve):
                private, public = EccService.generate_key_pair(curve)
                cipher = EccService.encrypt(DATA, public)
                self.assertEqual(EccService.decrypt(cipher, private), DATA)
                with self.assertRaises(ValueError):
                    EccService.decrypt(flip_last_byte(cipher), private)
                signature = EccService.sign(DATA, private)
                self.assertTrue(EccService.verify(DATA, signature, public))
                self.assertFalse(EccService.verify(DATA + b"!", signature, public))

    def test_ecdh(self):
        a_private, a_public = EccService.generate_key_pair()
        b_private, b_public = EccService.generate_key_pair()
        self.assertEqual(
            EccService.shared_key(a_private, b_public),
            EccService.shared_key(b_private, a_public),
        )

    def test_pem_roundtrip(self):
        private, public = EccService.generate_key_pair()
        self.assertEqual(EccService.load_private_key(EccService.to_pem(private)), private)
        self.assertEqual(EccService.load_public_key(EccService.to_pem(public)), public)
        with self.assertRaises(ValueError):
            EccService.load_public_key(EccService.to_pem(private))


if __name__ == "__main__":
    unittest.main()
