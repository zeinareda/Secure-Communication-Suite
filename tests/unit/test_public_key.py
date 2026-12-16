import unittest

from Crypto.PublicKey import RSA

from secure_communication.crypto.public_key import decrypt_key, encrypt_key


class TestPublicKey(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rsa = RSA.generate(2048)
        cls.public_pem = cls.rsa.public_key().export_key()
        cls.private_pem = cls.rsa.export_key()

    def test_encrypt_and_decrypt_aes_key(self):
        aes_key = b"A" * 32
        encrypted = encrypt_key(aes_key, self.public_pem)
        self.assertNotEqual(encrypted, aes_key)
        self.assertEqual(decrypt_key(encrypted, self.private_pem), aes_key)

    def test_supports_aes_128_and_192(self):
        for length in (16, 24):
            key = bytes(range(length))
            self.assertEqual(
                decrypt_key(encrypt_key(key, self.public_pem), self.private_pem),
                key,
            )

    def test_rejects_invalid_aes_key_length(self):
        with self.assertRaises(ValueError):
            encrypt_key(b"too short", self.public_pem)

    def test_requires_private_key_for_decryption(self):
        encrypted = encrypt_key(b"A" * 16, self.public_pem)
        with self.assertRaises(ValueError):
            decrypt_key(encrypted, self.public_pem)

    def test_wrong_private_key_fails(self):
        other_private = RSA.generate(2048).export_key()
        encrypted = encrypt_key(b"A" * 16, self.public_pem)
        with self.assertRaises(ValueError):
            decrypt_key(encrypted, other_private)


if __name__ == "__main__":
    unittest.main()
