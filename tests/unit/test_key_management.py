import tempfile
import unittest
from pathlib import Path

from Crypto.PublicKey import RSA

from secure_communication.key_management.key_store import (
    generate_key_pair, load_private_key, save_private_key,
)
from secure_communication.key_management.key_directory import (
    get_public_key, register_public_key,
)


class TestKeyManagement(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)
        self.private_dir = self.root / "private"
        self.public_dir = self.root / "public"

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_generate_and_load_key_pair(self):
        public_pem = generate_key_pair(
            "alice", "correct horse battery staple",
            storage_dir=self.private_dir,
        )
        private_pem = load_private_key(
            "alice", "correct horse battery staple",
            storage_dir=self.private_dir,
        )
        self.assertFalse(RSA.import_key(public_pem).has_private())
        self.assertTrue(RSA.import_key(private_pem).has_private())
        self.assertEqual(
            RSA.import_key(public_pem).n,
            RSA.import_key(private_pem).n,
        )

    def test_private_key_file_is_encrypted(self):
        private_pem = RSA.generate(2048).export_key()
        save_private_key("bob", private_pem, "password123",
                         storage_dir=self.private_dir)
        stored = (self.private_dir / "bob.private.json").read_bytes()
        self.assertNotIn(b"PRIVATE KEY", stored)
        self.assertNotIn(private_pem, stored)

    def test_wrong_password_is_rejected(self):
        generate_key_pair("alice", "right-password",
                          storage_dir=self.private_dir)
        with self.assertRaises(ValueError):
            load_private_key("alice", "wrong-password",
                             storage_dir=self.private_dir)

    def test_public_key_registration_and_retrieval(self):
        public_pem = RSA.generate(2048).public_key().export_key()
        register_public_key("alice", public_pem, directory=self.public_dir)
        retrieved = get_public_key("alice", directory=self.public_dir)
        self.assertEqual(RSA.import_key(retrieved).n,
                         RSA.import_key(public_pem).n)

    def test_directory_rejects_private_key(self):
        private_pem = RSA.generate(2048).export_key()
        with self.assertRaises(ValueError):
            register_public_key("alice", private_pem, directory=self.public_dir)

    def test_missing_public_key(self):
        with self.assertRaises(FileNotFoundError):
            get_public_key("unknown", directory=self.public_dir)


if __name__ == "__main__":
    unittest.main()
