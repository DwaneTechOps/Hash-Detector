import unittest
import hashlib
import tempfile
from pathlib import Path

from hashdetect import (
    load_signatures,
    identify_hash,
    verify_hash,
    dictionary_lookup
)


class TestHashDetect(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.signatures = load_signatures()

    def test_load_signatures(self):
        self.assertGreater(len(self.signatures), 0)

    def test_identify_md5(self):
        value = hashlib.md5(b"password").hexdigest()
        results = identify_hash(value, self.signatures)
        names = [result["name"] for result in results]
        self.assertIn("MD5", names)

    def test_identify_sha1(self):
        value = hashlib.sha1(b"password").hexdigest()
        results = identify_hash(value, self.signatures)
        names = [result["name"] for result in results]
        self.assertIn("SHA-1", names)

    def test_identify_sha256(self):
        value = hashlib.sha256(b"password").hexdigest()
        results = identify_hash(value, self.signatures)
        names = [result["name"] for result in results]
        self.assertIn("SHA-256", names)

    def test_identify_sha512(self):
        value = hashlib.sha512(b"password").hexdigest()
        results = identify_hash(value, self.signatures)
        names = [result["name"] for result in results]
        self.assertIn("SHA-512", names)

    def test_ambiguous_hash(self):
        value = hashlib.md5(b"password").hexdigest()
        results = identify_hash(value, self.signatures)
        self.assertGreater(len(results), 1)

    def test_invalid_hash(self):
        results = identify_hash("not-a-valid-hash", self.signatures)
        self.assertEqual(results, [])

    def test_empty_hash(self):
        results = identify_hash("", self.signatures)
        self.assertEqual(results, [])

    def test_verify_md5(self):
        value = hashlib.md5(b"password").hexdigest()
        self.assertIn("md5", verify_hash(value, "password"))

    def test_verify_sha1(self):
        value = hashlib.sha1(b"password").hexdigest()
        self.assertIn("sha1", verify_hash(value, "password"))

    def test_verify_sha256(self):
        value = hashlib.sha256(b"password").hexdigest()
        self.assertIn("sha256", verify_hash(value, "password"))

    def test_verify_sha512(self):
        value = hashlib.sha512(b"password").hexdigest()
        self.assertIn("sha512", verify_hash(value, "password"))

    def test_incorrect_plaintext(self):
        value = hashlib.md5(b"password").hexdigest()
        self.assertEqual(verify_hash(value, "incorrect"), [])

    def test_uppercase_hash(self):
        value = hashlib.md5(b"password").hexdigest().upper()
        self.assertIn("md5", verify_hash(value, "password"))

    def test_default_dictionary(self):
        value = hashlib.md5(b"password").hexdigest()
        word, verified = dictionary_lookup(value)
        self.assertEqual(word, "password")
        self.assertIn("md5", verified)

    def test_custom_dictionary(self):
        with tempfile.TemporaryDirectory() as directory:
            wordlist = Path(directory) / "custom.txt"
            wordlist.write_text(
                "hello\napple\nbanana\n",
                encoding="utf-8"
            )

            value = hashlib.md5(b"hello").hexdigest()
            word, verified = dictionary_lookup(value, wordlist)

            self.assertEqual(word, "hello")
            self.assertIn("md5", verified)

    def test_dictionary_no_match(self):
        with tempfile.TemporaryDirectory() as directory:
            wordlist = Path(directory) / "custom.txt"
            wordlist.write_text("apple\nbanana\n", encoding="utf-8")

            value = hashlib.md5(b"hello").hexdigest()
            word, verified = dictionary_lookup(value, wordlist)

            self.assertIsNone(word)
            self.assertEqual(verified, [])


if __name__ == "__main__":
    unittest.main()
