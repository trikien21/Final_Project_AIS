import unittest
from api.api import app


class TestFlaskAPI(unittest.TestCase):
    def setUp(self):
        self.client = app.test_client()

    def test_caesar_api(self):
        res = self.client.post("/api/caesar/encrypt", json={"plain_text": "HUTECH", "key": "3"})
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json["encrypted_message"], "KXWHFK")

        res = self.client.post("/api/caesar/decrypt", json={"cipher_text": "KXWHFK", "key": "3"})
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json["decrypted_message"], "HUTECH")

    def test_vigenere_api(self):
        res = self.client.post("/api/vigenere/encrypt", json={"plain_text": "HUTECH", "key": "ABC"})
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json["encrypted_text"], "HVVEDJ")

        res = self.client.post("/api/vigenere/decrypt", json={"cipher_text": "HVVEDJ", "key": "ABC"})
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json["decrypted_text"], "HUTECH")

    def test_railfence_api(self):
        res = self.client.post("/api/railfence/encrypt", json={"plain_text": "HUTECHUNIVERSITY", "key": "3"})
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json["encrypted_text"], "HCISUEHNVRIYTUET")

        res = self.client.post("/api/railfence/decrypt", json={"cipher_text": "HCISUEHNVRIYTUET", "key": "3"})
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json["decrypted_text"], "HUTECHUNIVERSITY")

    def test_playfair_api(self):
        res = self.client.post("/api/playfair/encrypt", json={"plain_text": "HOMNAYHANHDONG", "key": "MONARCHY"})
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json["encrypted_text"], "FHOANBBOOYHRYQ")

        res = self.client.post("/api/playfair/decrypt", json={"cipher_text": "FHOANBBOOYHRYQ", "key": "MONARCHY"})
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json["decrypted_text"], "HOMNAYHANHDONG")

    def test_transposition_api(self):
        res = self.client.post("/api/transposition/encrypt", json={"plain_text": "HUTECH", "key": "3"})
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json["encrypted_text"], "HEUCTH")

        res = self.client.post("/api/transposition/decrypt", json={"cipher_text": "HEUCTH", "key": "3"})
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json["decrypted_text"], "HUTECH")

    def test_invalid_request(self):
        res = self.client.post("/api/transposition/encrypt", json={"plain_text": "HUTECH", "key": 0})
        self.assertEqual(res.status_code, 400)


if __name__ == "__main__":
    unittest.main()
