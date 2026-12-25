"""python -m unittest — no necesita Ollama: se sustituye por una respuesta fija."""
import json
import unittest
from unittest.mock import patch

import httpx
from fastapi.testclient import TestClient

import main

CODE = "db.execute('SELECT * FROM users WHERE name = ' + name)\ndebug = True"
real_client = httpx.AsyncClient


class Languages(unittest.TestCase):
    def analyze(self, **extra):
        """Devuelve (mensajes, lo que se le ha pedido a la IA)."""
        asked = {}

        def ollama(request):
            asked.update(json.loads(request.content))
            answer = {"summary": "ok", "risk_level": "High", "findings": [{"title": "IDOR", "severity": "CRITICAL"}]}
            return httpx.Response(200, text=json.dumps({"response": json.dumps(answer), "done": True}) + "\n")

        fake = lambda **kw: real_client(transport=httpx.MockTransport(ollama), **kw)
        with patch.object(main.httpx, "AsyncClient", fake):
            res = TestClient(main.app).post("/analyze", json={"code": CODE, "language": "python", **extra})
        self.assertEqual(res.status_code, 200)
        return [json.loads(line) for line in res.text.splitlines()], asked

    def test_languages(self):
        for extra, title, prompt in (({}, "Posible inyección SQL", "Lenguaje:"), ({"lang": "en"}, "Possible SQL injection", "Language:")):
            messages, asked = self.analyze(**extra)
            self.assertEqual(messages[0]["findings"][0]["title"], title)
            self.assertTrue(asked["prompt"].startswith(prompt))
            self.assertIn(title, asked["prompt"])

    def test_codes_do_not_change(self):
        for lang in ("es", "en"):
            messages, _ = self.analyze(lang=lang)
            self.assertEqual(messages[0]["findings"][0]["severity"], "CRÍTICO")
            data = messages[-1]["data"]
            self.assertEqual((data["risk_level"], data["findings"][0]["severity"]), ("ALTO", "CRÍTICO"))

    def test_unknown_language(self):
        res = TestClient(main.app).post("/analyze", json={"code": "x", "language": "python", "lang": "fr"})
        self.assertEqual(res.status_code, 422)


if __name__ == "__main__":
    unittest.main()
