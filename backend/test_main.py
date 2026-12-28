"""python -m unittest — no necesita Ollama: se sustituye por respuestas fijas."""
import json
import unittest
from unittest.mock import patch

import httpx
from fastapi.testclient import TestClient

import main

real_client = httpx.AsyncClient
GOOD = {"summary": "ok", "findings": [{"title": "IDOR", "severity": "critical", "line": 1}, {"title": "Auth", "severity": "Medio", "line": 99}]}


def says(answer, done=True):
    text = answer if isinstance(answer, str) else json.dumps(answer)
    half = len(text) // 2
    chunks = [{"response": text[:half], "done": False}, {"response": text[half:], "done": done}]
    return httpx.Response(200, text="".join(json.dumps(c) + "\n" for c in chunks))


class Api(unittest.TestCase):
    def call(self, handler, method="POST", path="/analyze", **extra):
        self.asked = {}

        def ollama(request):
            if request.content:
                self.asked = json.loads(request.content)
            if isinstance(handler, Exception):
                raise handler
            return handler

        fake = lambda **kw: real_client(transport=httpx.MockTransport(ollama), **kw)
        with patch.object(main.httpx, "AsyncClient", fake):
            client = TestClient(main.app)
            if method == "GET":
                return client.get(path).json()
            res = client.post(path, json={"code": "x = 1\ny = 2", "language": "python", **extra})
        self.assertEqual(res.status_code, 200)
        return [json.loads(line) for line in res.text.splitlines()]

    def test_answer(self):
        messages = self.call(says(GOOD), found=["Inyección SQL"])
        self.assertEqual([m["type"] for m in messages], ["token", "token", "ai"])
        findings = messages[-1]["data"]["findings"]
        self.assertEqual([f["severity"] for f in findings], ["CRÍTICO", "MEDIO"])
        self.assertEqual([f["line"] for f in findings], [1, None])  # la línea 99 no existe
        self.assertIn("Inyección SQL", self.asked["prompt"])
        self.assertIn("2| y = 2", self.asked["prompt"])

    def test_languages(self):
        for lang, prompt in (("es", "Lenguaje:"), ("en", "Language:")):
            self.call(says(GOOD), lang=lang)
            self.assertTrue(self.asked["prompt"].startswith(prompt))

    def test_failures_are_reported(self):
        cases = {
            "no_model": httpx.Response(404, json={"error": "model not found"}),
            "ai_failed": httpx.Response(500, text="boom"),
            "offline": httpx.ConnectError("no"),
            "timeout": httpx.ReadTimeout("no"),
        }
        for code, handler in cases.items():
            self.assertEqual(self.call(handler)[-1]["code"], code)
        self.assertEqual(self.call(httpx.Response(200, text='{"error": "sin memoria"}\n'))[-1]["code"], "ai_failed")
        for answer in ('{"summary": "hay SQLi gra', '{"findings": ["SQLi"]}', '{"summary": "x"}', "no es json", '{"findings": [{"title": "a", "severity": "???"}]}'):
            self.assertEqual(self.call(says(answer))[-1]["code"], "bad_answer", answer)
        self.assertEqual(self.call(says(GOOD, done=False))[-1]["code"], "bad_answer")

    def test_health(self):
        tags = lambda *names: httpx.Response(200, json={"models": [{"name": n} for n in names]})
        for handler, state in ((tags(main.MODEL), "ready"), (tags("otro:1b"), "no_model"), (httpx.ConnectError("no"), "offline"), (httpx.Response(200, text="<html>"), "offline")):
            self.assertEqual(self.call(handler, "GET", "/health")["ai"], state)

    def test_bad_requests(self):
        for body in ({"lang": "fr"}, {"language": "cobol"}, {"code": ""}, {"code": "x" * (main.MAX_CODE + 1)}):
            res = TestClient(main.app).post("/analyze", json={"code": "x", "language": "python", **body})
            self.assertEqual(res.status_code, 422)


if __name__ == "__main__":
    unittest.main()
