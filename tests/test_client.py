import base64
import json
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from datetime import timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

import snowsign
from snowsign import APIError, Client, Code, _spec

VAULT = "0b7d1c9e-6f0a-4a53-9d0e-3c1f6a2b8e41"
KEY = "5e2f8a34-1c7b-4d9e-8f60-2a9b7c4d1e03"
ROOT = pathlib.Path(__file__).resolve().parent.parent


def pem_of(key, fmt=serialization.PrivateFormat.TraditionalOpenSSL):
    return key.private_bytes(serialization.Encoding.PEM, fmt, serialization.NoEncryption())


class Handler(BaseHTTPRequestHandler):
    """Checks a request the way the API's reference describes it."""

    def log_message(self, *a):
        pass

    def answer(self, status, payload, raw=None):
        body = raw if raw is not None else json.dumps(payload).encode()
        self.send_response(status)
        self.send_header(_spec.HEADER_REQUEST_ID, "req-1")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def handle_any(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        h = self.headers
        text = snowsign.signing_string(
            h.get(_spec.HEADER_VAULT, ""), h.get(_spec.HEADER_KEY, ""), h.get(_spec.HEADER_TIMESTAMP, ""),
            h.get(_spec.HEADER_NONCE, ""), self.command, self.path, body,
        )
        ok = (
            h.get(_spec.HEADER_VAULT) == VAULT and h.get(_spec.HEADER_KEY) == KEY
            and re.fullmatch(r"[0-9]{13}", h.get(_spec.HEADER_TIMESTAMP, ""))
            and re.fullmatch(r"[A-Za-z0-9_-]{16,64}", h.get(_spec.HEADER_NONCE, ""))
        )
        if ok:
            try:
                self.server.public.verify(base64.b64decode(h.get(_spec.HEADER_SIGNATURE, "")), text.encode(), ec.ECDSA(hashes.SHA384()))
            except (InvalidSignature, ValueError):
                ok = False
        if not ok:
            return self.answer(401, {"success": False, "code": 2001, "error": "The key, vault or signature is wrong."})
        self.server.seen.append((self.command, self.path, body, dict(h)))
        if self.path == "/v1/ping":
            return self.answer(200, {"success": True, "code": 0, "data": {
                "message": "pong", "vault_id": VAULT, "key_id": KEY, "role": "read", "time": 1796840030726}})
        main = {"id": "7c1e5b2a-9d43-4f0e-8a6b-2f3c4d5e6f70", "label": "Main", "created_at": 1765300000000}
        desk = {"id": "8d2f6c3b-0e54-4a1f-9b7c-3a4d5e6f7081", "label": "Desk", "created_at": 1765300001500}
        pages = {
            "/v1/accounts": {"accounts": [main], "next_cursor": "b25l"},
            "/v1/accounts?cursor=b25l": {"accounts": [desk], "next_cursor": "dHdv"},
            "/v1/accounts?cursor=dHdv": {"accounts": [], "next_cursor": None},
            "/v1/accounts?limit=1": {"accounts": [main], "next_cursor": "b25l"},
            "/v1/accounts?limit=1&cursor=b25l": {"accounts": [desk]},
        }
        eth = {"account_id": main["id"], "network": "Ethereum", "asset": "ETH", "contract": None, "amount": "1.25", "as_of": 1765300000000}
        usdt = dict(eth, asset="USDT", contract="0xdAC1", amount="250", as_of=1765300001500)
        ton = {"account_id": main["id"], "network": "Ton"}
        tx = {"id": "b", "account_id": main["id"], "network": "Ethereum", "hash": "0xabc", "direction": "in", "asset": "USDT", "contract": "0xdAC1",
              "amount": "250", "address": "0x8ba1", "counterparty": None, "failed": False, "flagged": True, "time": 1765300000000}
        pages.update({
            "/v1/balances": {"balances": [eth], "unavailable": [ton], "next_cursor": "b25l"},
            "/v1/balances?cursor=b25l": {"balances": [usdt], "unavailable": [ton], "next_cursor": None},
            f"/v1/accounts/{main['id']}/balances?network=Ethereum&asset=USDT&limit=5": {"balances": [usdt], "unavailable": [], "next_cursor": None},
            "/v1/transactions": {"transactions": [tx], "next_cursor": "b25l"},
            "/v1/transactions?cursor=b25l": {"transactions": [dict(tx, id="a", asset="ETH", contract=None)], "next_cursor": None},
            f"/v1/accounts/{main['id']}/transactions?direction=in&network=Ethereum&asset=USDT&after=a&from=1765300000000&to=1765300060000&limit=1":
                {"transactions": [tx], "next_cursor": "dHdv"},
        })
        req = {"id": "r1", "kind": "transfer", "status": "executing", "summary": "0.002 BNB", "network": "BSC", "hash": None, "error": None,
               "reference": "float-1", "created_at": 1765300010000, "updated_at": 1765300011000}
        pages.update({
            "/v1/transfers": req,
            "/v1/requests/r1": dict(req, status="completed", hash="0xdef"),
            "/v1/swaps/quote": {"quote_id": "q1", "expires_at": 1765300300000, "amount": "250", "offers": [
                {"provider": "kyber", "amount_out": "249.31", "amount_in_usd": "250", "amount_out_usd": None, "fee_usd": None, "seconds": 40,
                 "steps": ["Approve", "Swap"], "network_fee": "0.00021", "fee_short": True}], "unavailable": [{"provider": "near", "reason": "no"}]},
            "/v1/swaps": {"provider": "kyber", "amount_out": "249.31", "min_out": "246.81", "requests": [dict(req, kind="swap")]},
        })
        if self.path in pages:
            return self.answer(200, {"success": True, "code": 0, "data": pages[self.path]})
        if self.path == "/v1/limited":
            return self.answer(429, {"success": False, "code": 1003, "error": "Too many requests."})
        if self.path == "/v1/newer":
            return self.answer(403, {"success": False, "code": 4321, "error": "Something new."})
        if self.path.startswith("/v1/things"):
            return self.answer(200, {"success": True, "code": 0, "data": {"ok": True}})
        self.answer(502, None, raw=b"<html>bad gateway</html>")

    do_GET = do_POST = handle_any


class ClientTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = ec.generate_private_key(ec.SECP384R1())
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.server.public = cls.key.public_key()
        cls.server.seen = []
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def client(self, key=None, **options):
        return Client(VAULT, KEY, key or self.key, base_url=self.base, **options)

    def test_ping(self):
        pong = self.client(user_agent="my-bot/1.2").ping()
        self.assertEqual((pong.message, pong.vault_id, pong.key_id, pong.role, pong.time_millis),
                         ("pong", VAULT, KEY, "read", 1796840030726))
        self.assertEqual(int(pong.time.timestamp() * 1000), 1796840030726)
        agent = self.server.seen[-1][3]["User-Agent"]
        self.assertEqual(agent, f"my-bot/1.2 snow-python/{snowsign.__version__}")

    def test_accounts(self):
        got = self.client().accounts()
        self.assertEqual([(a.id, a.label, a.created_at_millis) for a in got], [
            ("7c1e5b2a-9d43-4f0e-8a6b-2f3c4d5e6f70", "Main", 1765300000000),
            ("8d2f6c3b-0e54-4a1f-9b7c-3a4d5e6f7081", "Desk", 1765300001500)])
        self.assertEqual(round(got[1].created_at.timestamp() * 1000), 1765300001500)
        # Every page was read, by its cursor.
        self.assertEqual([s[1] for s in self.server.seen[-3:]],
                         ["/v1/accounts", "/v1/accounts?cursor=b25l", "/v1/accounts?cursor=dHdv"])

    def test_accounts_page(self):
        c = self.client()
        first = c.accounts_page(limit=1)
        self.assertEqual(([a.label for a in first.accounts], first.next_cursor), (["Main"], "b25l"))
        last = c.accounts_page(limit=1, cursor=first.next_cursor)
        self.assertEqual(([a.label for a in last.accounts], last.next_cursor), (["Desk"], None))

    def test_balances(self):
        c = self.client()
        got = c.balances()
        main = "7c1e5b2a-9d43-4f0e-8a6b-2f3c4d5e6f70"
        self.assertEqual([(b.account_id, b.network, b.asset, b.contract, b.amount, b.as_of_millis) for b in got.balances], [
            (main, "Ethereum", "ETH", None, "1.25", 1765300000000), (main, "Ethereum", "USDT", "0xdAC1", "250", 1765300001500)])
        self.assertEqual((got.unavailable, got.next_cursor), ([snowsign.UnreadBalance(main, "Ton")], None))
        self.assertEqual(round(got.balances[1].as_of.timestamp() * 1000), 1765300001500)
        self.assertEqual([s[1] for s in self.server.seen[-2:]], ["/v1/balances", "/v1/balances?cursor=b25l"])
        one = c.balances_page(account_id=main, network="Ethereum", asset="USDT", limit=5)
        self.assertEqual(([b.amount for b in one.balances], one.unavailable, one.next_cursor), (["250"], [], None))

    def test_transactions(self):
        c = self.client()
        got = c.transactions()
        main = "7c1e5b2a-9d43-4f0e-8a6b-2f3c4d5e6f70"
        self.assertEqual(got[0], snowsign.Transaction("b", main, "Ethereum", "0xabc", snowsign.DIRECTION_IN, "USDT", "0xdAC1", "250", "0x8ba1", None,
                                                      False, True, 1765300000000))
        self.assertEqual(([t.id for t in got], got[1].contract, round(got[1].time.timestamp() * 1000)), (["b", "a"], None, 1765300000000))
        at = got[0].time
        page = c.transactions_page(account_id=main, direction="in", network="Ethereum", asset="USDT", after="a", from_time=at,
                                   to_time=at + timedelta(minutes=1), limit=1)
        self.assertEqual(([t.id for t in page.transactions], page.next_cursor), (["b"], "dHdv"))

    def test_money(self):
        c = self.client()
        main, other = "7c1e5b2a-9d43-4f0e-8a6b-2f3c4d5e6f70", "8d2f6c3b-0e54-4a1f-9b7c-3a4d5e6f7081"
        sent = c.transfer(network="BSC", amount="0.002", source_account_id=main, destination_account_id=other, reference="float-1")
        self.assertEqual((sent.kind, sent.status, sent.done, sent.hash, sent.reference), (snowsign.REQUEST_TRANSFER, "executing", False, None, "float-1"))
        self.assertEqual(json.loads(self.server.seen[-1][2]), {
            "asset": {"network": "BSC", "contract": None}, "amount": "0.002", "source": {"type": "account", "id": main},
            "destination": {"type": "account", "id": other}, "reference": "float-1"})
        read = c.request(sent.id)
        self.assertEqual((read.done, read.status, read.hash), (True, snowsign.STATUS_COMPLETED, "0xdef"))

        q = c.quote_swap(main, from_network="BSC", from_contract="0xabc", to_network="BSC", max=True)
        self.assertEqual((q.quote_id, q.offers[0].fee_short, q.offers[0].network_fee, q.offers[0].fee_usd, q.unavailable[0].provider),
                         ("q1", True, "0.00021", None, "near"))
        self.assertEqual(json.loads(self.server.seen[-1][2]), {
            "account_id": main, "from": {"network": "BSC", "contract": "0xabc"}, "to": {"network": "BSC", "contract": None}, "max": True})
        made = c.swap(q.quote_id, slippage_bps=100)
        self.assertEqual((made.min_out, made.requests[0].kind), ("246.81", snowsign.REQUEST_SWAP))
        self.assertEqual(json.loads(self.server.seen[-1][2]), {"quote_id": "q1", "slippage_bps": 100})

    def test_call_signs_query_and_body(self):
        out = self.client().call("POST", "/v1/things?a=1&b=x%20y", {"n": 1})
        self.assertEqual(out, {"ok": True})
        method, path, body, headers = self.server.seen[-1]
        self.assertEqual((method, path, body, headers["Content-Type"]),
                         ("POST", "/v1/things?a=1&b=x%20y", b'{"n":1}', "application/json"))

    def test_errors(self):
        c = self.client()
        with self.assertRaises(APIError) as e:
            c.call("GET", "/v1/limited")
        err = e.exception
        self.assertIs(err.code, Code.RATE_LIMITED)
        self.assertEqual((err.status, err.request_id, err.message, err.name), (429, "req-1", "Too many requests.", "rate_limited"))
        self.assertIn("rate_limited (1003)", str(err))

        with self.assertRaises(APIError) as e:
            c.call("GET", "/v1/newer")
        self.assertEqual((e.exception.code, e.exception.name), (4321, "code_4321"))

        with self.assertRaises(APIError) as e:
            c.call("GET", "/v1/proxy")
        self.assertEqual((e.exception.code, e.exception.status), (Code.UNKNOWN, 502))

        with self.assertRaises(APIError) as e:
            self.client(ec.generate_private_key(ec.SECP384R1())).ping()
        self.assertIs(e.exception.code, Code.AUTH_FAILED)

    def test_refuses(self):
        p256 = ec.generate_private_key(ec.SECP256R1())
        for name, make in {
            "uppercase vault": lambda: Client(VAULT.upper(), KEY, self.key),
            "key not a uuid": lambda: Client(VAULT, "key", self.key),
            "P-256 key": lambda: Client(VAULT, KEY, p256),
            "P-256 PEM": lambda: Client(VAULT, KEY, pem_of(p256)),
            "not PEM": lambda: Client(VAULT, KEY, b"hello"),
            "base with path": lambda: Client(VAULT, KEY, self.key, base_url="https://api.snowsign.io/v1"),
            "base no scheme": lambda: Client(VAULT, KEY, self.key, base_url="api.snowsign.io"),
        }.items():
            with self.subTest(name), self.assertRaises(ValueError):
                make()
        encrypted = self.key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.BestAvailableEncryption(b"pw"))
        with self.assertRaisesRegex(ValueError, "encrypted"):
            Client(VAULT, KEY, encrypted)
        c = self.client()
        with self.assertRaises(ValueError):
            c.call("POST", "/v1/x", "a" * _spec.MAX_BODY_BYTES)
        with self.assertRaises(ValueError):
            c.call("GET", "v1/ping")

    def test_key_forms(self):
        for fmt in (serialization.PrivateFormat.TraditionalOpenSSL, serialization.PrivateFormat.PKCS8):
            pem = pem_of(self.key, fmt)
            self.assertEqual(self.client(pem).ping().message, "pong")
            self.assertEqual(self.client(pem.decode()).ping().message, "pong")
        with tempfile.TemporaryDirectory() as d:
            path = pathlib.Path(d) / "snow-api-key.pem"
            path.write_bytes(pem_of(self.key))
            self.assertEqual(Client.from_key_file(VAULT, KEY, path, base_url=self.base).ping().message, "pong")

    @unittest.skipUnless(shutil.which("openssl"), "no openssl")
    def test_openssl(self):
        """A key made with the documented commands loads, and openssl verifies what the client signs."""
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            priv, pub = d / "snow-api-key.pem", d / "snow-api-key.pub"
            subprocess.run(["openssl", "ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", priv], check=True, capture_output=True)
            subprocess.run(["openssl", "ec", "-in", priv, "-pubout", "-out", pub], check=True, capture_output=True)
            c = Client.from_key_file(VAULT, KEY, priv)
            headers = c._sign("GET", "/v1/ping", b"")
            text = snowsign.signing_string(VAULT, KEY, headers[_spec.HEADER_TIMESTAMP], headers[_spec.HEADER_NONCE], "GET", "/v1/ping")
            (d / "text").write_text(text)
            (d / "sig").write_bytes(base64.b64decode(headers[_spec.HEADER_SIGNATURE]))
            subprocess.run(["openssl", "dgst", "-sha384", "-verify", pub, "-signature", d / "sig", d / "text"], check=True, capture_output=True)

    def test_generated_is_current(self):
        path = ROOT / "snowsign" / "_spec.py"
        before = path.read_text()
        try:
            subprocess.run([sys.executable, ROOT / "scripts" / "generate"], check=True)
            self.assertEqual(before, path.read_text(), "snowsign/_spec.py is stale: run scripts/generate")
        finally:
            path.write_text(before)
        for c in json.loads((ROOT / "spec.json").read_text())["codes"]:
            self.assertEqual(Code(c["code"]).name.lower(), c["name"])


if __name__ == "__main__":
    unittest.main()
