#!/usr/bin/env python3
"""
End-to-End Live Networked Verification Suite for QuantumTrust Network v0.5.0:
- RFC 8555 ACME v2 (both RFC 9964 ML-DSA-65 AND standard NIST P-256 ES256 accounts)
- RFC 8555 §7.3.4 External Account Binding (EAB HS256 Web2 Sponsor zero-token billing)
- RFC 8555 §7.3.5 keyChange (ES256 -> ML-DSA-65 upgrade with irreversible pqLock)
- HTTP-01 multi-SAN AND RFC 8555 §8.4 DNS-01 wildcard (`*.dmsg.net`) via live UDP DNS server
- Certificate profiles: `tls-server` (90d pure serverAuth), `shortlived` (7d CQRP), `mtls` (Track B + SPIFFE URI SAN)
- RFC 5280 AIA (caIssuers) & CDP (CRL Distribution Points) parsed by OpenSSL 4.1+
- Live rolling SignedMtcTreeHead + MTC handshake bundle (`?format=cbor` RFC 8949 canonical CBOR)
- Dynamic RFC 9773 ARI suggested renewal window (shifts to immediate upon revocation!)
- Unified PoS-BFT Chain Ledger RPC (`/chain/status`, real Quota/QTN/Sponsor burns) & `/metrics`
- Negative security regression suite (unauth /pki/*, replay nonce, cross-account, SSRF port, CSR SAN/email injection, forged cert revoke)
- Cold restart persistence (`--data-dir` with `state.cbor`, `devnet_keys.cbor`, `wal/replica-*.wal`)
- Full `qtn-cli` smoke test (keygen, faucet, bond, transfer --cbor, iccsa register/get/revoke, vetkd encrypt/derive, verify cert/mtc)
"""
import base64
import datetime
import hashlib
import hmac
import http.server
import json
import os
import shutil
import socket
import socketserver
import struct
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request

from cryptography import x509
from cryptography.hazmat.backends.openssl.backend import backend
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, mldsa, utils as asym_utils
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from cryptography.x509.verification import PolicyBuilder, Store

ACME_PORT = 18880
HTTP01_PORT = 18881
DNS01_PORT = 18853
BASE_URL = f"http://127.0.0.1:{ACME_PORT}"
UA = "QuantumTrust-ACME-E2E/0.5.0"

SPONSOR_KID = "devnet-sponsor-1"
SPONSOR_SECRET = b"qtn-devnet-sponsor-hmac-secret-v4"
OPERATOR_TOKEN = "qtn-devnet-operator-token-v3"

HTTP_CHALLENGE_STORE = {}
DNS_TXT_STORE = {}
DNS_CAA_STORE = {}  # qname -> [(flags, tag, value)] (RFC 8659)


class ChallengeHttpHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        prefix = "/.well-known/acme-challenge/"
        if self.path.startswith(prefix):
            tok = self.path[len(prefix):]
            if tok in HTTP_CHALLENGE_STORE:
                body = HTTP_CHALLENGE_STORE[tok].encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
        self.send_response(404)
        self.end_headers()

    def log_message(self, fmt, *args):
        pass


class MockDnsServer(threading.Thread):
    """Minimal RFC 1035 UDP DNS server (TXT for DNS-01, CAA for RFC 8659) for the live E2E."""

    def __init__(self, port: int):
        super().__init__(daemon=True)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", port))
        self.sock.settimeout(0.2)
        self.running = True

    def stop(self):
        self.running = False
        self.sock.close()

    def run(self):
        while self.running:
            try:
                data, peer = self.sock.recvfrom(1024)
            except OSError:
                continue
            if len(data) < 12:
                continue
            txid = data[:2]
            pos = 12
            labels = []
            while pos < len(data) and data[pos] != 0:
                ln = data[pos]
                labels.append(data[pos + 1 : pos + 1 + ln].decode("ascii", errors="ignore"))
                pos += 1 + ln
            qname = ".".join(labels).lower()
            question = data[12 : pos + 5]
            qtype = struct.unpack(">H", data[pos + 1 : pos + 3])[0] if pos + 3 <= len(data) else 0
            rrs = []
            if qtype == 16:
                for txt in DNS_TXT_STORE.get(qname, []):
                    tb = txt.encode("utf-8")
                    rrs.append((16, bytes([len(tb)]) + tb))
            elif qtype == 257:
                for flags, tag, value in DNS_CAA_STORE.get(qname, []):
                    rrs.append((257, bytes([flags, len(tag)]) + tag.encode("ascii") + value.encode("ascii")))
            resp = bytearray()
            resp += txid
            resp += struct.pack(">HHHHH", 0x8180, 1, len(rrs), 0, 0)
            resp += question
            for rtype, rdata in rrs:
                resp += b"\xc0\x0c"  # pointer to offset 12
                resp += struct.pack(">HHIH", rtype, 1, 60, len(rdata))
                resp += rdata
            try:
                self.sock.sendto(bytes(resp), peer)
            except OSError:
                pass


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def extract_raw_mldsa65_pk(pk) -> bytes:
    spki = pk.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    assert len(spki) == 1974
    return spki[22:]


def make_pq_jwk(pk) -> dict:
    return {"kty": "AKP", "alg": "ML-DSA-65", "pub": b64u(extract_raw_mldsa65_pk(pk))}


def make_es256_jwk(pk) -> dict:
    nums = pk.public_numbers()
    return {
        "kty": "EC",
        "crv": "P-256",
        "x": b64u(nums.x.to_bytes(32, "big")),
        "y": b64u(nums.y.to_bytes(32, "big")),
    }


def jwk_thumbprint(jwk: dict) -> str:
    if jwk["kty"] == "EC":
        canon = f'{{"crv":"{jwk["crv"]}","kty":"EC","x":"{jwk["x"]}","y":"{jwk["y"]}"}}'
    else:
        canon = f'{{"alg":"{jwk["alg"]}","kty":"{jwk["kty"]}","pub":"{jwk["pub"]}"}}'
    return b64u(hashlib.sha256(canon.encode("ascii")).digest())


def sign_jws_pq(sk, url: str, nonce, payload_obj, jwk=None, kid=None) -> bytes:
    hdr = {"alg": "ML-DSA-65", "url": url}
    if nonce is not None:
        hdr["nonce"] = nonce
    if jwk is not None:
        hdr["jwk"] = jwk
    if kid is not None:
        hdr["kid"] = kid
    prot_b64 = b64u(json.dumps(hdr, separators=(",", ":")).encode("utf-8"))
    pay_b64 = "" if payload_obj is None else b64u(json.dumps(payload_obj, separators=(",", ":")).encode("utf-8"))
    sig = sk.sign(f"{prot_b64}.{pay_b64}".encode("ascii"))
    return json.dumps({"protected": prot_b64, "payload": pay_b64, "signature": b64u(sig)}).encode("utf-8")


def sign_jws_es256(sk, url: str, nonce, payload_obj, jwk=None, kid=None) -> bytes:
    hdr = {"alg": "ES256", "url": url}
    if nonce is not None:
        hdr["nonce"] = nonce
    if jwk is not None:
        hdr["jwk"] = jwk
    if kid is not None:
        hdr["kid"] = kid
    prot_b64 = b64u(json.dumps(hdr, separators=(",", ":")).encode("utf-8"))
    pay_b64 = "" if payload_obj is None else b64u(json.dumps(payload_obj, separators=(",", ":")).encode("utf-8"))
    der_sig = sk.sign(f"{prot_b64}.{pay_b64}".encode("ascii"), ec.ECDSA(hashes.SHA256()))
    r, s = asym_utils.decode_dss_signature(der_sig)
    raw_sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    return json.dumps({"protected": prot_b64, "payload": pay_b64, "signature": b64u(raw_sig)}).encode("utf-8")


def make_eab_hs256(account_jwk: dict, new_acct_url: str, kid: str, secret: bytes) -> dict:
    prot_b64 = b64u(json.dumps({"alg": "HS256", "kid": kid, "url": new_acct_url}, separators=(",", ":")).encode("utf-8"))
    pay_b64 = b64u(json.dumps(account_jwk, separators=(",", ":")).encode("utf-8"))
    mac = hmac.new(secret, f"{prot_b64}.{pay_b64}".encode("ascii"), hashlib.sha256).digest()
    return {"protected": prot_b64, "payload": pay_b64, "signature": b64u(mac)}


# Threshold-signed finalize / revoke calls run the in-process MPC (~7 s on a 10-core workstation);
# 2-vCPU hosted CI runners need several times longer.
HTTP_TIMEOUT_SECS = float(os.environ.get("QTN_E2E_HTTP_TIMEOUT_SECS", "180"))


def http_req(method: str, url: str, data=None, content_type=None, accept=None, extra_headers=None):
    headers = {"User-Agent": UA}
    if content_type:
        headers["Content-Type"] = content_type
    if accept:
        headers["Accept"] = accept
    if extra_headers:
        headers.update(extra_headers)
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT_SECS) as resp:
            return resp.status, dict(resp.headers), resp.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()


def get_header_ci(hdrs: dict, name: str):
    nl = name.lower()
    for k, v in hdrs.items():
        if k.lower() == nl:
            return v
    return None


def build_mldsa65_csr_der(sk, cn: str, dns_sans, emails=None, uris=None) -> bytes:
    builder = x509.CertificateSigningRequestBuilder().subject_name(
        x509.Name([
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Spoofed Unverified Corp"),
            x509.NameAttribute(NameOID.COMMON_NAME, cn),
        ])
    )
    gn = [x509.DNSName(d) for d in dns_sans]
    for em in (emails or []):
        gn.append(x509.RFC822Name(em))
    for u in (uris or []):
        gn.append(x509.UniformResourceIdentifier(u))
    builder = builder.add_extension(x509.SubjectAlternativeName(gn), critical=False)
    return builder.sign(sk, None).public_bytes(serialization.Encoding.DER)


def wait_for_server(base_url: str, proc=None, timeout_s: float | None = None):
    # Fresh genesis runs the full single-host threshold MPC (Root/ICA certificates, CRLs and
    # vetKD bootstrap) before the gateway binds. That takes ~20 s on a 10-core workstation and
    # several minutes on a 2-vCPU hosted CI runner, so the default budget is generous and the
    # loop fails fast (with the server's stderr) if the process exits early.
    if timeout_s is None:
        timeout_s = float(os.environ.get("QTN_E2E_READY_TIMEOUT_SECS", "420"))
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        if proc is not None and proc.poll() is not None:
            raise RuntimeError(
                f"qtn-core server exited with code {proc.returncode} before becoming ready:\n"
                + server_log_tail()
            )
        try:
            code, _, body = http_req("GET", f"{base_url}/acme/directory")
            if code == 200:
                return json.loads(body)
        except Exception:
            pass
        time.sleep(0.25)
    raise RuntimeError(
        f"qtn-core server did not become ready within {timeout_s:.0f}s:\n" + server_log_tail()
    )


REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TARGET_DIR = os.environ.get("CARGO_TARGET_DIR", os.path.join(REPO_ROOT, "target"))
_DEFAULT_PROFILE = os.environ.get("QTN_PROFILE")
if not _DEFAULT_PROFILE:
    _ci_core = os.path.join(TARGET_DIR, "ci", "qtn-core")
    _rel_core = os.path.join(TARGET_DIR, "release", "qtn-core")
    _DEFAULT_PROFILE = "ci" if (os.path.exists(_ci_core) and not os.path.exists(_rel_core)) else "release"
QTN_CORE_BIN = os.path.join(TARGET_DIR, _DEFAULT_PROFILE, "qtn-core")
QTN_CLI_BIN = os.path.join(TARGET_DIR, _DEFAULT_PROFILE, "qtn-cli")
CERTS_OUT_DIR = os.path.join(REPO_ROOT, "certs_out")


def run_cli(*args):
    proc = subprocess.run(
        [QTN_CLI_BIN, *args],
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert proc.returncode == 0, f"qtn-cli {' '.join(args)} failed:\nstdout={proc.stdout}\nstderr={proc.stderr}"
    return proc.stdout.strip()


def check_timelock_envelope(tmp, mpk, chain, key_id, unlock, plain, expected, sk, public_json, legacy):
    ct = os.path.join(tmp, "timelock.envelope")
    out = os.path.join(tmp, "timelock.output")
    common = ["--mpk", mpk, "--chain-id", chain]
    enc = json.loads(run_cli("vetkd", "timelock-encrypt", *common, "--master-key-id", key_id,
                             "--unlock-utc", str(unlock), "--in", plain, "--out", ct))
    assert enc["masterKeyId"] == key_id and enc["suite"] == 1
    with open(ct, "rb") as stream:
        raw = stream.read()
    assert raw.startswith(bytes.fromhex("a90118510201"))
    dec = json.loads(run_cli("vetkd", "timelock-decrypt", *common, "--in", ct, "--key", sk,
                             "--out", out, "--url", "http://127.0.0.1:1"))
    assert dec["masterKeyId"] == key_id
    with open(out, "rb") as stream:
        assert stream.read() == expected

    legacy_json = os.path.join(tmp, "timelock-legacy.json")
    run_cli("vetkd", "timelock-encrypt", *common, "--unlock-utc", str(unlock),
            "--in", plain, "--out", legacy_json)
    run_cli("vetkd", "timelock-decrypt", *common, "--in", legacy_json,
            "--key", sk, "--out", out)
    with open(out, "rb") as stream:
        assert stream.read() == expected

    rejected = os.path.join(tmp, "rejected.bin")
    for pin in ("00" * 32, "abc"):
        r = subprocess.run([QTN_CLI_BIN, "vetkd", "timelock-encrypt", *common,
                            "--unlock-utc", str(unlock), "--master-key-id", pin,
                            "--in", plain, "--out", rejected], capture_output=True, timeout=30)
        assert r.returncode != 0 and not os.path.exists(rejected)

    # The live gateway also permits an unqualified K0 read. Serve its actual
    # archived bytes on a strict path to catch a missing or wrong query.
    paths = []

    class Archive(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            paths.append(self.path)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(public_json)))
            self.end_headers()
            self.wfile.write(public_json)

        def log_message(self, fmt, *args):
            pass

    with http.server.HTTPServer(("127.0.0.1", 0), Archive) as archive:
        worker = threading.Thread(target=archive.serve_forever, daemon=True)
        worker.start()
        try:
            url = f"http://127.0.0.1:{archive.server_port}"
            run_cli("vetkd", "timelock-decrypt", *common, "--in", ct, "--out", out, "--url", url)
            assert paths == [f"/chain/timelock/utc/{unlock}?key_id={key_id}"], paths
            with open(out, "rb") as stream:
                assert stream.read() == expected
            malformed = os.path.join(tmp, "bad-suite.ct")
            with open(malformed, "wb") as stream:
                stream.write(raw[:5] + b"\x02" + raw[6:])
            for name, opts in [
                (ct, [*common, "--master-key-id", "00" * 32]),
                (ct, ["--mpk", mpk, "--chain-id", "foreign"]),
                (ct, [*common, "--unlock-utc", str(unlock + 1)]),
                (ct, []),
                (malformed, common),
                (legacy, [*common, "--envelope"]),
            ]:
                r = subprocess.run([QTN_CLI_BIN, "vetkd", "timelock-decrypt", *opts,
                                    "--url", url, "--in", name, "--out", rejected],
                                   capture_output=True, timeout=30)
                assert r.returncode != 0 and not os.path.exists(rejected), (name, opts)
            assert len(paths) == 1, paths
        finally:
            archive.shutdown()
            worker.join()


SERVER_LOG_PATH = None


def server_log_tail(max_bytes: int = 6000) -> str:
    if not SERVER_LOG_PATH or not os.path.exists(SERVER_LOG_PATH):
        return "(no server log)"
    with open(SERVER_LOG_PATH, "rb") as f:
        f.seek(0, os.SEEK_END)
        f.seek(max(0, f.tell() - max_bytes))
        return f.read().decode(errors="replace")


def start_node(data_dir: str):
    # Send stderr to a file instead of an undrained PIPE: a chatty server would otherwise block
    # once the 64 KiB pipe buffer fills, and the log is needed to diagnose startup failures.
    global SERVER_LOG_PATH
    SERVER_LOG_PATH = data_dir.rstrip(os.sep) + ".stderr.log"
    log = open(SERVER_LOG_PATH, "ab")
    try:
        return subprocess.Popen(
            [
                QTN_CORE_BIN,
                "--serve",
                "--dev-single-host-direct-sign",
                "--dev",
                "--bind", f"127.0.0.1:{ACME_PORT}",
                "--http01-port", str(HTTP01_PORT),
                "--dns-resolver", f"127.0.0.1:{DNS01_PORT}",
                "--data-dir", data_dir,
            ],
            stdout=subprocess.DEVNULL,
            stderr=log,
        )
    finally:
        log.close()


def main():
    print("==========================================================================================")
    print(" Live E2E Test v0.5.0: Unified 16B AccountId · ACME v2 (ML-DSA-65 + ES256 + DNS-01) · Chain RPC · qtn-cli")
    print(f" Client Crypto Engine: {backend.openssl_version_text()}")
    print("==========================================================================================\n")

    socketserver.TCPServer.allow_reuse_address = True
    httpd = socketserver.TCPServer(("127.0.0.1", HTTP01_PORT), ChallengeHttpHandler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    dnsd = MockDnsServer(DNS01_PORT)
    dnsd.start()

    data_dir = tempfile.mkdtemp(prefix="qtn-e2e-v4-")
    cli_tmp = tempfile.mkdtemp(prefix="qtn-cli-v4-")
    server_proc = start_node(data_dir)
    try:
        directory = wait_for_server(BASE_URL, server_proc)
        assert "0.5.0" in directory["meta"]["version"]
        assert "keyChange" in directory and "renewalInfo" in directory
        assert set(directory["meta"]["supportedAccountJwsAlgs"]) == {"ML-DSA-65", "ES256"}
        assert set(directory["meta"]["supportedChallenges"]) == {"http-01", "dns-01"}
        assert "randomnessLatest" in directory["meta"] and "timelockUtcPrefix" in directory["meta"]
        assert "timestampAuthority" in directory["meta"]
        print(f"[1. ACME Directory + Profiles]   version={directory['meta']['version']} | algs=ML-DSA-65,ES256 | dns-01=ON")

        # 1b. IETF PLANTS Dual-Track MTC Tree Head, CA Trust Anchor & Mirror Cosigner Metadata
        code, _, th_body = http_req("GET", f"{BASE_URL}/pki/mtc/tree-head")
        assert code == 200
        th_json = json.loads(th_body)
        assert len(th_json["mirrorCosigners"]) == 2
        assert th_json["trackA"]["logNumber"] == 1 and th_json["trackB"]["logNumber"] == 0x8001
        assert "0 0" in run_cli("mtc", "landmarks", "--track", "track-b", "--url", BASE_URL)
        init_win = th_json["mtcWindowId"]
        ca_c, _, ca_b = http_req("GET", f"{BASE_URL}/pki/mtc/track-a/ca.pem")
        assert ca_c == 200 and b"BEGIN CERTIFICATE" in ca_b
        cs_c, _, cs_b = http_req("GET", f"{BASE_URL}/pki/mtc/track-a/cosigners.json")
        assert cs_c == 200 and len(json.loads(cs_b)["mirrorCosigners"]) == 2
        print(f"[1b. PLANTS MTC Dual-Track OK]   window=#{init_win} | trackA=log#1 | trackB=log#32769 | mirrors=2")

        # 2. Cluster health & WAL check
        _, _, st_body = http_req("GET", f"{BASE_URL}/pki/status")
        st_json = json.loads(st_body)
        assert st_json["onlineP2pNodes"] == 13 and st_json["p2pRpcAuthEnforced"] is True
        assert st_json["persistentStorageEnabled"] is True and st_json["autoReplenishEnabled"] is True
        assert all(n["persistent_tombstone_wal"] for n in st_json["nodes"])
        print(f"[2. P2P Cluster + WAL Health]    13/13 CBOR/COSE Daemons Online | WAL=True | Bundles={st_json['availablePreSigBundles']}")

        # 2b. Unauth /pki/* defenses
        u1, _, _ = http_req("POST", f"{BASE_URL}/pki/vetkd/derive", b"{}", "application/json")
        u2, _, _ = http_req("POST", f"{BASE_URL}/pki/iccsa/register", b"{}", "application/json")
        assert u1 in (400, 403) and u2 in (400, 403)
        print("[2b. Unauth Endpoint Defense]    /pki/vetkd/derive & /pki/iccsa/register require JWS (OK)")

        # 3. Create PQ ACME account + Attacker account
        _, nh, _ = http_req("HEAD", directory["newNonce"])
        nonce = get_header_ci(nh, "Replay-Nonce")
        acct_sk = mldsa.MLDSA65PrivateKey.generate()
        acct_jwk = make_pq_jwk(acct_sk.public_key())
        code, hdrs, body = http_req(
            "POST", directory["newAccount"],
            sign_jws_pq(acct_sk, directory["newAccount"], nonce, {"termsOfServiceAgreed": True, "contact": ["mailto:ops@dmsg.net"]}, jwk=acct_jwk),
            "application/jose+json",
        )
        assert code == 201, body
        acct_kid = get_header_ci(hdrs, "Location")
        old_nonce = nonce
        nonce = get_header_ci(hdrs, "Replay-Nonce")

        att_sk = mldsa.MLDSA65PrivateKey.generate()
        att_jwk = make_pq_jwk(att_sk.public_key())
        code, hdrs, _ = http_req(
            "POST", directory["newAccount"],
            sign_jws_pq(att_sk, directory["newAccount"], nonce, {"termsOfServiceAgreed": True}, jwk=att_jwk),
            "application/jose+json",
        )
        assert code == 201
        att_kid = get_header_ci(hdrs, "Location")
        nonce = get_header_ci(hdrs, "Replay-Nonce")
        print(f"[3. PQ ACME Accounts Created]    kid={acct_kid}")

        # 4. Anti-Replay Nonce
        rep_code, rep_hdrs, rep_body = http_req(
            "POST", directory["newOrder"],
            sign_jws_pq(acct_sk, directory["newOrder"], old_nonce, {"identifiers": [{"type": "dns", "value": "mail.dmsg.net"}]}, kid=acct_kid),
            "application/jose+json",
        )
        assert rep_code == 400 and json.loads(rep_body)["type"] == "urn:ietf:params:acme:error:badNonce"
        nonce = get_header_ci(rep_hdrs, "Replay-Nonce")
        print("[4. Anti-Replay Nonce Defense]   Replayed nonce blocked -> 400 badNonce")

        # 5. Multi-SAN HTTP-01 order + cross-account guard + SSRF guard
        domains = ["mail.dmsg.net", "smtp.dmsg.net"]
        code, hdrs, body = http_req(
            "POST", directory["newOrder"],
            sign_jws_pq(acct_sk, directory["newOrder"], nonce, {"identifiers": [{"type": "dns", "value": d} for d in domains]}, kid=acct_kid),
            "application/jose+json",
        )
        assert code == 201, body
        order_url = get_header_ci(hdrs, "Location")
        nonce = get_header_ci(hdrs, "Replay-Nonce")
        order_obj = json.loads(body)

        x_code, x_hdrs, _ = http_req("POST", order_url, sign_jws_pq(att_sk, order_url, nonce, None, kid=att_kid), "application/jose+json")
        assert x_code == 403
        nonce = get_header_ci(x_hdrs, "Replay-Nonce")
        print("[5. Cross-Account Order Guard]   Attacker read blocked -> 403 unauthorized")

        acct_tp = jwk_thumbprint(acct_jwk)
        for idx, az_url in enumerate(order_obj["authorizations"]):
            code, hdrs, body = http_req("POST", az_url, sign_jws_pq(acct_sk, az_url, nonce, None, kid=acct_kid), "application/jose+json")
            assert code == 200
            nonce = get_header_ci(hdrs, "Replay-Nonce")
            az = json.loads(body)
            dom = az["identifier"]["value"]
            chall = next(c for c in az["challenges"] if c["type"] == "http-01")
            HTTP_CHALLENGE_STORE[chall["token"]] = f"{chall['token']}.{acct_tp}"
            if idx == 0:
                sc, sh, _ = http_req("POST", chall["url"], sign_jws_pq(acct_sk, chall["url"], nonce, {"http01Port": 22}, kid=acct_kid), "application/jose+json")
                assert sc == 403
                nonce = get_header_ci(sh, "Replay-Nonce")
                print("[6a. SSRF Port Guard]            Arbitrary http01Port=22 blocked -> 403")
            code, hdrs, body = http_req("POST", chall["url"], sign_jws_pq(acct_sk, chall["url"], nonce, {"http01Port": HTTP01_PORT}, kid=acct_kid), "application/jose+json")
            assert code == 200, body
            nonce = get_header_ci(hdrs, "Replay-Nonce")
            print(f"[6b. 13-Node HTTP-01 OK]         domain={dom:<14} | verified by {json.loads(body)['qtnDacmeVerifiedNodes']}/13 nodes")

        # 6c. RFC 8659 CAA: a domain whose CAA RRset only authorizes another CA is refused.
        DNS_CAA_STORE["blocked.dmsg.net"] = [(0, "issue", "other-ca.example")]
        code, hdrs, body = http_req(
            "POST", directory["newOrder"],
            sign_jws_pq(acct_sk, directory["newOrder"], nonce, {"identifiers": [{"type": "dns", "value": "blocked.dmsg.net"}]}, kid=acct_kid),
            "application/jose+json",
        )
        assert code == 201, body
        nonce = get_header_ci(hdrs, "Replay-Nonce")
        caa_ord = json.loads(body)
        code, hdrs, body = http_req("POST", caa_ord["authorizations"][0], sign_jws_pq(acct_sk, caa_ord["authorizations"][0], nonce, None, kid=acct_kid), "application/jose+json")
        assert code == 200
        nonce = get_header_ci(hdrs, "Replay-Nonce")
        cch = next(c for c in json.loads(body)["challenges"] if c["type"] == "http-01")
        HTTP_CHALLENGE_STORE[cch["token"]] = f"{cch['token']}.{acct_tp}"
        code, hdrs, body = http_req("POST", cch["url"], sign_jws_pq(acct_sk, cch["url"], nonce, {"http01Port": HTTP01_PORT}, kid=acct_kid), "application/jose+json")
        assert code == 403 and json.loads(body)["type"] == "urn:ietf:params:acme:error:caa", body
        nonce = get_header_ci(hdrs, "Replay-Nonce")
        print('[6c. RFC 8659 CAA Guard]         blocked.dmsg.net (issue "other-ca.example") -> 403 caa')

        # 7. Negative CSR SAN & Email injection guards
        rogue_sk = mldsa.MLDSA65PrivateKey.generate()
        for label, bad_csr in [
            ("DNS SAN", build_mldsa65_csr_der(rogue_sk, "mail.dmsg.net", ["mail.dmsg.net", "evil.org"])),
            ("Email SAN", build_mldsa65_csr_der(rogue_sk, "mail.dmsg.net", domains, emails=["ceo@google.com"])),
            ("URI SAN", build_mldsa65_csr_der(rogue_sk, "mail.dmsg.net", domains, uris=["spiffe://evil/x"])),
        ]:
            bc, bh, bb = http_req("POST", order_obj["finalize"], sign_jws_pq(acct_sk, order_obj["finalize"], nonce, {"csr": b64u(bad_csr)}, kid=acct_kid), "application/jose+json")
            assert bc == 403 and json.loads(bb)["type"] == "urn:ietf:params:acme:error:badCSR"
            nonce = get_header_ci(bh, "Replay-Nonce")
            print(f"[7. Rogue CSR {label:<9} Guard]  Blocked -> 403 badCSR")

        # 8. Finalize PQ multi-SAN order (verifies real chain billing + rolling MTC window!)
        tls_sk = mldsa.MLDSA65PrivateKey.generate()
        tls_csr = build_mldsa65_csr_der(tls_sk, "mail.dmsg.net", domains)
        t0 = time.perf_counter()
        code, hdrs, body = http_req("POST", order_obj["finalize"], sign_jws_pq(acct_sk, order_obj["finalize"], nonce, {"csr": b64u(tls_csr)}, kid=acct_kid), "application/jose+json")
        fin_ms = (time.perf_counter() - t0) * 1000.0
        assert code == 200, body
        nonce = get_header_ci(hdrs, "Replay-Nonce")
        fin_json = json.loads(body)
        cert_url = fin_json["certificate"]
        ari_id = fin_json["qtnAriCertId"]
        serial_hex = fin_json["qtnSerialHex"]
        assert fin_json["qtnMtcWindowId"] >= init_win
        assert fin_json["qtnFeeReceipt"]["gas_consumed"] == 120
        assert fin_json["qtnFeeReceipt"]["gas_minted"] == 0
        assert fin_json["qtnFeeReceipt"]["total_burned_uqtn"] == 0
        print(f"[8. PQ HTTP-01 Finalize OK]      {fin_ms:.1f} ms | gas=120 | rate={fin_json['qtnFeeReceipt']['gas_mint_rate_uqtn']} uQTN/Gas | MTC win=#{fin_json['qtnMtcWindowId']}")

        # 9. Verify 3-cert chain against REAL UTC clock + AIA + CDP + pure serverAuth
        code, hdrs, pem_chain = http_req("POST", cert_url, sign_jws_pq(acct_sk, cert_url, nonce, None, kid=acct_kid), "application/jose+json")
        assert code == 200
        nonce = get_header_ci(hdrs, "Replay-Nonce")
        os.makedirs(CERTS_OUT_DIR, exist_ok=True)
        open(os.path.join(CERTS_OUT_DIR, "acme_issued_fullchain.pem"), "wb").write(pem_chain)
        leaf_cert, ica_cert, root_cert = x509.load_pem_x509_certificates(pem_chain)
        assert list(leaf_cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value) == [ExtendedKeyUsageOID.SERVER_AUTH]
        assert leaf_cert.subject.get_attributes_for_oid(NameOID.ORGANIZATION_NAME) == []
        cdp = leaf_cert.extensions.get_extension_for_class(x509.CRLDistributionPoints).value
        aia = leaf_cert.extensions.get_extension_for_class(x509.AuthorityInformationAccess).value
        assert any("/pki/crl.pem" in gn.value for dp in cdp for gn in dp.full_name)
        assert any("/pki/ica.pem" in ad.access_location.value for ad in aia)
        now_utc = datetime.datetime.now(datetime.timezone.utc)
        for d in domains:
            v = PolicyBuilder().store(Store([root_cert])).time(now_utc).build_server_verifier(x509.DNSName(d))
            assert len(v.verify(leaf_cert, [ica_cert])) == 3
        print(f"[9. OpenSSL 4.1+ Live Chain OK]  Dynamic UTC valid | pure serverAuth | AIA+CDP | {leaf_cert.serial_number.bit_length()}-bit serial")

        # 9b. Check dynamic RFC 9773 ARI BEFORE revocation
        ac, ah, ab = http_req("GET", f"{BASE_URL}/acme/renewal-info/{ari_id}")
        assert ac == 200 and get_header_ci(ah, "Retry-After") == "21600"
        ari_before = json.loads(ab)
        assert ari_before["qtnRevoked"] is False
        print(f"[9b. Dynamic RFC 9773 ARI OK]    Active window={ari_before['suggestedWindow']['start']}..{ari_before['suggestedWindow']['end']}")

        # 10. Revocation security regressions + valid revocation + ARI shift!
        leaf_der = leaf_cert.public_bytes(serialization.Encoding.DER)
        rc1, rh1, _ = http_req("POST", directory["revokeCert"], sign_jws_pq(att_sk, directory["revokeCert"], nonce, {"certificate": b64u(leaf_der), "reason": 1}, kid=att_kid), "application/jose+json")
        assert rc1 == 403
        nonce = get_header_ci(rh1, "Replay-Nonce")
        forged_cert = (
            x509.CertificateBuilder().subject_name(leaf_cert.subject).issuer_name(ica_cert.subject)
            .public_key(att_sk.public_key()).serial_number(leaf_cert.serial_number)
            .not_valid_before(now_utc).not_valid_after(now_utc + datetime.timedelta(days=30))
            .sign(att_sk, None).public_bytes(serialization.Encoding.DER)
        )
        rc2, rh2, _ = http_req("POST", directory["revokeCert"], sign_jws_pq(att_sk, directory["revokeCert"], nonce, {"certificate": b64u(forged_cert), "reason": 1}, jwk=att_jwk), "application/jose+json")
        assert rc2 == 403
        nonce = get_header_ci(rh2, "Replay-Nonce")
        # CA/B BR §7.2.2: certificateHold (6) is never a valid subscriber reason.
        rc_hold, rh_hold, rb_hold = http_req("POST", directory["revokeCert"], sign_jws_pq(tls_sk, directory["revokeCert"], nonce, {"certificate": b64u(leaf_der), "reason": 6}, jwk=make_pq_jwk(tls_sk.public_key())), "application/jose+json")
        assert rc_hold == 400 and b"badRevocationReason" in rb_hold, (rc_hold, rb_hold)
        nonce = get_header_ci(rh_hold, "Replay-Nonce")
        rc3, rh3, _ = http_req("POST", directory["revokeCert"], sign_jws_pq(tls_sk, directory["revokeCert"], nonce, {"certificate": b64u(leaf_der), "reason": 4}, jwk=make_pq_jwk(tls_sk.public_key())), "application/jose+json")
        assert rc3 == 200
        nonce = get_header_ci(rh3, "Replay-Nonce")
        _, _, crl_pem = http_req("GET", f"{BASE_URL}/pki/crl.pem")
        open(os.path.join(CERTS_OUT_DIR, "acme_live.crl.pem"), "wb").write(crl_pem)
        crl = x509.load_pem_x509_crl(crl_pem)
        assert crl.is_signature_valid(ica_cert.public_key())
        assert crl.get_revoked_certificate_by_serial_number(leaf_cert.serial_number) is not None
        assert crl.next_update_utc > datetime.datetime.now(datetime.timezone.utc)
        # The ICA's own CDP points at the ROOT-signed CRL (so the intermediate can be revoked).
        ica_cdp = ica_cert.extensions.get_extension_for_class(x509.CRLDistributionPoints).value
        assert any(gn.value.endswith("/root-crl.pem") for dp in ica_cdp for gn in dp.full_name)
        _, _, root_crl_pem = http_req("GET", f"{BASE_URL}/pki/root-crl.pem")
        open(os.path.join(CERTS_OUT_DIR, "root.crl.pem"), "wb").write(root_crl_pem)
        root_crl = x509.load_pem_x509_crl(root_crl_pem)
        assert root_crl.is_signature_valid(root_cert.public_key()) and root_crl.issuer == root_cert.subject
        assert root_crl.get_revoked_certificate_by_serial_number(ica_cert.serial_number) is None
        crl_num = crl.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number
        root_crl_num = root_crl.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number
        assert crl_num != root_crl_num and min(crl_num, root_crl_num) > 1_700_000_000
        _, _, ab_after = http_req("GET", f"{BASE_URL}/acme/renewal-info/{ari_id}")
        ari_after = json.loads(ab_after)
        assert ari_after["qtnRevoked"] is True and ari_after["suggestedWindow"]["start"] < ari_before["suggestedWindow"]["start"]
        print("[10. Revoke + ARI Immediate OK]  Guards=403 | CRL=VALID | ARI shifted to immediate renewal")

        # 11. Standard ES256 (NIST P-256) ACME Account + EAB HS256 Sponsor + DNS-01 Wildcard `*.dmsg.net`!
        es_sk = ec.generate_private_key(ec.SECP256R1())
        es_jwk = make_es256_jwk(es_sk.public_key())
        eab = make_eab_hs256(es_jwk, directory["newAccount"], SPONSOR_KID, SPONSOR_SECRET)
        code, hdrs, body = http_req(
            "POST", directory["newAccount"],
            sign_jws_es256(es_sk, directory["newAccount"], nonce, {"termsOfServiceAgreed": True, "externalAccountBinding": eab}, jwk=es_jwk),
            "application/jose+json",
        )
        assert code == 201, body
        es_kid = get_header_ci(hdrs, "Location")
        nonce = get_header_ci(hdrs, "Replay-Nonce")
        assert json.loads(body)["sponsorId"] == SPONSOR_KID

        # Wildcard DNS-01 + shortlived 7-day profile!
        code, hdrs, body = http_req(
            "POST", directory["newOrder"],
            sign_jws_es256(es_sk, directory["newOrder"], nonce, {"profile": "shortlived", "identifiers": [{"type": "dns", "value": "*.dmsg.net"}]}, kid=es_kid),
            "application/jose+json",
        )
        assert code == 201, body
        nonce = get_header_ci(hdrs, "Replay-Nonce")
        wc_ord = json.loads(body)
        az_url = wc_ord["authorizations"][0]
        code, hdrs, body = http_req("POST", az_url, sign_jws_es256(es_sk, az_url, nonce, None, kid=es_kid), "application/jose+json")
        assert code == 200
        nonce = get_header_ci(hdrs, "Replay-Nonce")
        az = json.loads(body)
        assert az["wildcard"] is True and len(az["challenges"]) == 1 and az["challenges"][0]["type"] == "dns-01"
        dchall = az["challenges"][0]
        ka = f"{dchall['token']}.{jwk_thumbprint(es_jwk)}"
        DNS_TXT_STORE["_acme-challenge.dmsg.net"] = [b64u(hashlib.sha256(ka.encode("ascii")).digest())]
        code, hdrs, body = http_req("POST", dchall["url"], sign_jws_es256(es_sk, dchall["url"], nonce, {}, kid=es_kid), "application/jose+json")
        assert code == 200, body
        nonce = get_header_ci(hdrs, "Replay-Nonce")

        wc_sk = mldsa.MLDSA65PrivateKey.generate()
        wc_csr = build_mldsa65_csr_der(wc_sk, "*.dmsg.net", ["*.dmsg.net"])
        code, hdrs, body = http_req("POST", wc_ord["finalize"], sign_jws_es256(es_sk, wc_ord["finalize"], nonce, {"csr": b64u(wc_csr)}, kid=es_kid), "application/jose+json")
        assert code == 200, body
        nonce = get_header_ci(hdrs, "Replay-Nonce")
        wc_fin = json.loads(body)
        assert wc_fin["qtnFeeReceipt"]["sponsored"] is True and wc_fin["qtnFeeReceipt"]["sponsor_id"] == SPONSOR_KID
        assert wc_fin["qtnFeeReceipt"]["gas_consumed"] == 80 and wc_fin["qtnFeeReceipt"]["gas_minted"] == 80
        assert wc_fin["qtnFeeReceipt"]["total_burned_uqtn"] > 0
        wc_serial_hex = wc_fin["qtnSerialHex"]
        code, hdrs, wc_pem = http_req("POST", wc_fin["certificate"], sign_jws_es256(es_sk, wc_fin["certificate"], nonce, None, kid=es_kid), "application/jose+json")
        assert code == 200
        nonce = get_header_ci(hdrs, "Replay-Nonce")
        wc_leaf = x509.load_pem_x509_certificates(wc_pem)[0]
        # CA/B BR §1.6.1 inclusive validity: notAfter - notBefore + 1 s == 604,800 s (short-lived).
        assert (wc_leaf.not_valid_after_utc - wc_leaf.not_valid_before_utc).total_seconds() + 1 == 7 * 86_400
        print(f"[11. ES256 + EAB + DNS-01 *. OK] Wildcard *.dmsg.net | 7d shortlived | Sponsor minted {wc_fin['qtnFeeReceipt']['gas_minted']} Gas (burned {wc_fin['qtnFeeReceipt']['total_burned_uqtn']/1e6:.2f} QTN)")

        # 12. RFC 8555 §7.3.5 keyChange: upgrade ES256 -> ML-DSA-65 with irreversible pqLock=True!
        new_pq_sk = mldsa.MLDSA65PrivateKey.generate()
        new_pq_jwk = make_pq_jwk(new_pq_sk.public_key())
        inner_jws = json.loads(sign_jws_pq(
            new_pq_sk, directory["keyChange"], None,
            {"account": es_kid, "oldKey": es_jwk, "pqLock": True}, jwk=new_pq_jwk
        ))
        kc_code, kc_hdrs, kc_body = http_req(
            "POST", directory["keyChange"],
            sign_jws_es256(es_sk, directory["keyChange"], nonce, inner_jws, kid=es_kid),
            "application/jose+json",
        )
        assert kc_code == 200, kc_body
        nonce = get_header_ci(kc_hdrs, "Replay-Nonce")
        kc_json = json.loads(kc_body)
        assert kc_json["pqLock"] is True and kc_json["jwkAlg"] == "ML-DSA-65"
        es_acct_id = es_kid.rsplit("/", 1)[1]
        assert len(es_acct_id) == 22 and not es_acct_id.startswith("acct-") and kc_json["accountId"] == es_acct_id
        # Decision 2: default keyChange preserves old credential on chain (blocked by pqLock + activeCredId switch)
        c_code, _, c_body = http_req("GET", f"{BASE_URL}/chain/account/{es_acct_id}")
        assert c_code == 200 and len(json.loads(c_body)["credentials"]) == 2
        # Old ES256 key MUST now be rejected!
        old_c, old_h, _ = http_req("POST", es_kid, sign_jws_es256(es_sk, es_kid, nonce, None, kid=es_kid), "application/jose+json")
        assert old_c == 403
        nonce = get_header_ci(old_h, "Replay-Nonce")
        # Decision 2 opt-in: rotate again with `revokeOldChainKey: true` and verify previous active cred removed!
        new_pq_sk2 = mldsa.MLDSA65PrivateKey.generate()
        new_pq_jwk2 = make_pq_jwk(new_pq_sk2.public_key())
        inner_jws2 = json.loads(sign_jws_pq(
            new_pq_sk2, directory["keyChange"], None,
            {"account": es_kid, "oldKey": new_pq_jwk, "revokeOldChainKey": True}, jwk=new_pq_jwk2
        ))
        kc2_code, kc2_hdrs, kc2_body = http_req(
            "POST", directory["keyChange"],
            sign_jws_pq(new_pq_sk, directory["keyChange"], nonce, inner_jws2, kid=es_kid),
            "application/jose+json",
        )
        assert kc2_code == 200, kc2_body
        nonce = get_header_ci(kc2_hdrs, "Replay-Nonce")
        c2_code, _, c2_body = http_req("GET", f"{BASE_URL}/chain/account/{es_acct_id}")
        assert c2_code == 200 and len(json.loads(c2_body)["credentials"]) == 2  # old pq replaced, not grown to 3
        new_pq_sk, new_pq_jwk = new_pq_sk2, new_pq_jwk2
        print(f"[12. ACME keyChange + pqLock OK] Unified ID={es_acct_id} | ES256->ML-DSA-65 | revokeOldChainKey verified")

        # 13. Track B `mtls` profile with SPIFFE URI SAN! The URI host must be a DNS identifier
        #     validated in the SAME order (no unvalidated third-party identities).
        foreign = "spiffe://quantumtrust.network/agent/gateway-1"
        code, hdrs, body = http_req(
            "POST", directory["newOrder"],
            sign_jws_pq(new_pq_sk, directory["newOrder"], nonce, {
                "profile": "mtls",
                "identifiers": [{"type": "dns", "value": "gw-1.dmsg.net"}, {"type": "uri", "value": foreign}],
            }, kid=es_kid),
            "application/jose+json",
        )
        assert code == 400 and "IDENTITY_DNS_PROOF_REQUIRED" in body.decode(), body
        nonce = get_header_ci(hdrs, "Replay-Nonce")
        spiffe = "spiffe://gw-1.dmsg.net/agent/gateway-1"
        code, hdrs, body = http_req(
            "POST", directory["newOrder"],
            sign_jws_pq(new_pq_sk, directory["newOrder"], nonce, {
                "profile": "mtls",
                "identifiers": [{"type": "dns", "value": "gw-1.dmsg.net"}, {"type": "uri", "value": spiffe}],
            }, kid=es_kid),
            "application/jose+json",
        )
        assert code == 201, body
        nonce = get_header_ci(hdrs, "Replay-Nonce")
        mtls_ord = json.loads(body)
        code, hdrs, body = http_req("POST", mtls_ord["authorizations"][0], sign_jws_pq(new_pq_sk, mtls_ord["authorizations"][0], nonce, None, kid=es_kid), "application/jose+json")
        nonce = get_header_ci(hdrs, "Replay-Nonce")
        mch = next(c for c in json.loads(body)["challenges"] if c["type"] == "http-01")
        HTTP_CHALLENGE_STORE[mch["token"]] = f"{mch['token']}.{jwk_thumbprint(new_pq_jwk)}"
        code, hdrs, _ = http_req("POST", mch["url"], sign_jws_pq(new_pq_sk, mch["url"], nonce, {}, kid=es_kid), "application/jose+json")
        assert code == 200
        nonce = get_header_ci(hdrs, "Replay-Nonce")
        mtls_sk = mldsa.MLDSA65PrivateKey.generate()
        mtls_csr = build_mldsa65_csr_der(mtls_sk, "gw-1.dmsg.net", ["gw-1.dmsg.net"], uris=[spiffe])
        code, hdrs, body = http_req("POST", mtls_ord["finalize"], sign_jws_pq(new_pq_sk, mtls_ord["finalize"], nonce, {"csr": b64u(mtls_csr)}, kid=es_kid), "application/jose+json")
        assert code == 200, body
        nonce = get_header_ci(hdrs, "Replay-Nonce")
        code, hdrs, mtls_pem = http_req("POST", json.loads(body)["certificate"], sign_jws_pq(new_pq_sk, json.loads(body)["certificate"], nonce, None, kid=es_kid), "application/jose+json")
        assert code == 200
        nonce = get_header_ci(hdrs, "Replay-Nonce")
        mtls_leaf = x509.load_pem_x509_certificates(mtls_pem)[0]
        assert set(mtls_leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value) == {
            ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH
        }
        uris_out = mtls_leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.UniformResourceIdentifier)
        assert uris_out == [spiffe]
        print(f"[13. Track B mTLS + SPIFFE OK]   Dual EKU (serverAuth+clientAuth) | URI={spiffe}")

        # 13b. IETF PLANTS (`draft-09`) ACME `profile: "mtc"` -> Standalone MTC + `202 -> 200` 0-Signature Landmark-Relative MTC + C2SP Tiles!
        def issue_mtc(hostname):
            nonlocal nonce
            code, hdrs, body = http_req(
                "POST", directory["newOrder"],
                sign_jws_pq(new_pq_sk, directory["newOrder"], nonce, {
                    "profile": "mtc",
                    "identifiers": [{"type": "dns", "value": hostname}],
                }, kid=es_kid),
                "application/jose+json",
            )
            assert code == 201, body
            nonce = get_header_ci(hdrs, "Replay-Nonce")
            mtc_ord = json.loads(body)
            code, hdrs, body = http_req("POST", mtc_ord["authorizations"][0], sign_jws_pq(new_pq_sk, mtc_ord["authorizations"][0], nonce, None, kid=es_kid), "application/jose+json")
            nonce = get_header_ci(hdrs, "Replay-Nonce")
            mtc_ch = next(c for c in json.loads(body)["challenges"] if c["type"] == "http-01")
            HTTP_CHALLENGE_STORE[mtc_ch["token"]] = f"{mtc_ch['token']}.{jwk_thumbprint(new_pq_jwk)}"
            code, hdrs, _ = http_req("POST", mtc_ch["url"], sign_jws_pq(new_pq_sk, mtc_ch["url"], nonce, {}, kid=es_kid), "application/jose+json")
            assert code == 200
            nonce = get_header_ci(hdrs, "Replay-Nonce")
            mtc_leaf_sk = mldsa.MLDSA65PrivateKey.generate()
            mtc_csr = build_mldsa65_csr_der(mtc_leaf_sk, hostname, [hostname])
            code, hdrs, body = http_req("POST", mtc_ord["finalize"], sign_jws_pq(new_pq_sk, mtc_ord["finalize"], nonce, {"csr": b64u(mtc_csr)}, kid=es_kid), "application/jose+json")
            assert code == 200, body
            nonce = get_header_ci(hdrs, "Replay-Nonce")
            mtc_fin = json.loads(body)
            assert mtc_fin["qtnMtcWindowId"] > init_win
            code, hdrs, mtc_st_pem = http_req("POST", mtc_fin["certificate"], sign_jws_pq(new_pq_sk, mtc_fin["certificate"], nonce, None, kid=es_kid), "application/jose+json")
            assert code == 200 and b"BEGIN CERTIFICATE" in mtc_st_pem
            nonce = get_header_ci(hdrs, "Replay-Nonce")
            link_hdr = get_header_ci(hdrs, "Link")
            assert 'rel="acme-optional-alternate"' in link_hdr, link_hdr
            lm_url = link_hdr.split("<", 1)[1].split(">", 1)[0]
            lm_code1, lm_hdrs1, _ = http_req("GET", lm_url)
            assert lm_code1 == 202 and get_header_ci(lm_hdrs1, "Retry-After"), lm_code1
            return mtc_fin, mtc_st_pem, lm_url

        mtc_fin, mtc_st_pem, lm_url = issue_mtc("mtc.dmsg.net")
        c_code, c_hdrs, c_body = http_req("GET", f"{BASE_URL}/pki/mtc/tree-head?format=cbor")
        assert c_code == 200 and "application/cbor" in get_header_ci(c_hdrs, "Content-Type") and len(c_body) > 100
        cp_code, _, cp_body = http_req("GET", f"{BASE_URL}/mtc/track-a/1/checkpoint")
        tl_code, _, tl_body = http_req("GET", f"{BASE_URL}/mtc/track-a/1/tile/entries/000.p/1")
        assert cp_code == 200 and b"oid/1.3.6.1.4.1." in cp_body and tl_code == 200 and len(tl_body) > 64
        mtc_ca_pin_path = os.path.join(cli_tmp, "mtc_track_a_ca.pem")
        mtc_cosigners_pin_path = os.path.join(cli_tmp, "mtc_track_a_cosigners.json")
        open(mtc_ca_pin_path, "wb").write(ca_b)
        open(mtc_cosigners_pin_path, "wb").write(cs_b)
        mtc_standalone_path = os.path.join(cli_tmp, "mtc_standalone.pem")
        open(mtc_standalone_path, "wb").write(mtc_st_pem)
        # `M01`: Unpinned `qtn-cli verify mtc` without `--ca` & `--cosigners` MUST fail closed!
        unpinned = subprocess.run(
            [QTN_CLI_BIN, "verify", "mtc", "--url", BASE_URL, "--cert", mtc_standalone_path],
            capture_output=True, text=True,
        )
        assert unpinned.returncode != 0 and "MTC_UNPINNED_TRUST_ANCHORS" in (unpinned.stdout + unpinned.stderr)
        v_mtc_st = json.loads(
            run_cli(
                "verify", "mtc", "--url", BASE_URL,
                "--ca", mtc_ca_pin_path, "--cosigners", mtc_cosigners_pin_path,
                "--cert", mtc_standalone_path,
            )
        )
        assert v_mtc_st["status"] == "VALID" and v_mtc_st["authentication"]["mode"] == "StandaloneCosigned"
        assert v_mtc_st["trustPinned"] is True and v_mtc_st["revocationStatusVerified"] is True
        assert len(v_mtc_st["authentication"]["verifiedMirrorOrgs"]) == 2
        # `M09`: Standard RFC 9773 ARI `certID` extracted directly from X.509 DER AKI + minimal-DER serial!
        mtc_x509_obj = x509.load_pem_x509_certificate(mtc_st_pem)
        mtc_aki_bytes = mtc_x509_obj.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier).value.key_identifier
        mtc_serial_int = mtc_x509_obj.serial_number
        mtc_der_serial = mtc_serial_int.to_bytes((mtc_serial_int.bit_length() + 8) // 8, "big")
        std_ari_id = f"{b64u(mtc_aki_bytes)}.{b64u(mtc_der_serial)}"
        assert mtc_fin["qtnAriCertId"] == std_ari_id, (mtc_fin["qtnAriCertId"], std_ari_id)
        ari_c, _, ari_b = http_req("GET", f"{BASE_URL}/acme/renewal-info/{std_ari_id}")
        assert ari_c == 200 and "suggestedWindow" in json.loads(ari_b), ari_b
        # `M06`: Unauthenticated `advance-landmark` MUST return 401; operator-token authenticated returns 200!
        unauth_adv, _, _ = http_req("POST", f"{BASE_URL}/pki/mtc/track-a/advance-landmark", b"{}", "application/json")
        assert unauth_adv == 401
        adv_code, _, adv_body = http_req(
            "POST", f"{BASE_URL}/pki/mtc/track-a/advance-landmark", b"{}", "application/json",
            extra_headers={"X-QTN-Operator-Token": OPERATOR_TOKEN},
        )
        assert adv_code == 200 and json.loads(adv_body)["landmarkAllocated"] is True
        lm_code2, _, mtc_lm_pem = http_req("GET", lm_url)
        assert lm_code2 == 200 and b"BEGIN CERTIFICATE" in mtc_lm_pem and len(mtc_lm_pem) < len(mtc_st_pem)
        mtc_landmark_path = os.path.join(cli_tmp, "mtc_landmark.pem")
        open(mtc_landmark_path, "wb").write(mtc_lm_pem)
        # Publish two more leaves together. The second Landmark has left
        # and right covers, and the first one now needs a consistency proof.
        other_landmarks = [issue_mtc(name + ".dmsg.net")[2] for name in ("mtc-left", "mtc-right")]
        code, _, published = http_req(
            "POST", f"{BASE_URL}/pki/mtc/track-a/advance-landmark", b"{}", "application/json",
            extra_headers={"X-QTN-Operator-Token": OPERATOR_TOKEN},
        )
        assert code == 200 and json.loads(published)["landmarkNumber"] == 2, published
        landmark_paths = [mtc_landmark_path]
        for index, url in enumerate(other_landmarks, 1):
            code, _, pem = http_req("GET", url)
            assert code == 200 and b"BEGIN CERTIFICATE" in pem
            local = os.path.join(cli_tmp, f"mtc_landmark_{index}.pem")
            with open(local, "wb") as dst:
                dst.write(pem)
            landmark_paths.append(local)
        print(f"[13b. PLANTS ACME MTC + Tiles OK] Standalone={len(mtc_st_pem)} B (CA+2 Mirrors) -> 202 -> Landmark 0-sig={len(mtc_lm_pem)} B | ARI=200 | C2SP tiles=200")

        # 14. End-to-end `qtn-cli` test (vanity keygen, faucet, PoP register-account, bond, transfer --cbor, system-pool block, split-brain check, iccsa, vetkd, verify)
        alice_k = os.path.join(cli_tmp, "alice.json")
        bob_k = os.path.join(cli_tmp, "bob.json")
        carol_k = os.path.join(cli_tmp, "carol.json")
        legacy_k = os.path.join(cli_tmp, "legacy.json")
        legacy_pq_k = os.path.join(cli_tmp, "legacy_pq.json")
        alice_info = json.loads(run_cli("keygen", "--alg", "mldsa65", "--prefix", "QT", "--out", alice_k))
        assert len(alice_info["accountId"]) == 22 and alice_info["accountId"].startswith("QT")
        # Zero-private-key outsourced vanity miner smoke test
        with open(alice_k) as f:
            alice_kf = json.load(f)
        van_out = json.loads(run_cli("vanity", "--alg", "mldsa65", "--pubkey", alice_kf["public_key_hex"], "--prefix", "AB"))
        assert van_out["mode"] == "zero-private-key" and van_out["accountId"].startswith("AB")

        bob_info = json.loads(run_cli("keygen", "--alg", "mldsa65", "--out", bob_k))
        carol_info = json.loads(run_cli("keygen", "--alg", "mldsa65", "--prefix", "CA", "--out", carol_k))
        run_cli("faucet", "--url", BASE_URL, "--key", alice_k, "--liquid", "50", "--bond", "20", "--pq-lock")
        run_cli("faucet", "--url", BASE_URL, "--key", bob_k, "--liquid", "1", "--bond", "10", "--pq-lock")
        # Pure BME zero-soft-lock Gas bootstrap: Alice has 0 Gas and burns QTN -> 200 Gas on-chain!
        burn_out = json.loads(run_cli("tx", "burn-gas", "--url", BASE_URL, "--key", alice_k, "--gas", "200", "--cbor"))
        assert burn_out["status"] == "finalized"
        # Decision 1: sponsored on-chain register-account with mandatory COSE_Sign1 PoP + vanity nonce over CBOR!
        reg_out = json.loads(run_cli("tx", "register-account", "--url", BASE_URL, "--key", alice_k, "--new-key", carol_k, "--bond", "5", "--liquid", "2", "--pq-lock", "--cbor"))
        assert reg_out["status"] == "finalized"
        # Third-party direct mint: Alice burns QTN directly into Carol's 1-hop minted_gas!
        topup_out = json.loads(run_cli("tx", "burn-gas", "--url", BASE_URL, "--key", alice_k, f"--to={carol_info['accountId']}", "--gas", "10", "--cbor"))
        assert topup_out["status"] == "finalized"
        carol_acct = json.loads(run_cli("account", "--url", BASE_URL, f"--id={carol_info['accountId']}"))
        assert carol_acct["accountId"] == carol_info["accountId"] and carol_acct["liquidUqtn"] == 2_000_000
        assert carol_acct["mintedGas"] == 10 and carol_acct["receivedGas"] == 0 and carol_acct["totalGas"] == 10
        # Voluntary 1-hop refund: Carol returns 9 Gas back to Alice (1 Gas tx fee; lands in alice.receivedGas)!
        refund_out = json.loads(run_cli("tx", "transfer-gas", "--url", BASE_URL, "--key", carol_k, f"--to={alice_info['accountId']}", "--gas", "9", "--cbor"))
        assert refund_out["status"] == "finalized"
        alice_after_refund = json.loads(run_cli("account", "--url", BASE_URL, f"--id={alice_info['accountId']}"))
        assert alice_after_refund["receivedGas"] == 9
        carol_after_refund = json.loads(run_cli("account", "--url", BASE_URL, f"--id={carol_info['accountId']}"))
        assert carol_after_refund["totalGas"] == 0

        # Decision 3 + Reserved ID guard: faucet & transfer to SIGNER_POOL (AAAAAAAAAAAAAAAAAAAAAQ) MUST fail!
        bad_f_code, _, _ = http_req("POST", f"{BASE_URL}/chain/faucet", json.dumps({"account_id": "AAAAAAAAAAAAAAAAAAAAAQ", "add_liquid_uqtn": 1}).encode(), "application/json")
        assert bad_f_code == 400
        bad_xfer = subprocess.run(
            [QTN_CLI_BIN, "tx", "transfer", "--url", BASE_URL, "--key", alice_k, "--to", "AAAAAAAAAAAAAAAAAAAAAQ", "--amount", "1", "--cbor"],
            capture_output=True, text=True,
        )
        assert bad_xfer.returncode != 0 and "ACCOUNT_ID_SYSTEM_RESERVED" in (bad_xfer.stdout + bad_xfer.stderr)

        run_cli("tx", "bond", "--url", BASE_URL, "--key", alice_k, "--amount", "10", "--cbor")
        # E-RoT mobile-ready validator reserve rate Passkey vote (`SetReserveGasRateVote`) + query!
        vote_out = json.loads(run_cli("tx", "set-reserve-rate", "--url", BASE_URL, "--key", alice_k, "--rate", "0.012", "--cbor"))
        assert vote_out["status"] == "finalized" and vote_out["encoding"] == "cbor"
        rv_out = json.loads(run_cli("reserve-votes", "--url", BASE_URL))
        assert rv_out["voteCount"] == 1 and rv_out["currentVoteMedianUqtn"] == 12_000
        tx_out = json.loads(run_cli("tx", "transfer", "--url", BASE_URL, "--key", alice_k, f"--to={bob_info['accountId']}", "--amount", "5", "--cbor"))
        assert tx_out["status"] == "finalized" and tx_out["encoding"] == "cbor"
        # Identity registry: DNS-authority URIs need a current ACME authorization for the host.
        squat = subprocess.run(
            [QTN_CLI_BIN, "iccsa", "register", "--url", BASE_URL, "--key", alice_k,
             "--uri", "spiffe://bank.example/payments", "--spki-hash", "11" * 32],
            capture_output=True, text=True,
        )
        assert squat.returncode != 0 and "IDENTITY_DNS_PROOF_REQUIRED" in (squat.stdout + squat.stderr)
        alice_uri = "urn:dmsg:alice:v1"
        run_cli("iccsa", "register", "--url", BASE_URL, "--key", alice_k, "--uri", alice_uri, "--spki-hash", "11" * 32)
        first_cred = json.loads(run_cli("iccsa", "get", "--url", BASE_URL, "--uri", alice_uri))
        assert first_cred["is_active"] is True
        # Rotation supersedes the previous record (new serial, old one revoked).
        run_cli("iccsa", "rotate", "--url", BASE_URL, "--key", alice_k, "--uri", alice_uri, "--spki-hash", "33" * 32)
        rotated = json.loads(run_cli("iccsa", "get", "--url", BASE_URL, "--uri", alice_uri))
        assert rotated["is_active"] is True and rotated["record_serial"] != first_cred["record_serial"]
        run_cli("iccsa", "revoke", "--url", BASE_URL, "--key", alice_k, "--uri", alice_uri)
        assert json.loads(run_cli("iccsa", "get", "--url", BASE_URL, "--uri", alice_uri))["is_active"] is False

        # Single source of truth (no split-brain): enabling pq_lock on-chain via `qtn-cli tx add-key --enable-pq-lock`
        # MUST immediately block ACME ES256 requests using the same unified AccountId!
        run_cli("keygen", "--alg", "es256", "--out", legacy_k)
        run_cli("keygen", "--alg", "mldsa65", "--out", legacy_pq_k)
        run_cli("faucet", "--url", BASE_URL, "--key", legacy_k, "--liquid", "10", "--bond", "10")
        run_cli("tx", "burn-gas", "--url", BASE_URL, "--key", legacy_k, "--gas", "50", "--cbor")
        run_cli("iccsa", "register", "--url", BASE_URL, "--key", legacy_k, "--uri", "urn:dmsg:legacy:v1", "--spki-hash", "22" * 32)
        run_cli("tx", "add-key", "--url", BASE_URL, "--key", legacy_k, "--new-key", legacy_pq_k, "--enable-pq-lock", "--cbor")
        blocked_acme = subprocess.run(
            [QTN_CLI_BIN, "iccsa", "revoke", "--url", BASE_URL, "--key", legacy_k, "--uri", "urn:dmsg:legacy:v1"],
            capture_output=True, text=True,
        )
        assert blocked_acme.returncode != 0 and "QUANTUM_RATCHET_REJECTED" in (blocked_acme.stdout + blocked_acme.stderr)

        invalid_ct_path = os.path.join(cli_tmp, "invalid.ct.json")
        bad_suffix = subprocess.run(
            [QTN_CLI_BIN, "vetkd", "encrypt", "--url", BASE_URL, "--key", alice_k,
             "--suffix", "bad suffix", "--message", "unused", "--out", invalid_ct_path],
            capture_output=True, text=True,
        )
        assert bad_suffix.returncode != 0 and "INVALID_VETKD_IDENTITY" in bad_suffix.stderr
        assert not os.path.exists(invalid_ct_path)
        ct_path = os.path.join(cli_tmp, "secret.ct.json")
        ct2_path = os.path.join(cli_tmp, "secret2.ct.json")
        sk_id_path = os.path.join(cli_tmp, "alice_box1.sk.cbor")
        run_cli("vetkd", "encrypt", "--url", BASE_URL, "--key", alice_k, "--suffix", "box-1", "--message", "hello-pq-world", "--out", ct_path)
        run_cli("vetkd", "encrypt", "--url", BASE_URL, "--key", alice_k, "--suffix", "box-1", "--message", "second-offline-msg", "--out", ct2_path)
        ext = json.loads(run_cli("vetkd", "extract-key", "--url", BASE_URL, "--key", alice_k, "--suffix", "box-1", "--out", sk_id_path))
        assert ext["status"] == "extracted_and_verified"
        dec1 = json.loads(run_cli("vetkd", "decrypt", "--url", BASE_URL, "--sk-id", sk_id_path, "--ct", ct_path))
        # `A03`: Local `--mpk` offline decryption MUST succeed with zero network reachability (`--url http://127.0.0.1:1`)!
        _, _, mpk_json_b = http_req("GET", f"{BASE_URL}/pki/vetkd/mpk")
        mpk_pin_path = os.path.join(cli_tmp, "vetkd_mpk.json")
        open(mpk_pin_path, "wb").write(mpk_json_b)
        dec2 = json.loads(
            run_cli(
                "vetkd", "decrypt",
                "--url", "http://127.0.0.1:1",
                "--mpk", mpk_pin_path,
                "--sk-id", sk_id_path,
                "--ct", ct2_path,
            )
        )
        assert dec1["plaintextUtf8"] == "hello-pq-world" and dec2["plaintextUtf8"] == "second-offline-msg"
        dec = json.loads(run_cli("vetkd", "derive", "--url", BASE_URL, "--key", alice_k, "--ct", ct_path))
        assert dec["plaintextUtf8"] == "hello-pq-world"
        for local_cert in [mtc_standalone_path, *landmark_paths]:
            evidence = local_cert + ".evidence.json"
            verify_args = ("verify", "mtc", "--ca", mtc_ca_pin_path,
                           "--cosigners", mtc_cosigners_pin_path, "--cert", local_cert)
            live = json.loads(run_cli(*verify_args, "--url", BASE_URL, "--save-evidence", evidence))
            cached = json.loads(run_cli(*verify_args, "--url", "http://127.0.0.1:1", "--evidence", evidence))
            assert live["status"] == cached["status"] == "VALID"
            assert cached["authentication"] == live["authentication"] and cached["revocationStatusVerified"]
            with open(evidence) as saved:
                rows = json.load(saved)["activeLandmarkSubtrees"]
            if local_cert == mtc_standalone_path:
                assert rows == []
            else:
                assert len(rows) == 1 and rows[0]["consistencyProofHex"]
                assert (rows[0]["start"], rows[0]["end"]) == (live["subtreeStart"], live["subtreeEnd"])
        v_mtc_lm = json.loads(
            run_cli(
                "verify", "mtc", "--url", BASE_URL,
                "--ca", mtc_ca_pin_path, "--cosigners", mtc_cosigners_pin_path,
                "--cert", mtc_landmark_path,
            )
        )
        assert v_mtc_lm["status"] == "VALID" and v_mtc_lm["authentication"]["mode"] == "LandmarkRelative"
        assert v_mtc_lm["trustPinned"] is True and v_mtc_lm["authentication"]["asymmetricSignaturesVerified"] == 0
        # Staking rewards: Alice's bond earned a pro-rata share of the 35% validator pool.
        alice_pre = json.loads(run_cli("account", "--url", BASE_URL, f"--id={alice_info['accountId']}"))
        pending = alice_pre["pendingStakingRewards"]["validatorUqtn"] + alice_pre["pendingStakingRewards"]["signerUqtn"]
        assert pending > 0, alice_pre["pendingStakingRewards"]
        claim_out = json.loads(run_cli("tx", "claim-rewards", "--url", BASE_URL, "--key", alice_k, "--cbor"))
        assert claim_out["status"] == "finalized"
        alice_post = json.loads(run_cli("account", "--url", BASE_URL, f"--id={alice_info['accountId']}"))
        assert alice_post["liquidUqtn"] == alice_pre["liquidUqtn"] + pending
        # Light-client account proof pinned to the consensus key digest from /chain/status.
        _, _, st_b = http_req("GET", f"{BASE_URL}/chain/status")
        pk_digest = json.loads(st_b)["consensusPkDigestHex"]
        proof = json.loads(run_cli("verify", "account-proof", "--url", BASE_URL, f"--id={alice_info['accountId']}", "--consensus-pk-digest", pk_digest))
        assert proof["status"] == "VALID" and proof["consensusKeyPinned"] is True
        assert proof["account"]["liquidUqtn"] == alice_post["liquidUqtn"]
        bad_pin = subprocess.run(
            [QTN_CLI_BIN, "verify", "account-proof", "--url", BASE_URL, f"--id={alice_info['accountId']}", "--consensus-pk-digest", "00" * 32],
            capture_output=True, text=True,
        )
        assert bad_pin.returncode != 0 and "ACCOUNT_PROOF_UNTRUSTED_KEY" in (bad_pin.stdout + bad_pin.stderr)

        # 14b. Randomness Beacon (`FastBeacon` + `qtn-cli beacon get/verify`), PQ UTC Timelock
        #      (`timelock-encrypt` -> `425 Too Early` -> public `tpk_pub` archival -> `timelock-decrypt`),
        #      and Post-Quantum Timestamp Authority (`POST /pki/tsa/timestamp` + `beacon verify-tsa`)!
        beacon_latest_path = os.path.join(cli_tmp, "beacon_latest.json")
        beacon_h1_path = os.path.join(cli_tmp, "beacon_h1.json")
        run_cli("beacon", "get", "--url", BASE_URL, "--out", beacon_latest_path)
        v_beacon = json.loads(
            run_cli(
                "beacon", "verify",
                "--proof", beacon_latest_path,
                "--consensus-pk-digest", pk_digest,
                "--domain", "raffle-v1",
                "--context-hex", "deadbeef",
            )
        )
        assert v_beacon["status"] == "VALID" and v_beacon["consensusKeyPinned"] is True
        assert v_beacon["fastBeaconHex"] != "00" * 32 and len(v_beacon["derivedRandomnessHex"]) == 64
        first_blk_h = json.loads(http_req("GET", f"{BASE_URL}/chain/blocks?limit=5")[2])["blocks"][0]["height"]
        run_cli("beacon", "get", "--url", BASE_URL, "--height", str(first_blk_h), "--out", beacon_h1_path)
        v_beacon_h1 = json.loads(
            run_cli("beacon", "verify", "--proof", beacon_h1_path, "--consensus-pk-digest", pk_digest)
        )
        assert v_beacon_h1["status"] == "VALID" and v_beacon_h1["height"] == first_blk_h

        future_utc = int(time.time()) + 3600
        tl_early_code, tl_early_hdrs, _ = http_req("GET", f"{BASE_URL}/chain/timelock/utc/{future_utc}")
        assert tl_early_code == 425 and get_header_ci(tl_early_hdrs, "Retry-After"), tl_early_code
        early_extract = subprocess.run(
            [QTN_CLI_BIN, "vetkd", "extract-key", "--url", BASE_URL, "--key", alice_k,
             "--scope-timelock-utc", str(future_utc), "--out", os.path.join(cli_tmp, "early.sk.cbor")],
            capture_output=True, text=True,
        )
        assert early_extract.returncode != 0 and "TIMELOCK_LOCKED" in (early_extract.stdout + early_extract.stderr)

        unlock_utc = int(time.time()) - 2
        tl_plain_path = os.path.join(cli_tmp, "tl_plain.bin")
        tl_ct_path = os.path.join(cli_tmp, "tl_cipher.ct")
        tl_sk_path = os.path.join(cli_tmp, "tl_key.sk.cbor")
        tl_pub_json_path = os.path.join(cli_tmp, "tl_public.json")
        tl_dec_path = os.path.join(cli_tmp, "tl_recovered.bin")
        tl_plain_bytes = b"quantumtrust-utc-timelock-sealed-bid-v1\x00\xff"
        open(tl_plain_path, "wb").write(tl_plain_bytes)
        tl_enc = json.loads(
            run_cli(
                "vetkd", "timelock-encrypt",
                "--url", "http://127.0.0.1:1",
                "--mpk", mpk_pin_path,
                "--unlock-utc", str(unlock_utc),
                "--in", tl_plain_path,
                "--out", tl_ct_path,
            )
        )
        assert tl_enc["status"] == "timelock_encrypted_offline"
        tl_wait_code, _, _ = http_req("GET", f"{BASE_URL}/chain/timelock/utc/{unlock_utc}")
        assert tl_wait_code == 404, tl_wait_code
        tl_ext = json.loads(
            run_cli(
                "vetkd", "extract-key",
                "--url", BASE_URL,
                "--key", alice_k,
                "--scope-timelock-utc", str(unlock_utc),
                "--out", tl_sk_path,
            )
        )
        assert tl_ext["publicTransportKey"] is True and 29_568 <= tl_ext["skIdCborBytes"] < 30_000
        # K0 is explicitly selected even when an immutable archive hit already exists.
        vetkd_directory = json.loads(http_req("GET", f"{BASE_URL}/pki/vetkd/keys")[2])
        key_id = vetkd_directory["legacyMasterKeyId"]
        detail = json.loads(http_req("GET", f"{BASE_URL}/pki/vetkd/keys/{key_id}")[2])
        assert detail["kind"] == "inclusion" and detail["mpkCborHex"]
        assert http_req("GET", f"{BASE_URL}/pki/vetkd/keys/{'00' * 32}")[0] == 404
        assert http_req("GET", f"{BASE_URL}/chain/timelock/utc/{unlock_utc}?key_id={'00' * 32}")[0] == 404
        assert http_req("GET", f"{BASE_URL}/chain/timelock/utc/{unlock_utc}?key_id={key_id}")[0] == 200
        verified_path = os.path.join(cli_tmp, "verified.cbor")
        verified = json.loads(run_cli("vetkd", "verify-key", "--url", BASE_URL,
                                      "--chain-id", vetkd_directory["block"]["chainId"],
                                      "--min-height", str(vetkd_directory["block"]["height"]),
                                      "--key-id", key_id, "--consensus-pk-digest", pk_digest,
                                      "--out", verified_path))
        assert verified["masterKeyId"] == key_id
        typed_path = os.path.join(cli_tmp, "typed.cbor")
        enc = json.loads(run_cli("vetkd", "encrypt", "--mpk", verified_path, "--envelope",
                                 "--scope-timelock-utc", str(unlock_utc), "--suffix", "public",
                                 "--message", "bound", "--out", typed_path))
        assert enc["masterKeyId"] == key_id and enc["suite"] == 1
        dec = json.loads(run_cli("vetkd", "decrypt", "--mpk", verified_path, "--envelope",
                                 "--sk-id", tl_sk_path, "--ct", typed_path))
        assert dec["plaintextUtf8"] == "bound"
        pulse = json.loads(run_cli("vetkd", "timelock-encrypt", "--mpk", mpk_pin_path, "--envelope",
                                   "--unlock-utc", "1893455701", "--public-pulse",
                                   "--message", "future", "--out", os.path.join(cli_tmp, "pulse.cbor")))
        assert (pulse["unlockUnixSecs"], pulse["alignmentDelaySecs"]) == (1893456000, 299)
        assert pulse["masterKeyId"] == key_id
        tl_pub_code, tl_pub_hdrs, tl_pub_body = http_req("GET", f"{BASE_URL}/chain/timelock/utc/{unlock_utc}")
        assert tl_pub_code == 200 and "max-age=60" in get_header_ci(tl_pub_hdrs, "Cache-Control")
        assert "Accept" in get_header_ci(tl_pub_hdrs, "Vary")
        tl_cbor_code, tl_cbor_hdrs, tl_cbor_body = http_req(
            "GET", f"{BASE_URL}/chain/timelock/utc/{unlock_utc}?format=cbor"
        )
        assert tl_cbor_code == 200 and "immutable" in get_header_ci(tl_cbor_hdrs, "Cache-Control")
        assert len(tl_cbor_body) >= 29_568
        open(tl_pub_json_path, "wb").write(tl_pub_body)
        tl_dec = json.loads(
            run_cli(
                "vetkd", "timelock-decrypt",
                "--url", "http://127.0.0.1:1",
                "--mpk", mpk_pin_path,
                "--key", tl_pub_json_path,
                "--in", tl_ct_path,
                "--out", tl_dec_path,
            )
        )
        assert tl_dec["status"] == "timelock_decrypted_offline"
        assert open(tl_dec_path, "rb").read() == tl_plain_bytes
        check_timelock_envelope(cli_tmp, verified_path, vetkd_directory["block"]["chainId"],
                                key_id, unlock_utc, tl_plain_path, tl_plain_bytes, tl_sk_path,
                                tl_pub_body, tl_ct_path)

        tsa_doc_path = os.path.join(cli_tmp, "tsa_contract.bin")
        tsa_tok_path = os.path.join(cli_tmp, "tsa_token.json")
        open(tsa_doc_path, "wb").write(b"QuantumTrust post-quantum timestamped artifact 2026")
        tsa_tok = json.loads(
            run_cli("beacon", "tsa", "--url", BASE_URL, "--key", alice_k, "--file", tsa_doc_path, "--out", tsa_tok_path)
        )
        assert tsa_tok["status"] == "anchored"
        # Same-submitter retry is idempotent (HTTP 200, zero double Gas debit, B21).
        retry_tsa = json.loads(
            run_cli("beacon", "tsa", "--url", BASE_URL, "--key", alice_k, "--file", tsa_doc_path)
        )
        assert retry_tsa["status"] == "anchored" and retry_tsa.get("idempotentRetry") is True
        # Read-only lookup via `beacon tsa-get` (`GET /pki/tsa/timestamp/{digestHex}`, B21).
        fetched_tsa = json.loads(
            run_cli("beacon", "tsa-get", "--url", BASE_URL, "--file", tsa_doc_path)
        )
        assert fetched_tsa["anchoredHeight"] == tsa_tok["anchoredHeight"]
        # Every authenticated reader gets the first public timestamp, without paying again.
        bob_before = json.loads(run_cli("account", "--url", BASE_URL, "--key", bob_k))
        dup_tsa = json.loads(run_cli("beacon", "tsa", "--url", BASE_URL, "--key", bob_k, "--file", tsa_doc_path))
        assert dup_tsa["alreadyAnchored"] is True
        for field in ("submitter", "anchoredHeight", "anchoredTimestampUnixMs", "digestHex"):
            assert dup_tsa[field] == tsa_tok[field]
        bob_after = json.loads(run_cli("account", "--url", BASE_URL, "--key", bob_k))
        assert bob_after["totalGas"] == bob_before["totalGas"]
        # Unpinned CLI verification MUST return non-zero with `UNPINNED` unless `--allow-unpinned` is passed (B20).
        unpinned_tsa = subprocess.run(
            [QTN_CLI_BIN, "beacon", "verify-tsa", "--token", tsa_tok_path, "--file", tsa_doc_path],
            capture_output=True, text=True,
        )
        assert unpinned_tsa.returncode != 0 and "UNPINNED" in (unpinned_tsa.stdout + unpinned_tsa.stderr)
        v_tsa = json.loads(
            run_cli(
                "beacon", "verify-tsa",
                "--token", tsa_tok_path,
                "--file", tsa_doc_path,
                "--consensus-pk-digest", pk_digest,
            )
        )
        assert v_tsa["status"] == "VALID" and v_tsa["consensusKeyPinned"] is True
        print(f"[14. qtn-cli Full Workflow OK]   vanity({alice_info['accountId']}) · PoP register · reserved block · no split-brain · vetkd · beacon+timelock+TSA · verify mtc · rewards {pending/1e6:.3f} QTN · account proof")

        # 15. Verify `/chain/status` burns & Prometheus `/metrics` BEFORE cold restart
        _, _, cs_before_b = http_req("GET", f"{BASE_URL}/chain/status")
        cs_before = json.loads(cs_before_b)
        assert cs_before["cumulativeBurnedUqtn"] > 0 and "cumulativeFiatSponsorBurnedUqtn" not in cs_before
        assert cs_before["gas"]["reserveRateUqtn"] == 10_000 and cs_before["gas"]["costs"]["revocation"] == 0
        assert cs_before["gas"]["costs"]["submitBeaconSeed"] == 50
        assert cs_before["clock"]["clockJumpEventsTotal"] >= 0 and cs_before["clock"]["lastClockDriftMs"] >= 0
        assert cs_before["gas"]["costs"]["thresholdX509Shortlived"] == 80 and cs_before["gas"]["costs"]["thresholdX509"] == 120
        assert cs_before["emission"]["burnRecycleBps"] == 2_500 and cs_before["pools"]["treasuryPoolUqtn"] > 0
        assert cs_before["clock"]["mode"] == "wall-clock" and cs_before["clock"]["slotMs"] == 2_000
        assert cs_before["beacon"]["fastBeaconHex"] != "00" * 32
        assert cs_before["height"] <= cs_before["clock"]["currentSlot"] + 300, "heights must track wall-clock slots"
        pools = cs_before["pools"]
        assert pools["validatorPoolUqtn"] == pools["validatorRewardsPendingUqtn"] + pools["validatorRewardsCarryUqtn"]
        assert pools["signerPoolUqtn"] == pools["signerRewardsPendingUqtn"] + pools["signerRewardsCarryUqtn"]
        # Every gateway state change is a typed system operation sealed into a block.
        _, _, blocks_b = http_req("GET", f"{BASE_URL}/chain/blocks?limit=200")
        blocks = json.loads(blocks_b)["blocks"]
        op_kinds = {k for blk in blocks for k in blk.get("system_op_kinds", [])}
        for kind in ("FaucetCredit", "RegisterAccount", "UpsertCertRecord", "AppendMtcLogEntry",
                     "BindIdentity", "SetCertOwner", "RevokeCertRecord", "SupersedeIdentity",
                     "RotateCredential", "ArchivePublicTimelockKey", "AnchorTimestampDigest"):
            assert kind in op_kinds, f"missing system op {kind}: {sorted(op_kinds)}"
        faucet_h = next(blk["height"] for blk in blocks if "FaucetCredit" in blk.get("system_op_kinds", []))
        _, _, fb = http_req("GET", f"{BASE_URL}/chain/block/{faucet_h}")
        assert "FaucetCredit" in json.loads(fb)["body"]["systemOps"][0]
        mc, _, mb = http_req("GET", f"{BASE_URL}/metrics")
        expected_issued = 3 + len(landmark_paths)  # TLS, wildcard, mTLS and each finalized MTC
        assert mc == 200 and b"qtn_gas_reserve_rate_uqtn 10000" in mb
        assert f"qtn_certs_issued_total {expected_issued}".encode() in mb.splitlines(), mb
        _, _, root_pem_before = http_req("GET", f"{BASE_URL}/pki/root.pem")
        print(f"[15. Chain + Metrics OK]         height=#{cs_before['height']} | burned={cs_before['cumulativeBurnedUqtn']/1e6:.2f} QTN | totalGas={cs_before['gas']['totalGasSupply']} | {len(op_kinds)} system-op kinds on-chain")

        # 16. Cold restart persistence test (`--data-dir`)!
        server_proc.terminate()
        server_proc.wait(timeout=30)
        server_proc = start_node(data_dir)
        wait_for_server(BASE_URL, server_proc)
        _, _, cs_after_b = http_req("GET", f"{BASE_URL}/chain/status")
        cs_after = json.loads(cs_after_b)
        _, _, root_pem_after = http_req("GET", f"{BASE_URL}/pki/root.pem")
        assert root_pem_after == root_pem_before, "Root CA drifted after restart!"
        assert cs_after["height"] == cs_before["height"]
        assert cs_after["cumulativeBurnedUqtn"] == cs_before["cumulativeBurnedUqtn"]
        assert cs_after["mtcWindowId"] == cs_before["mtcWindowId"]
        assert cs_after["clock"]["genesisUnixMs"] == cs_before["clock"]["genesisUnixMs"], "slot clock must survive restart"
        assert cs_after["clock"]["lastBlockTimestampMs"] == cs_before["clock"]["lastBlockTimestampMs"]
        assert cs_after["beacon"]["fastBeaconHex"] == cs_before["beacon"]["fastBeaconHex"]
        tl_after_code, _, _ = http_req("GET", f"{BASE_URL}/chain/timelock/utc/{unlock_utc}")
        assert tl_after_code == 200, "archived public timelock key must survive cold restart"
        bob_acct = json.loads(run_cli("account", "--url", BASE_URL, "--key", bob_k))
        assert bob_acct["liquidUqtn"] == 6_000_000  # 1 faucet + 5 transferred!
        rv_after = json.loads(run_cli("reserve-votes", "--url", BASE_URL))
        assert rv_after["voteCount"] == 1 and rv_after["currentVoteMedianUqtn"] == 12_000
        # `M05`: Post-cold-restart MTC Landmark MUST remain HTTP 200 immediately (zero regression to 202)
        #        and pinned `qtn-cli verify mtc` MUST continue verifying against the restored C2SP checkpoint!
        lm_after_code, _, lm_after_pem = http_req("GET", lm_url)
        assert lm_after_code == 200 and lm_after_pem == mtc_lm_pem, "Landmark MTC regressed after cold restart!"
        v_mtc_after = json.loads(
            run_cli(
                "verify", "mtc", "--url", BASE_URL,
                "--ca", mtc_ca_pin_path, "--cosigners", mtc_cosigners_pin_path,
                "--cert", mtc_landmark_path,
            )
        )
        assert v_mtc_after["status"] == "VALID" and v_mtc_after["authentication"]["mode"] == "LandmarkRelative"
        # `M04` & `M10`: Revoke MTC certificate after restart (`0 Gas`), verify `qtn-cli verify mtc`
        #                rejects BOTH Standalone and Landmark MTCs as `SerialRevoked`, while ICA `/pki/crl.pem`
        #                stays strictly isolated from MTC serials!
        _, h_n, _ = http_req("HEAD", directory["newNonce"])
        nonce = get_header_ci(h_n, "Replay-Nonce")
        mtc_der_bytes = mtc_x509_obj.public_bytes(serialization.Encoding.DER)
        rev_code, _, rev_body = http_req(
            "POST", directory["revokeCert"],
            sign_jws_pq(new_pq_sk, directory["revokeCert"], nonce, {"certificate": b64u(mtc_der_bytes), "reason": 1}, kid=es_kid),
            "application/jose+json",
        )
        assert rev_code == 200, rev_body
        for revoked_cert_file in (mtc_standalone_path, mtc_landmark_path):
            rev_cli = subprocess.run(
                [QTN_CLI_BIN, "verify", "mtc", "--url", BASE_URL,
                 "--ca", mtc_ca_pin_path, "--cosigners", mtc_cosigners_pin_path,
                 "--cert", revoked_cert_file],
                capture_output=True, text=True,
            )
            assert rev_cli.returncode != 0 and "SerialRevoked" in (rev_cli.stdout + rev_cli.stderr)
        _, _, crl_pem_after = http_req("GET", f"{BASE_URL}/pki/crl.pem")
        parsed_ica_crl = x509.load_pem_x509_crl(crl_pem_after)
        assert parsed_ica_crl.get_revoked_certificate_by_serial_number(mtc_serial_int) is None, "MTC serial leaked into ICA CRL!"
        print(f"[16. Cold Restart Persist OK]    Same Root CA · height=#{cs_after['height']} · MTC Landmark=200 · MTC Revoke+CRL Isolation OK · Bob=6.00 QTN")

        print("\n==========================================================================================")
        print(" ALL v0.5.0 LIVE ACME v2 + UNIFIED ACCOUNT ID + ES256 + DNS-01 + CHAIN RPC + PERSISTENCE + CLI CHECKS PASSED!")
        print("==========================================================================================")
    finally:
        dnsd.stop()
        httpd.shutdown()
        server_proc.terminate()
        try:
            server_proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            server_proc.kill()
        shutil.rmtree(data_dir, ignore_errors=True)
        shutil.rmtree(cli_tmp, ignore_errors=True)
        if SERVER_LOG_PATH and os.path.exists(SERVER_LOG_PATH):
            os.remove(SERVER_LOG_PATH)


if __name__ == "__main__":
    main()
