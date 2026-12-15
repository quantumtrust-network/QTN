"""Exercise real devnet processes, finalization, bounded admission, restart, and live L2 completion.

Stage 1 runs on an unsigned devnet genesis (verifying admission, proofs, validator
restart, expiry and single consume-only refund). Stage 2 runs a signed 4-validator
genesis with isolated `qtn-signer --worker` processes, exercising committee self-test,
128 B WAL single-use session consumption across worker restart, worker exit +
reselection (`{1..=8, 10}`), streamed witness aggregation, and verified `VetKdDerived`
receipt decryption (`A05`, `V12`).
"""
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import time
from urllib.error import HTTPError
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parent.parent
_TARGET_DIR = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target"))
_PROFILE = os.environ.get("QTN_PROFILE")
if not _PROFILE:
    _PROFILE = (
        "ci"
        if ((_TARGET_DIR / "ci" / "qtn-validator").exists() and not (_TARGET_DIR / "release" / "qtn-validator").exists())
        else "release"
    )
BIN = _TARGET_DIR / _PROFILE


def addresses(n):
    sockets = [socket.socket() for _ in range(n)]
    try:
        for s in sockets:
            s.bind(("127.0.0.1", 0))
        return ["127.0.0.1:%d" % s.getsockname()[1] for s in sockets]
    finally:
        for s in sockets:
            s.close()


def fetch(addr, path, payload=None):
    request = Request("http://" + addr + path, data=payload, headers={"Content-Type": "application/cbor"})
    with urlopen(request, timeout=3) as response:
        data = response.read()
        return json.loads(data) if response.headers.get_content_type() == "application/json" else data


def stop(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def run(directory):
    env = dict(os.environ, RAYON_NUM_THREADS="1", TOKIO_WORKER_THREADS="2")
    peers = addresses(10)
    rpc, p2p, edge, signer = peers[:4], peers[4:8], peers[8], peers[9]
    seeds = [dict(env, QTN_VALIDATOR_SEED=secrets.token_hex(32)) for _ in rpc]
    validator = BIN / "qtn-validator"
    keys = []
    for seed in seeds:
        lines = subprocess.check_output([validator, "--print-pubkey"], env=seed, text=True)
        keys.append(dict(line.split("=", 1) for line in lines.splitlines())["ml_dsa_65_pk_hex"])
    example = BIN / "examples" / "threshold_dev_order"
    if not example.exists():
        raise RuntimeError("Build the fixture with cargo build --release -p qtn-node --example threshold_dev_order")
    fixture = json.loads(subprocess.check_output(
        [example, str(sorted(keys).index(keys[0]))],
        env=dict(env, QTN_E2E_EPHEMERAL_SEED=seeds[0]["QTN_VALIDATOR_SEED"]),
    ))
    account = "/rpc/account/" + fixture["account"]
    roster = ",".join(k + "@" + endpoint for k, endpoint in zip(keys, p2p))
    processes, logs = {}, {}

    def spawn(name, args, config):
        log = directory / (name + ".log")
        logs[name] = log
        with log.open("ab") as out:
            processes[name] = subprocess.Popen(args, env=config, stdout=out, stderr=out)

    def launch(i):
        spawn(str(i), [validator, "--dev", "--chain-id", "qtn-e2e-21", "--p2p-bind", p2p[i], "--rpc-bind", rpc[i],
                       "--peers", roster, "--data-dir", directory / str(i),
                       "--threads", "1", "--page-cache-mb", "8"], seeds[i])

    def wait_until(predicate, timeout=90):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            for name, proc in processes.items():
                if proc.poll() is not None:
                    raise RuntimeError(f"{name} exited\n" + logs[name].read_text()[-1200:])
            try:
                if predicate():
                    return
            except (OSError, HTTPError):
                pass
            time.sleep(0.3)
        raise TimeoutError("timed out waiting for live process convergence")

    def fetch_finalized(path):
        # The edge can rotate to a validator still applying the same finality.
        deadline = time.monotonic() + 12
        while True:
            try:
                return fetch(edge, path)
            except HTTPError as error:
                if error.code not in (404, 503) or time.monotonic() >= deadline:
                    raise
                time.sleep(0.2)

    def verify_status(status):
        height = status["anchor_height"]
        packet = fetch_finalized(f"/chain/threshold/finality/{height}")
        suffix = []
        digest = status["simplex_digest_hex"]
        while digest != status["certified_digest_hex"]:
            assert len(suffix) < 512
            block = fetch_finalized(f"/chain/block/{height + 1 + len(suffix)}")
            suffix.append(block["simplex_block_cbor_hex"])
            digest = block["digest_hex"]
        bundle = dict(keys=keys, height=height, packet=packet.hex(), suffix=suffix, kind=status["type"],
                      proof=status["verifiable_proof_cbor_hex"], value=status["encoded_value_hex"])
        subprocess.run([example, "verify"], input=json.dumps(bundle), text=True, check=True)

    vault = directory / "vault"
    passphrase_file = directory / "signer.passphrase"
    passphrase_file.write_text(secrets.token_hex(32) + "\n", encoding="utf-8")
    os.chmod(passphrase_file, 0o600)
    try:
        foreign = directory / "foreign"
        foreign.mkdir()
        marker = foreign / "existing"
        marker.write_bytes(b"preserve")
        refused = subprocess.run([validator, "--dev", "--data-dir", foreign, "--threads", "1"],
                                 capture_output=True, env=seeds[0], timeout=15)
        assert refused.returncode != 0 and b"foreign or incomplete validator directory" in refused.stderr
        assert list(foreign.iterdir()) == [marker] and marker.read_bytes() == b"preserve"
        for i in range(4):
            launch(i)
        spawn("edge", [BIN / "qtn-gateway", "--validators", ",".join(rpc), "--bind", edge], env)
        subprocess.run([BIN / "qtn-signer", "--init-vault", "--vault-dir", vault,
                        "--passphrase-file", passphrase_file],
                       check=True, stdout=subprocess.DEVNULL, env=env)
        spawn("signer", [BIN / "qtn-signer", "--vault-dir", vault, "--passphrase-file", passphrase_file,
                         "--validator-rpc", rpc[0], "--bind", signer], env)
        wait_until(lambda: all(fetch(a, "/rpc/status")["height"] >= 2 for a in rpc))
        wait_until(lambda: fetch(signer, "/health")["validator_height"] >= 2)
        health = fetch(signer, "/health")
        assert health["wal_frame_bytes"] == 128 and not health["signing_ready"]
        assert fetch(edge, "/chain/status")["height"] >= 2
        assert b"0 0" in fetch(edge, "/mtc/track-a/1/landmarks")
        assert b"0 0" in fetch(edge, "/mtc/track-b/32769/landmarks")
        assert len(fetch(rpc[1], "/rpc/threshold/head", secrets.token_bytes(64))) >= 3309
        for route in ("/chain/threshold", "/chain/threshold/order"):
            try:
                fetch(edge, route, b"\xa0")
            except HTTPError as err:
                assert err.code == 400
            else:
                raise AssertionError(f"{route} accepted an unsigned request")
        assert fetch(edge, "/chain/tx", bytes.fromhex(fixture["mint"]))["accepted"]
        wait_until(lambda: all(fetch(a, account)["tx_nonce"] == 1 for a in rpc))
        gas = fetch(rpc[0], account)["total_gas"]
        order_file = directory / "order.cbor"
        order_file.write_bytes(bytes.fromhex(fixture["order"]))
        client = [BIN / "qtn-cli", "threshold"]
        gateway = ["--url", "http://" + edge]
        order_response = subprocess.check_output(client + ["order", "--cbor-file", order_file] + gateway)
        admitted = json.loads(order_response)
        assert admitted["response"]["accepted"] and not admitted["verified"]
        wait_until(lambda: all(fetch(a, account)["tx_nonce"] == 2 for a in rpc))
        wait_until(lambda: fetch(edge, "/chain/threshold/1")["type"] == "pending")
        query = json.loads(subprocess.check_output(client + ["status", "--call-id", "1"] + gateway))
        assert not query["verified"]
        pins = directory / "validator-keys.json"
        pins.write_text(json.dumps(keys))
        verified = json.loads(subprocess.check_output(client + [
            "status", "--call-id", "1", "--validator-keys", pins, "--dev",
            "--chain-id", "qtn-e2e-21",
        ] + gateway))
        assert verified["verified"] and verified["call_id"] == 1 and verified["type"] == "pending"
        pending = query["response"]
        assert pending["kind"] == "inclusion" and pending["proof_format"] == "qmdb-current-v8"
        assert pending["verifiable_proof_cbor_hex"] and pending["certificate_hex"]
        verify_status(pending)
        assert fetch(rpc[0], account)["total_gas"] == gas - 50
        try:
            fetch(edge, "/chain/threshold/order", bytes.fromhex(fixture["order"]))
        except HTTPError as exc:
            assert exc.code == 400
        else:
            raise AssertionError("duplicate order accepted after finality")
        h = min(fetch(a, "/rpc/status")["height"] for a in rpc)
        old = fetch(rpc[0], f"/rpc/block/{h}")["digest_hex"]
        stop(processes.pop("3"))
        wait_until(lambda: min(fetch(a, "/rpc/status")["height"] for a in rpc[:3]) >= h + 2)
        launch(3)
        wait_until(lambda: fetch(rpc[3], "/rpc/status")["height"] >= h + 2)
        assert fetch(rpc[3], f"/rpc/block/{h}")["digest_hex"] == old
        digests = [fetch(a, f"/rpc/block/{h+1}")["digest_hex"] for a in rpc]
        assert len(set(digests)) == 1
        wait_until(lambda: fetch(rpc[3], "/rpc/threshold/1")["kind"] == "inclusion")
        restored = fetch(rpc[3], "/rpc/threshold/1")
        if restored["type"] == "pending":
            assert restored["encoded_value_hex"] == pending["encoded_value_hex"]
        else:
            assert restored["type"] == "receipt" and fetch(rpc[3], account)["total_gas"] == gas
        # No L2 committee is active on this isolated genesis. Wait for a
        # terminal Expired receipt and check exactly one consume-only refund.
        wait_until(lambda: all(fetch(a, "/rpc/threshold/1")["type"] == "receipt" for a in rpc), 360)
        receipts = [fetch(a, "/rpc/threshold/1") for a in rpc]
        assert len({receipt["encoded_value_hex"] for receipt in receipts}) == 1
        verify_status(receipts[0])
        assert fetch(edge, "/chain/threshold/1")["encoded_value_hex"] == receipts[0]["encoded_value_hex"]
        for addr in rpc:
            settled = fetch(addr, account)
            assert settled["total_gas"] == gas and settled["received_gas"] == 50
        # Fetch through the gateway, then verify offline using only the local anchor cache.
        beacon = [BIN / "qtn-cli", "beacon"]
        anchors = directory / "landmarks.cbor"
        proof = directory / "beacon.cbor"
        landmarks = json.loads(subprocess.check_output(beacon + [
            "landmarks", "--trusted-pk", pins, "--cbor", "--out", anchors,
        ] + gateway, env=env))
        assert landmarks["status"] == "VALID" and landmarks["count"] > 0
        landmark = landmarks["landmarks"][0]
        subprocess.check_call(beacon + [
            "get", "--height", "1", "--known-landmark", str(landmark["landmarkId"]),
            "--cbor", "--out", proof,
        ] + gateway, stdout=subprocess.DEVNULL, env=env)
        verified_beacon = json.loads(subprocess.check_output(beacon + [
            "verify", "--proof", proof, "--landmarks", anchors,
        ], env=env))
        assert verified_beacon["status"] == "VALID" and verified_beacon["height"] == 1
        assert verified_beacon["proofHeight"] == landmark["treeSize"]
        print(f"Stage 1: Four validators agreed through height {receipts[0]['anchor_height']}. "
              "Signed order, proof, replay rejection, restart, expiry, refund and offline landmark verification passed.")
    finally:
        for proc in processes.values():
            stop(proc)

    # Stage 2 (`A05` / `V12`): Signed genesis with active `qtn-signer --worker` L2 completion,
    # single-use WAL check across worker restart, worker #9 exit + reselection, and verified receipt.
    l2_dir = directory / "live_l2"
    l2_dir.mkdir()
    l2_out = json.loads(
        subprocess.check_output([example, "live-l2", str(l2_dir)], env=env, text=True, timeout=300)
    )
    assert l2_out["status"] == "ok" and {l2_out["call_id"], l2_out["strong_beacon_call_id"]} == {2, 3}
    assert l2_out["reselected_signers"] == [1, 2, 3, 4, 5, 6, 7, 8, 10]
    assert l2_out["wal_consumed_worker_1"] == 2
    assert l2_out["wal_consumed_worker_1_final"] == 3
    assert l2_out["strong_beacon_round"] == 1 and len(l2_out["strong_beacon_hex"]) == 64
    assert l2_out["strong_beacon_contributors"] >= 1 and l2_out["strong_beacon_slashed"] == 1
    assert l2_out["beacon_buffer_remaining"] == 0
    assert l2_out["plaintext"] == "live-l2-e2e-ok"
    print(f"Stage 2: Signed-genesis active L2 workers finalized VetKdDerived + StrongBeacon_1 "
          f"(contributors={l2_out['strong_beacon_contributors']}, slashed={l2_out['strong_beacon_slashed']}, "
          f"WAL consumed={l2_out['wal_consumed_worker_1_final']}, reselected={l2_out['reselected_signers']}).")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="qtn-nodes-21-") as tmp:
        run(Path(tmp))
