#!/usr/bin/env python3
"""Run the host client/server examples on an ephemeral loopback port."""

import pathlib
import secrets
import select
import subprocess
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]


def main():
    examples = ROOT / "target/debug/examples"
    child = subprocess.Popen(
        [str(examples / "minimal-server"), "127.0.0.1:0"],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        if not select.select([child.stdout], [], [], 5)[0]:
            raise RuntimeError("Minimal server readiness timeout")
        line = child.stdout.readline().strip()
        if not line.startswith("listening on "):
            raise RuntimeError("Minimal server did not announce its socket")
        remote = line.removeprefix("listening on ")
        result = subprocess.run(
            [str(examples / "minimal-client"), remote],
            capture_output=True,
            text=True,
            timeout=10,
            check=True,
        )
        if result.stdout.strip() != "hello":
            raise RuntimeError("Minimal client returned an unexpected body")
        print("Minimal host examples: PASS")
    finally:
        stop(child)
    if (examples / "secured-server").exists():
        psk_examples(examples)


def stop(child):
    if child.poll() is None:
        child.terminate()
    try:
        child.wait(timeout=5)
    except subprocess.TimeoutExpired:
        child.kill()
        child.wait()


def psk_ccs(subject, kid, key):
    """{2: subject, 8: {1: {1: 4, 2: kid, -1: key}}} (draft-ietf-lake-edhoc-psk)."""
    return (
        bytes([0xA2, 0x02, 0x60 + len(subject)])
        + subject
        + bytes([0x08, 0xA1, 0x01, 0xA3, 0x01, 0x04, 0x02, 0x40 + len(kid)])
        + kid
        + bytes([0x20, 0x58, len(key)])
        + key
    )


def psk_examples(examples):
    """Secured examples with EDHOC method 4, when built with edhoc-psk."""
    key = secrets.token_bytes(32)
    with tempfile.TemporaryDirectory() as directory:
        client = pathlib.Path(directory, "client.ccs")
        server = pathlib.Path(directory, "server.ccs")
        for path, subject in [(client, b"client"), (server, b"server")]:
            path.touch(mode=0o600)
            path.write_bytes(psk_ccs(subject, b"\x0a", key))
        child = subprocess.Popen(
            [str(examples / "secured-server"), "127.0.0.1:0", server, "psk", client],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        try:
            if not select.select([child.stdout], [], [], 5)[0]:
                raise RuntimeError("Secured server readiness timeout")
            line = child.stdout.readline().strip()
            if not line.startswith("LISTEN "):
                # A server built without edhoc-psk exits after its error.
                if "edhoc-psk" in line + child.communicate(timeout=5)[0]:
                    print("PSK secured examples: SKIP (built without edhoc-psk)")
                    return
                raise RuntimeError("Secured server did not announce its socket")
            remote = line.removeprefix("LISTEN ")
            for combined in ["true", "false"]:
                result = subprocess.run(
                    [
                        str(examples / "secured-client"),
                        remote,
                        client,
                        "psk",
                        server,
                        combined,
                        "/hello",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=True,
                )
                if result.stdout != "hello secured":
                    raise RuntimeError("PSK client returned an unexpected body")
            print("PSK secured examples: PASS")
        finally:
            stop(child)


if __name__ == "__main__":
    main()
