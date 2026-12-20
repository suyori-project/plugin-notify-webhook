"""Build the production image and check it on an isolated Docker or Podman network."""

import os
import secrets
import subprocess
import tempfile
from contextlib import ExitStack
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ENGINE = os.environ.get("CONTAINER_RUNTIME", "docker")
PYTHON = (
    "docker.io/library/python:3.13.18-slim-bookworm"
    "@sha256:e7eb637a371cde6969075753238611dfda78dc9eeea4b5790708ebf4f1addee7"
)


def engine(*args, capture=False, check=True, timeout=45):
    return subprocess.run(
        [ENGINE, *args],
        cwd=ROOT,
        check=check,
        timeout=timeout,
        capture_output=capture,
        text=True,
    )


def certificates(folder):
    def openssl(*args):
        subprocess.run(
            ["openssl", *args],
            cwd=folder,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=True,
        )

    generate = ["req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes"]
    for name in ["issuer", "untrusted"]:
        openssl(
            *generate,
            "-x509",
            "-days",
            "1",
            "-subj",
            f"/CN={name}",
            "-keyout",
            f"{name}.key",
            "-out",
            f"{name}.pem",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
        )

    openssl(
        *generate,
        "-subj",
        "/CN=receiver.test",
        "-keyout",
        "server.key",
        "-out",
        "server.csr",
    )
    (folder / "extensions").write_text(
        "subjectAltName=DNS:receiver.test\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n"
    )
    openssl(
        "x509",
        "-req",
        "-in",
        "server.csr",
        "-CA",
        "issuer.pem",
        "-CAkey",
        "issuer.key",
        "-CAcreateserial",
        "-days",
        "1",
        "-extfile",
        "extensions",
        "-out",
        "server.pem",
    )
    (folder / "signing").write_text(secrets.token_hex(32) + "\n")
    # Only the test key and public CA certificate are shared with the nonroot image.
    for name in ["signing", "issuer.pem", "untrusted.pem"]:
        (folder / name).chmod(0o444)


def plugin_args(folder, network, ca, host="receiver.test", schemes="https"):
    args = [
        "--network",
        network,
        "--network-alias",
        "plugin.test",
        "--volume",
        f"{folder}/signing:/signing:ro",
        "--env",
        "WEBHOOK_SIGNING_SECRET_FILE=file:///signing",
        "--env",
        "WEBHOOK_URL=https://receiver.test:8443/hooks/private",
        "--env",
        f"WEBHOOK_ALLOWED_HOSTS={host}",
        "--env",
        f"WEBHOOK_ALLOWED_SCHEMES={schemes}",
        "--env",
        'WEBHOOK_CHANNEL_URLS={"alerts":"https://receiver.test:8443/hooks/alerts"}',
    ]
    if ca:
        args += [
            "--volume",
            f"{folder}/{ca}.pem:/ca.pem:ro",
            "--env",
            "WEBHOOK_PRIVATE_CA_FILE=file:///ca.pem",
        ]
    return args


def run(folder):
    iid = folder / "iid"
    engine("build", "--iidfile", str(iid), ".", timeout=1500)
    image = iid.read_text().strip()
    print(f"Production image {image}", flush=True)
    certificates(folder)
    network = "webhook-" + secrets.token_hex(6)
    receiver = network + "-peer"
    with ExitStack() as stack:
        engine("network", "create", "--internal", network, capture=True)
        stack.callback(engine, "network", "rm", network)
        server = [
            "run",
            "--detach",
            "--name",
            receiver,
            "--network",
            network,
            "--network-alias",
            "receiver.test",
            "--volume",
            f"{ROOT}/tests/receiver.py:/receiver.py:ro",
        ]
        for filename in ["signing", "server.pem", "server.key"]:
            server += ["--volume", f"{folder}/{filename}:/{filename}:ro"]
        engine(*server, PYTHON, "python", "-B", "/receiver.py", "serve", timeout=120)
        stack.callback(engine, "rm", "-f", receiver)

        for host, schemes in [
            ("*.test", "https"),
            ("receiver.test,other.test", "https"),
            ("receiver.test", "https,http"),
        ]:
            invalid = network + "-invalid"
            with ExitStack() as invalid_scope:
                engine(
                    "run",
                    "--detach",
                    "--name",
                    invalid,
                    *plugin_args(folder, network, "issuer", host, schemes),
                    image,
                )
                invalid_scope.callback(engine, "rm", "-f", invalid)
                status = engine(
                    "wait", invalid, capture=True, timeout=15
                ).stdout.strip()
                result = engine("logs", invalid, capture=True)
            diagnostic = result.stdout + result.stderr
            if status != "1" or "WEBHOOK_PRIVATE_CA_FILE" not in diagnostic:
                raise RuntimeError(
                    "invalid private destination policy was not rejected"
                )
            if "/hooks/" in diagnostic or "receiver.test" in diagnostic:
                raise RuntimeError("startup error disclosed a configured destination")
        print("Rejected wildcard, multiple hosts and HTTP in private mode", flush=True)

        for ca, mode in [(None, "blocked"), ("untrusted", "tls"), ("issuer", "signed")]:
            service = network + "-" + mode
            with ExitStack() as scoped:
                engine(
                    "run",
                    "--detach",
                    "--name",
                    service,
                    *plugin_args(folder, network, ca),
                    image,
                )
                scoped.callback(engine, "rm", "-f", service)
                engine("exec", receiver, "python", "-B", "/receiver.py", mode)
                if mode == "signed":
                    engine("restart", service)
                    engine("exec", receiver, "python", "-B", "/receiver.py", "restart")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as work:
        run(Path(work))
