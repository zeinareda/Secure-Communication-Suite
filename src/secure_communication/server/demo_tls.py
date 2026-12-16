"""Generate a local demo CA certificate and a server identity for localhost."""

import os
from pathlib import Path
import shutil
import subprocess
import tempfile


def create_demo_certificates(destination: Path) -> None:
    if destination.exists():
        raise FileExistsError(f"TLS directory already exists: {destination}")
    openssl = shutil.which("openssl")
    if not openssl and os.name == "nt":
        git = shutil.which("git")
        if git:
            bundled = Path(git).resolve().parents[1] / "usr/bin/openssl.exe"
            if bundled.is_file():
                openssl = str(bundled)
    if not openssl:
        raise RuntimeError("Install OpenSSL or Git for Windows to generate demo certificates")

    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=destination.parent) as temp:
        work = Path(temp)
        bundle = work / "bundle"
        bundle.mkdir(mode=0o700)

        def run(*args):
            subprocess.run([openssl, *args], cwd=work, check=True, stdout=subprocess.DEVNULL)

        run("req", "-new", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256", "-days", "365",
            "-subj", "/CN=Secure Communication Demo CA", "-keyout", "ca.key", "-out", "bundle/ca.pem",
            "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            "-addext", "subjectKeyIdentifier=hash")
        run("req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=localhost",
            "-keyout", "bundle/server.key", "-out", "server.csr")
        (work / "extensions.cnf").write_text(
            "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n"
            "extendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost\n"
            "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n", encoding="ascii",
        )
        run("x509", "-req", "-in", "server.csr", "-CA", "bundle/ca.pem", "-CAkey", "ca.key",
            "-CAcreateserial", "-sha256", "-days", "90", "-extfile", "extensions.cnf",
            "-out", "bundle/server.pem")
        bundle.rename(destination)


if __name__ == "__main__":
    create_demo_certificates(Path("local/tls"))
