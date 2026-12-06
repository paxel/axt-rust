"""The TLS peer of tls_resumption.rs: Python's ssl, against which a live connection
of axt-protocol must never resume a TLS session (AXT spec/transports.md, section 4.3).

  client PORT          connects twice to the node on 127.0.0.1:PORT and offers the first
                       session on the second connection.
  server CERT KEY      listens on 127.0.0.1, prints its port, and takes two connections
                       with the certificate CERT and the PKCS#8 key KEY (DER files), with
                       TLS 1.3 tickets on.

Each connection prints `reused=<session_reused>`. Anything else than a TLS 1.3 handshake
with the ALPN id axt/1 ends the script with an error.
"""

import base64
import os
import socket
import ssl
import sys
import tempfile

TIMEOUT = 10


def check(tls):
    if tls.version() != "TLSv1.3":
        sys.exit(f"not TLS 1.3: {tls.version()}")
    if tls.selected_alpn_protocol() != "axt/1":
        sys.exit(f"axt/1 not selected: {tls.selected_alpn_protocol()}")


def read_hello(tls):
    """Reads the node's HELLO, and with it any TLS 1.3 ticket sent before it."""
    if not tls.recv(4096):
        sys.exit("the node sent no HELLO")


def context(purpose):
    ctx = ssl.SSLContext(purpose)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.set_alpn_protocols(["axt/1"])
    return ctx


def client(port):
    ctx = context(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    session = None
    for _ in range(2):
        raw = socket.create_connection(("127.0.0.1", port), timeout=TIMEOUT)
        with ctx.wrap_socket(raw, session=session) as tls:
            check(tls)
            read_hello(tls)
            print(f"reused={tls.session_reused}", flush=True)
            session = tls.session


def pem(label, der):
    lines = base64.encodebytes(der).decode("ascii")
    return f"-----BEGIN {label}-----\n{lines}-----END {label}-----\n"


def server(cert, key):
    ctx = context(ssl.PROTOCOL_TLS_SERVER)
    with open(cert, "rb") as c, open(key, "rb") as k:
        chain = pem("CERTIFICATE", c.read()) + pem("PRIVATE KEY", k.read())
    with tempfile.TemporaryDirectory() as directory:
        path = os.path.join(directory, "chain.pem")
        with open(path, "w", encoding="ascii") as f:
            f.write(chain)
        ctx.load_cert_chain(path)
    with socket.create_server(("127.0.0.1", 0)) as listening:
        listening.settimeout(TIMEOUT)
        print(listening.getsockname()[1], flush=True)
        for _ in range(2):
            raw, _ = listening.accept()
            raw.settimeout(TIMEOUT)
            with ctx.wrap_socket(raw, server_side=True) as tls:
                check(tls)
                read_hello(tls)
                print(f"reused={tls.session_reused}", flush=True)
    print(f"hits={ctx.session_stats()['hits']}", flush=True)


if __name__ == "__main__":
    if sys.argv[1:2] == ["client"] and len(sys.argv) == 3:
        client(int(sys.argv[2]))
    elif sys.argv[1:2] == ["server"] and len(sys.argv) == 4:
        server(sys.argv[2], sys.argv[3])
    else:
        sys.exit(__doc__)
