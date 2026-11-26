import datetime
import ipaddress
import socket
import ssl
import tempfile
import threading
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID


def generate_self_signed_cert(cert_path: Path, key_path: Path) -> None:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "ET"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "ExampleBank"),
            x509.NameAttribute(NameOID.COMMON_NAME, "localhost"),
        ]
    )
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.DNSName("localhost"),
                    x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
                ]
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    key_path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))


def make_server_context(certfile: str, keyfile: str) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(certfile=certfile, keyfile=keyfile)
    return ctx


def run_demo_server(server_ctx: ssl.SSLContext, stop_event: threading.Event, port_holder: list[int]) -> None:
    raw_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    raw_sock.bind(("127.0.0.1", 0))
    raw_sock.listen(5)
    raw_sock.settimeout(0.2)
    port_holder.append(raw_sock.getsockname()[1])

    with raw_sock:
        while not stop_event.is_set():
            try:
                conn, _ = raw_sock.accept()
            except socket.timeout:
                continue
            with conn:
                try:
                    tls_conn = server_ctx.wrap_socket(conn, server_side=True)
                    with tls_conn:
                        data = tls_conn.recv(1024)
                        if data:
                            tls_conn.sendall(b"TLS 1.3 OK: Transfer endpoint reached")
                except ssl.SSLError:
                    # Expected for TLS 1.2 downgrade or plain HTTP attempts
                    pass


def main() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        cert_file = Path(tmpdir) / "server.crt"
        key_file = Path(tmpdir) / "server.key"
        generate_self_signed_cert(cert_file, key_file)

        server_ctx = make_server_context(str(cert_file), str(key_file))
        stop_event = threading.Event()
        port_holder: list[int] = []

        t = threading.Thread(
            target=run_demo_server, args=(server_ctx, stop_event, port_holder), daemon=True
        )
        t.start()

        while not port_holder:
            pass
        port = port_holder[0]

        try:
            # A) TLS 1.3 client
            client_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            client_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            client_ctx.maximum_version = ssl.TLSVersion.TLSv1_3
            client_ctx.check_hostname = False
            client_ctx.verify_mode = ssl.CERT_NONE

            with socket.create_connection(("127.0.0.1", port), timeout=2) as sock:
                with client_ctx.wrap_socket(sock, server_hostname="localhost") as tls_sock:
                    tls_sock.sendall(b"PING")
                    resp = tls_sock.recv(1024)
                    print(f"A) TLS 1.3 client -> connected: {tls_sock.version()} | {tls_sock.cipher()[0]} | {resp.decode()}")

            # B) TLS 1.2 client (should be refused)
            try:
                tls12_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                tls12_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
                tls12_ctx.maximum_version = ssl.TLSVersion.TLSv1_2
                tls12_ctx.check_hostname = False
                tls12_ctx.verify_mode = ssl.CERT_NONE
                with socket.create_connection(("127.0.0.1", port), timeout=2) as sock:
                    with tls12_ctx.wrap_socket(sock, server_hostname="localhost"):
                        print("B) TLS 1.2 client -> CONNECTED (unexpected)")
            except ssl.SSLError:
                print("B) TLS 1.2 client -> REFUSED")

            # C) Plain HTTP client (no usable TLS response)
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=2) as sock:
                    sock.sendall(b"GET /api/transfers HTTP/1.1\r\nHost: localhost\r\n\r\n")
                    sock.settimeout(0.5)
                    try:
                        data = sock.recv(1024)
                        usable = data.startswith(b"HTTP/")
                    except socket.timeout:
                        usable = False
                    print(f"C) Plain HTTP      -> no usable response: {not usable}")
            except OSError:
                print("C) Plain HTTP      -> no usable response: True")
        finally:
            stop_event.set()
            t.join(timeout=1)


if __name__ == "__main__":
    main()