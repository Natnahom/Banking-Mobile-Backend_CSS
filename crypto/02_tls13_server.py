"""Task 2.2 - TLS 1.3-only server (production gateway: Nginx, see nginx_tls13.conf)."""
import socket
import ssl

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.minimum_version = ssl.TLSVersion.TLSv1_3     # TLS 1.2 and below are refused
ctx.maximum_version = ssl.TLSVersion.TLSv1_3
ctx.load_cert_chain("server.crt", "server.key")

if __name__ == "__main__":
    HOST = "127.0.0.1"                           # DMZ gateway address in deployment
    with socket.create_server((HOST, 8443)) as srv, \
            ctx.wrap_socket(srv, server_side=True) as tls:
        conn, addr = tls.accept()
        print(addr, conn.version(), conn.cipher()[0])
