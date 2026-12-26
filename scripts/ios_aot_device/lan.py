"""Short-lived private TLS identity and authenticated iPad observations."""

from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import ipaddress
import json
import re
import secrets
import threading
from urllib.parse import urlsplit
import uuid

from first_party_tls import validate_ca
import p4_lifecycle as p4


def address(host):
    ip = ipaddress.IPv4Address(host)
    if not any(ip in ipaddress.ip_network(n) for n in
               ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')):
        raise ValueError('Specify the Mac’s private LAN IPv4 address')
    return str(ip)


def issue_tls(work, host):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    now = datetime.now(timezone.utc)
    ca_key, key = (ec.generate_private_key(ec.SECP256R1()) for _ in range(2))
    issuer = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, 'Disposable iPad benchmark CA')])

    def certificate(name, public, ca):
        return (x509.CertificateBuilder().issuer_name(issuer).subject_name(name)
                .public_key(public).serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=1))
                .add_extension(x509.BasicConstraints(ca, None), critical=True)
                .add_extension(x509.SubjectKeyIdentifier.from_public_key(public), critical=False)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
                               critical=False)
                .add_extension(x509.KeyUsage(not ca, False, False, False, False, ca, ca, None, None),
                               critical=True))

    # Discard the CA private key. Only this service's leaf can use the embedded trust.
    ca = certificate(issuer, ca_key.public_key(), True).sign(ca_key, hashes.SHA256())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, address(host))])
    ips = [x509.IPAddress(ipaddress.IPv4Address(ip)) for ip in (host, '127.0.0.1')]
    leaf = (certificate(name, key.public_key(), False)
            .add_extension(x509.SubjectAlternativeName(ips), critical=False)
            .add_extension(x509.ExtendedKeyUsage([x509.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .sign(ca_key, hashes.SHA256()))
    pem = serialization.Encoding.PEM
    files = {'ip-leaf.pem': leaf.public_bytes(pem),
             'ip-leaf-key.pem': key.private_bytes(pem, serialization.PrivateFormat.PKCS8,
                                                 serialization.NoEncryption()),
             'update-ca.pem': ca.public_bytes(pem), 'update-ca.der': ca.public_bytes(serialization.Encoding.DER)}
    validate_ca(p4.b64(files['update-ca.der']), now)
    for path, data in files.items():
        p4.write_private(work / path, data)
    return {path: work / path for path in files}


class Launch:
    def __init__(self, label, action, provision=None):
        self.token = secrets.token_urlsafe(32)
        self.request = dict(run=str(uuid.uuid4()), label=label, action=action)
        if provision:
            self.request['provision'] = provision
        self.lock = threading.Lock()
        self.issued = False
        self.ready = threading.Event()
        self.result = None

    def receive(self, path, authorization, data):
        with self.lock:
            if self.ready.is_set() or not hmac.compare_digest(authorization, 'Bearer ' + self.token):
                return 403, {}
            if path == '/bench/action' and data == {} and not self.issued:
                self.issued = True
                return 200, self.request
            if (self.issued and path == '/bench/result' and isinstance(data, dict)
                    and data.get('label') == self.request['label'] and isinstance(data.get('result'), dict)
                    and data['result'].get('run') == self.request['run']
                    and data['result'].get('action') == self.request['action']):
                self.result = data['result']
                self.ready.set()
                return 200, {}
            return 400, {}


class DeviceProxy(p4.Proxy):
    timeout = 30

    def forward(self):
        path = urlsplit(self.path).path
        if path in ('/bench/action', '/bench/result'):
            launch = self.server.launch
            try:
                length = int(self.headers.get('Content-Length', '0'))
                if (self.command != 'POST' or launch is None or self.headers.get('Transfer-Encoding')
                        or not 0 < length <= 1024 * 1024):
                    self.send_bytes(400, b'{}')
                    return
                status, response = launch.receive(path, self.headers.get('Authorization', ''),
                                                  json.loads(self.rfile.read(length)))
                self.send_bytes(status, p4.wire.canonical_json(response))
            except (ValueError, TypeError):
                self.send_bytes(400, b'{}')
            return
        # The Mac publishes via the same pinned origin. Only updater routes are public on the LAN.
        device_route = (path in (p4.BIND, p4.CHECK, p4.CHALLENGE, p4.REDEEM, p4.AUTHORITY, p4.EVENTS)
                        or re.fullmatch(r'/storage/dl/releases/immutable-v3/(deliveries|transports)/[a-f0-9]{64}', path))
        local_publisher = self.client_address[0] == self.server.server_address[0]
        if self.server.offline or not (local_publisher or device_route):
            self.send_bytes(403, b'{}')
            return
        super().forward()

    do_GET = do_HEAD = do_POST = do_PUT = do_PATCH = do_DELETE = forward

    def stream_response(self, response, traffic, delivery):
        if not delivery or traffic.mutation != 'corrupt-delivery' or response.status != 200:
            return super().stream_response(response, traffic, delivery)
        original = hashlib.sha256()
        altered = hashlib.sha256()
        size = 0
        while block := response.read(128 * 1024):
            original.update(block)
            if not size:
                block = bytes([block[0] ^ 1]) + block[1:]
            size += len(block)
            altered.update(block)
            self.wfile.write(block)
        # Chunked deliveries end at the terminating chunk without a declared length.
        length = response.getheader('Content-Length')
        if size and (length is None or (re.fullmatch(r'[0-9]+', length) and length.lstrip('0') == str(size))):
            traffic.corruption = dict(original=original.hexdigest(), altered=altered.hexdigest(), size=size)
