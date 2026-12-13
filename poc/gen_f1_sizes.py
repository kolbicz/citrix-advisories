#!/usr/bin/env python3
# usage: gen_f1_sizes.py <dir with ca.crt+ca.key> <out dir>   (writes f1small/f1mid/f1big .pem/.key)
"""Client certs of different sizes, CA-signed, padded with a NON-critical private extension."""
import datetime, sys, os
from cryptography import x509
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
ca_dir, out = sys.argv[1], sys.argv[2]
os.makedirs(out, exist_ok=True)
ca_key = serialization.load_pem_private_key(open(f"{ca_dir}/ca.key","rb").read(), None)
ca = x509.load_pem_x509_certificate(open(f"{ca_dir}/ca.crt","rb").read())
now = datetime.datetime.now(datetime.timezone.utc)
for name, pad in [("f1small", 0), ("f1mid", 9000), ("f1big", 24000)]:
    k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    b = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
         .issuer_name(ca.subject).public_key(k.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=30))
         .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False))
    if pad:
        b = b.add_extension(x509.UnrecognizedExtension(x509.ObjectIdentifier("1.3.6.1.4.1.55555.1"),
                            b"\x04\x82" + pad.to_bytes(2, "big") + b"P" * pad), critical=False)
    c = b.sign(ca_key, hashes.SHA256())
    open(f"{out}/{name}.pem","wb").write(c.public_bytes(serialization.Encoding.PEM))
    open(f"{out}/{name}.key","wb").write(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))
    print(name, "DER bytes:", len(c.public_bytes(serialization.Encoding.DER)))
