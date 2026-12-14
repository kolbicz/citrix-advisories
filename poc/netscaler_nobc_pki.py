"""Self-contained PKI for the missing-basicConstraints finding.

Creates:
  nc2_root          CA (CA:TRUE, keyUsage certSign)
  nc2_int_nobc      keyUsage certSign, NO basicConstraints  <-- the implicit CA
  nc2_leaf_root     CN=root, clientAuth, signed by nc2_int_nobc
  nc2_int_good      CA:TRUE, pathlen:0, keyUsage certSign  (control)
  nc2_leaf_alice    CN=alice, clientAuth, signed by nc2_int_good (control)

Run:  python3 netscaler_nobc_pki.py
Then bind nc2_root.pem as a trusted CA on the vserver and use
netscaler_cert_auth.py with nc2_leaf_root_chain.pem / nc2_leaf_root.key.
"""
import datetime, os
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID

D = os.path.dirname(os.path.abspath(__file__))
NOW = datetime.datetime.now(datetime.timezone.utc)
NB, NA = NOW - datetime.timedelta(minutes=5), NOW + datetime.timedelta(days=730)


def name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def save(fn, cert, k):
    open(os.path.join(D, fn + ".pem"), "wb").write(cert.public_bytes(serialization.Encoding.PEM))
    open(os.path.join(D, fn + ".key"), "wb").write(
        k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                        serialization.NoEncryption()))


def ca(cn, pub, issuer_name, issuer_key, *, bc=True, pathlen=0):
    b = (x509.CertificateBuilder().subject_name(name(cn)).issuer_name(issuer_name)
         .public_key(pub).serial_number(x509.random_serial_number())
         .not_valid_before(NB).not_valid_after(NA)
         .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False,
                                      key_encipherment=False, data_encipherment=False,
                                      key_agreement=False, key_cert_sign=True, crl_sign=True,
                                      encipher_only=False, decipher_only=False), critical=True))
    if bc:
        b = b.add_extension(x509.BasicConstraints(ca=True, path_length=pathlen), critical=True)
    return b.sign(issuer_key, hashes.SHA256())


def leaf(cn, pub, issuer_name, issuer_key):
    return (x509.CertificateBuilder().subject_name(name(cn)).issuer_name(issuer_name)
            .public_key(pub).serial_number(x509.random_serial_number())
            .not_valid_before(NB).not_valid_after(NA)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False,
                                         key_encipherment=True, data_encipherment=False,
                                         key_agreement=False, key_cert_sign=False, crl_sign=False,
                                         encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
            .sign(issuer_key, hashes.SHA256()))


root_k = key()
root_c = ca("nc2_root", root_k.public_key(), name("nc2_root"), root_k, pathlen=1)
save("nc2_root", root_c, root_k)

int_k = key()
int_c = ca("nc2_int_nobc", int_k.public_key(), root_c.subject, root_k, bc=False)
save("nc2_int_nobc", int_c, int_k)

leaf_k = key()
leaf_c = leaf("root", leaf_k.public_key(), int_c.subject, int_k)
save("nc2_leaf_root", leaf_c, leaf_k)
open(os.path.join(D, "nc2_leaf_root_chain.pem"), "wb").write(
    leaf_c.public_bytes(serialization.Encoding.PEM) + int_c.public_bytes(serialization.Encoding.PEM))

intg_k = key()
intg_c = ca("nc2_int_good", intg_k.public_key(), root_c.subject, root_k, bc=True, pathlen=0)
save("nc2_int_good", intg_c, intg_k)
leafg_k = key()
leafg_c = leaf("alice", leafg_k.public_key(), intg_c.subject, intg_k)
save("nc2_leaf_alice", leafg_c, leafg_k)
open(os.path.join(D, "nc2_leaf_alice_chain.pem"), "wb").write(
    leafg_c.public_bytes(serialization.Encoding.PEM) + intg_c.public_bytes(serialization.Encoding.PEM))

print("wrote PKI to", D)
