import datetime
import os
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
WS = os.environ.get("NS_LAB_DIR", os.path.dirname(os.path.abspath(__file__)))  # dir holding the lab certs/keys
ca_key=serialization.load_pem_private_key(open(f"{WS}/ca.key","rb").read(),None)
ca=x509.load_pem_x509_certificate(open(f"{WS}/ca.crt","rb").read())
def mk(name, critical):
    k=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    sub=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now=datetime.datetime.now(datetime.timezone.utc)
    b=(x509.CertificateBuilder().subject_name(sub).issuer_name(ca.subject)
       .public_key(k.public_key()).serial_number(x509.random_serial_number())
       .not_valid_before(now-datetime.timedelta(days=1)).not_valid_after(now+datetime.timedelta(days=30))
       .add_extension(x509.UnrecognizedExtension(x509.ObjectIdentifier("1.2.3.4.5.6.7"), b"\x04\x05hello"), critical=critical))
    c=b.sign(ca_key, hashes.SHA256())
    open(f"{WS}/{name}.pem","wb").write(c.public_bytes(serialization.Encoding.PEM))
    open(f"{WS}/{name}.key","wb").write(k.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.TraditionalOpenSSL,serialization.NoEncryption()))
    print(name,"critical=%s"%critical,"->",f"{WS}/{name}.pem")
mk("f5crit", True)
mk("f5noncrit", False)
