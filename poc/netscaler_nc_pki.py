"""Generate a name-constrained test PKI for NetScaler client-cert validation.

root CA -> intermediate CA with critical nameConstraints
  permitted directoryName: O=Partner
leaves:
  nc_leaf_bad  : CN=root, O=Evil        (violates the directoryName constraint)
  nc_leaf_good : CN=alice, O=Partner    (inside the permitted subtree)
  nc_leaf_dns  : CN=bob, O=Partner, SAN DNS victim.example (violates a DNS constraint variant)
"""
import datetime, os
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "work", "ncpki")
os.makedirs(OUT, exist_ok=True)
NOW = datetime.datetime.now(datetime.timezone.utc)
NB = NOW - datetime.timedelta(minutes=5)
NA = NOW + datetime.timedelta(days=730)


def key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def name(**kw):
    oids = {"CN": NameOID.COMMON_NAME, "O": NameOID.ORGANIZATION_NAME,
            "OU": NameOID.ORGANIZATIONAL_UNIT_NAME, "C": NameOID.COUNTRY_NAME}
    return x509.Name([x509.NameAttribute(oids[k], v) for k, v in kw.items()])


def save(n, obj, is_key=False):
    p = os.path.join(OUT, n)
    if is_key:
        p += ".key"
        data = obj.private_bytes(serialization.Encoding.PEM,
                                 serialization.PrivateFormat.TraditionalOpenSSL,
                                 serialization.NoEncryption())
    else:
        p += ".pem"
        data = obj.public_bytes(serialization.Encoding.PEM)
    open(p, "wb").write(data)
    return p


def ca(name_obj, pub, issuer_name, issuer_key, *, pathlen=None, nc=None):
    b = (x509.CertificateBuilder()
         .subject_name(name_obj).issuer_name(issuer_name)
         .public_key(pub).serial_number(x509.random_serial_number())
         .not_valid_before(NB).not_valid_after(NA)
         .add_extension(x509.BasicConstraints(ca=True, path_length=pathlen), critical=True)
         .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False,
                                      key_encipherment=False, data_encipherment=False,
                                      key_agreement=False, key_cert_sign=True, crl_sign=True,
                                      encipher_only=False, decipher_only=False), critical=True)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(pub), critical=False))
    if nc is not None:
        b = b.add_extension(nc, critical=True)
    return b.sign(issuer_key, hashes.SHA256())


def leaf(subj, pub, issuer_name, issuer_key, *, san=None, eku=True):
    b = (x509.CertificateBuilder()
         .subject_name(subj).issuer_name(issuer_name)
         .public_key(pub).serial_number(x509.random_serial_number())
         .not_valid_before(NB).not_valid_after(NA)
         .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
         .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False,
                                      key_encipherment=True, data_encipherment=False,
                                      key_agreement=False, key_cert_sign=False, crl_sign=False,
                                      encipher_only=False, decipher_only=False), critical=True)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(pub), critical=False)
         .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()),
                        critical=False))
    if eku:
        b = b.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
    if san is not None:
        b = b.add_extension(x509.SubjectAlternativeName(san), critical=False)
    return b.sign(issuer_key, hashes.SHA256())


# --- root ---
root_k = key()
root_n = name(CN="NC Test Root CA", O="NSLab", C="DE")
root_c = ca(root_n, root_k.public_key(), root_n, root_k)
save("nc_root", root_k, True)
save("nc_root", root_c)

# --- constrained intermediate: permitted directoryName O=Partner ---
int_k = key()
int_n = name(CN="NC Partner Sub CA", O="Partner", C="DE")
int_c = ca(int_n, int_k.public_key(), root_n, root_k, pathlen=0,
           nc=x509.NameConstraints(permitted_subtrees=[x509.DirectoryName(name(O="Partner"))],
                                   excluded_subtrees=None))
save("nc_int", int_k, True)
save("nc_int", int_c)

# --- violating leaf: subject outside O=Partner ---
bad_k = key()
bad_c = leaf(name(O="Evil", CN="root"), bad_k.public_key(), int_n, int_k)
save("nc_leaf_bad", bad_k, True)
save("nc_leaf_bad", bad_c)

# --- permitted control leaf ---
good_k = key()
good_c = leaf(name(O="Partner", CN="alice"), good_k.public_key(), int_n, int_k)
save("nc_leaf_good", good_k, True)
save("nc_leaf_good", good_c)

# --- DNS-constraint variant: permitted DNS .partner.example, leaf DNS victim.example ---
int2_k = key()
int2_n = name(CN="NC DNS Sub CA", O="Partner", C="DE")
int2_c = ca(int2_n, int2_k.public_key(), root_n, root_k, pathlen=0,
            nc=x509.NameConstraints(permitted_subtrees=[x509.DNSName("partner.example")],
                                    excluded_subtrees=None))
save("nc_int_dns", int2_k, True)
save("nc_int_dns", int2_c)
dns_k = key()
dns_c = leaf(name(O="Partner", CN="victimuser"), dns_k.public_key(), int2_n, int2_k,
             san=[x509.DNSName("victim.example")])
save("nc_leaf_dns", dns_k, True)
save("nc_leaf_dns", dns_c)

# --- email-constraint variant: permitted rfc822Name partner.example ---
int3_k = key()
int3_n = name(CN="NC Email Sub CA", O="Partner", C="DE")
int3_c = ca(int3_n, int3_k.public_key(), root_n, root_k, pathlen=0,
            nc=x509.NameConstraints(permitted_subtrees=[x509.RFC822Name("partner.example")],
                                    excluded_subtrees=None))
save("nc_int_email", int3_k, True)
save("nc_int_email", int3_c)
mail_bad_k = key()
mail_bad_c = leaf(name(O="Partner", CN="mailuser"), mail_bad_k.public_key(), int3_n, int3_k,
                  san=[x509.RFC822Name("admin@victim.example")])
save("nc_leaf_email_bad", mail_bad_k, True)
save("nc_leaf_email_bad", mail_bad_c)
mail_good_k = key()
mail_good_c = leaf(name(O="Partner", CN="goodmail"), mail_good_k.public_key(), int3_n, int3_k,
                   san=[x509.RFC822Name("alice@partner.example")])
save("nc_leaf_email_good", mail_good_k, True)
save("nc_leaf_email_good", mail_good_c)

# --- isolation controls: RFC822Name SAN but no email-name-constraint on the issuer ---
mail_dir_k = key()
mail_dir_c = leaf(name(O="Partner", CN="dirmail"), mail_dir_k.public_key(), int_n, int_k,
                  san=[x509.RFC822Name("admin@victim.example")])
save("nc_leaf_mail_under_dir", mail_dir_k, True)
save("nc_leaf_mail_under_dir", mail_dir_c)

mail_root_k = key()
mail_root_c = leaf(name(O="Partner", CN="rootmail"), mail_root_k.public_key(), root_n, root_k,
                   san=[x509.RFC822Name("alice@partner.example")])
save("nc_leaf_mail_direct", mail_root_k, True)
save("nc_leaf_mail_direct", mail_root_c)

# --- client chain bundles (leaf first, then intermediate) ---
for leafn, intn in (("nc_leaf_bad", "nc_int"), ("nc_leaf_good", "nc_int"),
                    ("nc_leaf_dns", "nc_int_dns"),
                    ("nc_leaf_email_bad", "nc_int_email"),
                    ("nc_leaf_email_good", "nc_int_email"),
                    ("nc_leaf_mail_under_dir", "nc_int")):
    data = open(os.path.join(OUT, leafn + ".pem"), "rb").read() + \
           open(os.path.join(OUT, intn + ".pem"), "rb").read()
    open(os.path.join(OUT, leafn + "_chain.pem"), "wb").write(data)

print("wrote", OUT)
for f in sorted(os.listdir(OUT)):
    print(" ", f)

