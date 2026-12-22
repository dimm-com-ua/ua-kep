"""Independent checks of synthetic output streamed by the Rust integration test."""
import io
import sys

import xmlsec
from asn1crypto import x509
from lxml import etree
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign.validation import validate_pdf_signature
from pyhanko_certvalidator import ValidationContext

with open("tests/data/test.cer", "rb") as fixture:
    cert = fixture.read()


def check_xml(data):
    root = etree.fromstring(data)
    xmlsec.tree.add_ids(root, ["Id"])
    ctx = xmlsec.SignatureContext()
    ctx.key = xmlsec.Key.from_memory(cert, xmlsec.KeyFormat.CERT_DER, None)
    ctx.verify(root)


def check_pdf(data):
    reader = PdfFileReader(io.BytesIO(data))
    sig, = reader.embedded_signatures
    ctx = ValidationContext(trust_roots=[x509.Certificate.load(cert)], allow_fetching=False)
    status = validate_pdf_signature(sig, signer_validation_context=ctx)
    return status.intact and status.valid and status.coverage.name == "ENTIRE_FILE"


stream = sys.stdin.buffer
xml = stream.read(int.from_bytes(stream.read(4), "big"))
pdf = stream.read()
check_xml(xml)
try:
    check_xml(xml.replace(b"aGVsbG8=", b"aGVsbGE="))
except xmlsec.VerificationError:
    pass
else:
    raise AssertionError("XMLSec accepted a changed document")
if not check_pdf(pdf) or check_pdf(pdf.replace(b"612", b"613", 1)):
    raise AssertionError("unexpected pyHanko integrity or coverage")
