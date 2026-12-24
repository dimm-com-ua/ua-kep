"""Independent check of a PDF with two signatures streamed by the Rust integration test."""
import io
import sys

from asn1crypto import x509
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign.validation import validate_pdf_signature
from pyhanko_certvalidator import ValidationContext

with open("tests/data/test.cer", "rb") as fixture:
    root = x509.Certificate.load(fixture.read())

reader = PdfFileReader(io.BytesIO(sys.stdin.buffer.read()))
found = []
for signature in reader.embedded_signatures:
    context = ValidationContext(trust_roots=[root], allow_fetching=False)
    status = validate_pdf_signature(signature, signer_validation_context=context)
    if not status.intact or not status.valid:
        raise AssertionError("pyHanko rejected a signature")
    found.append((status.coverage.name, status.modification_level.name))
if found != [("ENTIRE_REVISION", "FORM_FILLING"), ("ENTIRE_FILE", "NONE")]:
    raise AssertionError(f"unexpected coverage {found}")
