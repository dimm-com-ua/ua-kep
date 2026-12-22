# Offline trust fixtures

The six public DER certificates (*.cer) are from the [CZO certificate bundle](https://czo.gov.ua/download/certificates/CACertificates.p7b). The r0 and r1 pairs cover NBU DSTU with Kupyna and GOST respectively. The r3 and r4 roots cover ECDSA and RSA. They are test inputs and are never added to an application store by default.

The remaining binary files were generated locally with OpenSSL using an isolated synthetic RSA CA. It issued a P-384 signer with synthetic QC statements and a P-256 TSA certificate using RSA-PSS/SHA-384. original.p7s signs ../message.bin. stamp.der is a CMS timestamp token for the signature bytes. The OCSP files include good and revoked test responses. list.crl is a signed full CRL. No private key is distributed.
