# Synthetic test data only

Generated locally with [uacrypto v0.0.14](https://pkg.go.dev/github.com/h0rn3t/uacrypto@v0.0.14/pki). The recipient.pk8 file is a disposable public test key, serialized as little-endian Ukrainian PKCS#8. Never use it in a real integration. The three certificates and the signed JSON are fictional. static.p7m uses the originator certificate. dynamic.p7m includes an ephemeral public key. unsigned.p7m tests rejection of plaintext lacking an attached CMS signature.
