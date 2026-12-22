// Build with the vendor's UNIX EUSignCP.h and EUSignCP.cpp.
// Keep the vendor function table and its version-specific layout on this side.
#include <climits>
#include "EUSignCP.h"

static PEU_INTERFACE sdk = nullptr;

extern "C" unsigned long ua_kep_init() {
    if (!EULoad()) return ULONG_MAX;
    sdk = EUGetInterface();
    if (!sdk) {
        EUUnload();
        return ULONG_MAX;
    }
    sdk->SetUIMode(0);
    auto code = sdk->Initialize();
    if (code) {
        sdk = nullptr;
        EUUnload();
    }
    return code;
}

extern "C" void ua_kep_close() {
    sdk->ResetPrivateKey();
    sdk->Finalize();
    sdk = nullptr;
    EUUnload();
}

extern "C" unsigned long ua_kep_read_key(unsigned char *key, unsigned long size, char *password) {
    sdk->ResetPrivateKey();
    EU_CERT_OWNER_INFO info{};
    auto code = sdk->ReadPrivateKeyBinary(key, size, password, &info);
    if (!code) sdk->FreeCertOwnerInfo(&info);
    return code;
}

extern "C" unsigned long ua_kep_sign(unsigned char *data, unsigned long size,
                                     unsigned char **out, unsigned long *len) {
    return sdk->SignData(data, size, nullptr, out, len);
}

extern "C" void ua_kep_free(unsigned char *out) {
    sdk->FreeMemory(out);
}

extern "C" unsigned long ua_kep_verify(unsigned char *data, unsigned long size,
                                       unsigned char *sig, unsigned long len) {
    EU_SIGN_INFO info{};
    auto code = sdk->VerifyData(data, size, nullptr, sig, len, &info);
    if (!code) sdk->FreeSignInfo(&info);
    return code;
}
