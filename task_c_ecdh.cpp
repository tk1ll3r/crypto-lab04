// task_c_ecdh.cpp -- Lab 04, Task C (in class)
//   Part 1: ECDH by hand (Z = x(d_A * Q_B)) vs EVP_PKEY_derive on P-256 and P-384
//   Part 2: X25519 Montgomery ladder by hand (RFC 7748) vs EVP_PKEY_derive,
//           checked against the RFC 7748 test vectors
//   Part 3: ECIES = ephemeral ECDH + HKDF-SHA-256 + AES-256-GCM (lab profile),
//           with a strict header parser and the attacks that validation stops
//   Part 4: in-class exercises 1-2 (clamping, ladder swap trace)
//
// Build: g++ -std=c++17 -Wall -Wextra task_c_ecdh.cpp -o task_c -lcrypto
// Run:   ./task_c
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/objects.h>
#include <openssl/param_build.h>
#include <openssl/params.h>
#include <openssl/rand.h>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <initializer_list>
#include <string>
#include <vector>

// Helpers
// On any OpenSSL failure: print the OpenSSL error queue and stop.
using Bytes = std::vector<unsigned char>;
static int g_failures = 0;

[[noreturn]] static void die(const char* what) {
    std::fprintf(stderr, "FAILED: %s\n", what);
    ERR_print_errors_fp(stderr);
    std::exit(1);
}
// OK1    : functions returning 1 on success (BN_*, EVP_Encrypt*, RAND_bytes, ...)
// OKPOS  : EVP_PKEY_* functions returning > 0 on success
// NOTNULL: functions returning a pointer (NULL means failure)
#define OK1(call)    do { if ((call) != 1) die(#call); } while (0)
#define OKPOS(call)  do { if ((call) <= 0) die(#call); } while (0)
#define NOTNULL(ptr) do { if ((ptr) == nullptr) die(#ptr " is NULL"); } while (0)

[[maybe_unused]] static void printHex(const char* label, const unsigned char* p, size_t n,
                                      size_t maxShown = 24) {
    std::printf(" %-16s", label);
    for (size_t i = 0; i < n && i < maxShown; ++i) std::printf("%02x", p[i]);
    if (n > maxShown) std::printf("... (%zu bytes)", n);
    std::printf("\n");
}
[[maybe_unused]] static void printHex(const char* label, const Bytes& b, size_t maxShown = 24) {
    printHex(label, b.data(), b.size(), maxShown);
}
[[maybe_unused]] static void printBn(const char* label, const BIGNUM* x) {      // decimal
    char* s = BN_bn2dec(x);
    NOTNULL(s);
    std::printf(" %-16s%s\n", label, s);
    OPENSSL_free(s);                            // strings from BN_bn2* need OPENSSL_free
}
[[maybe_unused]] static void printBnBits(const char* label, const BIGNUM* x) {  // long values
    char* s = BN_bn2hex(x);
    NOTNULL(s);
    std::printf(" %-16s%d bits, 0x%.24s...\n", label, BN_num_bits(x), s);
    OPENSSL_free(s);
}
[[maybe_unused]] static void printBnHex(const char* label, const BIGNUM* x) {   // full hex
    char* s = BN_bn2hex(x);
    NOTNULL(s);
    std::printf(" %-16s0x%s\n", label, s);
    OPENSSL_free(s);
}
[[maybe_unused]] static void check(const std::string& name, bool ok) {
    std::printf(" [%s] %s\n", ok ? "PASS" : "FAIL", name.c_str());
    if (!ok) ++g_failures;
}
[[maybe_unused]] static Bytes fromHex(const char* h) {
    Bytes b;
    for (size_t i = 0; h[i] && h[i + 1]; i += 2) {
        char two[3] = {h[i], h[i + 1], 0};
        b.push_back(static_cast<unsigned char>(std::strtoul(two, nullptr, 16)));
    }
    return b;
}
[[maybe_unused]] static Bytes bytesOf(const char* s) { return Bytes(s, s + std::strlen(s)); }
[[maybe_unused]] static Bytes cat(std::initializer_list<Bytes> parts) {
    Bytes r;
    for (const Bytes& p : parts) r.insert(r.end(), p.begin(), p.end());
    return r;
}
// Temporaries from the BN_CTX pool (BN_CTX_start / BN_CTX_get / BN_CTX_end).
// All BN_CTX_get calls come before any other call that uses the same ctx
// (BN_CTX_start(3)). BN_CTX_end runs in the destructor.
struct BnFrame {
    BN_CTX* ctx;
    explicit BnFrame(BN_CTX* c) : ctx(c) { BN_CTX_start(ctx); }
    ~BnFrame() { BN_CTX_end(ctx); }
    BnFrame(const BnFrame&) = delete;
    BnFrame& operator=(const BnFrame&) = delete;
    BIGNUM* get() { BIGNUM* r = BN_CTX_get(ctx); NOTNULL(r); return r; }
};
static int finish() {
    std::printf("%s\n", g_failures ? "SOME CHECKS FAILED" : "ALL CHECKS PASSED");
    return g_failures ? 1 : 0;
}

// curveOrNull: EC curve name, or nullptr for X25519
static EVP_PKEY* genKey(const char* curveOrNull) {
    EVP_PKEY* k = curveOrNull ? EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", curveOrNull)
                              : EVP_PKEY_Q_keygen(nullptr, nullptr, "X25519");
    NOTNULL(k);
    return k;
}

// EVP key agreement: Z = derive(my private key, peer public key).
// validate_peer = 1 makes OpenSSL check the peer key (on curve, in subgroup).
static bool evpDerive(EVP_PKEY* mine, EVP_PKEY* peer, Bytes& Z) {
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_pkey(nullptr, mine, nullptr);
    NOTNULL(ctx);
    OKPOS(EVP_PKEY_derive_init(ctx));
    bool ok = EVP_PKEY_derive_set_peer_ex(ctx, peer, /*validate_peer=*/1) > 0;
    size_t len = 0;
    ok = ok && EVP_PKEY_derive(ctx, nullptr, &len) > 0;            // size
    if (ok) {
        Z.assign(len, 0);
        ok = EVP_PKEY_derive(ctx, Z.data(), &len) > 0;
        Z.resize(len);
    }
    if (!ok) { ERR_clear_error(); OPENSSL_cleanse(Z.data(), Z.size()); Z.clear(); }
    EVP_PKEY_CTX_free(ctx);
    return ok;
}

// Encoded public key: SEC 1 point 04||x||y (EC) or 32 raw bytes (X25519)
static Bytes encodedPub(EVP_PKEY* k) {
    unsigned char* p = nullptr;
    size_t len = EVP_PKEY_get1_encoded_public_key(k, &p);
    if (len == 0) die("EVP_PKEY_get1_encoded_public_key");
    Bytes out(p, p + len);
    OPENSSL_free(p);
    return out;
}

// Inverse of encodedPub; nullptr (error queue cleared) if the bytes are invalid
static EVP_PKEY* pubFromBytes(const char* curveOrNull, const Bytes& enc) {
    if (!curveOrNull) {
        EVP_PKEY* k = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, nullptr, enc.data(), enc.size());
        if (!k) ERR_clear_error();
        return k;
    }
    OSSL_PARAM_BLD* bld = OSSL_PARAM_BLD_new();
    NOTNULL(bld);
    OK1(OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME, curveOrNull, 0));
    OK1(OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_PUB_KEY, enc.data(), enc.size()));
    OSSL_PARAM* params = OSSL_PARAM_BLD_to_param(bld);
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr);
    NOTNULL(params); NOTNULL(ctx);
    OKPOS(EVP_PKEY_fromdata_init(ctx));
    EVP_PKEY* k = nullptr;
    if (EVP_PKEY_fromdata(ctx, &k, EVP_PKEY_PUBLIC_KEY, params) <= 0) { ERR_clear_error(); k = nullptr; }
    EVP_PKEY_CTX_free(ctx); OSSL_PARAM_free(params); OSSL_PARAM_BLD_free(bld);
    return k;
}

// Part 1. ECDH by hand: Z = I2OSP(x(d * Q), field size)
static Bytes myEcdh(EVP_PKEY* mine, EVP_PKEY* peer) {
    char curve[64];
    OK1(EVP_PKEY_get_utf8_string_param(mine, OSSL_PKEY_PARAM_GROUP_NAME, curve, sizeof curve, nullptr));
    BN_CTX* ctx = BN_CTX_new();
    EC_GROUP* g = EC_GROUP_new_by_curve_name(OBJ_txt2nid(curve));
    NOTNULL(ctx); NOTNULL(g);
    BIGNUM* d = nullptr;
    OK1(EVP_PKEY_get_bn_param(mine, OSSL_PKEY_PARAM_PRIV_KEY, &d));
    BN_set_flags(d, BN_FLG_CONSTTIME);                    // secret scalar
    Bytes q = encodedPub(peer);
    EC_POINT *Q = EC_POINT_new(g), *S = EC_POINT_new(g);
    BIGNUM* x = BN_new();
    NOTNULL(Q); NOTNULL(S); NOTNULL(x);
    OK1(EC_POINT_oct2point(g, Q, q.data(), q.size(), ctx));      // validates Q (on curve)
    OK1(EC_POINT_mul(g, S, nullptr, Q, d, ctx));                 // S = d * Q
    if (EC_POINT_is_at_infinity(g, S)) die("shared point is infinity");
    OK1(EC_POINT_get_affine_coordinates(g, S, x, nullptr, ctx));  // only x is needed
    const int fieldBytes = (EC_GROUP_get_degree(g) + 7) / 8;     // 32 (P-256), 48 (P-384)
    Bytes Z((size_t)fieldBytes);
    if (BN_bn2binpad(x, Z.data(), fieldBytes) != fieldBytes) die("I2OSP");
    EC_POINT_clear_free(S); EC_POINT_free(Q); EC_GROUP_free(g);
    BN_clear_free(d); BN_clear_free(x); BN_CTX_free(ctx);
    return Z;
}

static void part1Ecdh() {
    std::printf("== Part 1: ECDH (by hand vs EVP_PKEY_derive) ==\n");
    for (const char* curve : {"P-256", "P-384"}) {
        EVP_PKEY *alice = genKey(curve), *bob = genKey(curve);
        Bytes zA = myEcdh(alice, bob), zB = myEcdh(bob, alice), zE;
        std::string c = curve;
        check(c + ": by hand x(dA*QB) == x(dB*QA)", zA == zB);
        check(c + ": EVP_PKEY_derive gives the same Z", evpDerive(alice, bob, zE) && zE == zA);
        printHex("Z", zA, 8);
        EVP_PKEY_free(alice); EVP_PKEY_free(bob);
    }
    EVP_PKEY *a = genKey("P-256"), *b = genKey("P-384");
    Bytes z;
    check("EVP_PKEY_derive refuses a P-256 / P-384 mix", !evpDerive(a, b, z));
    EVP_PKEY_free(a); EVP_PKEY_free(b);
    std::printf("\n");
}

// Part 2. X25519 by hand (RFC 7748, Section 5): Montgomery ladder on
//   v^2 = u^3 + 486662 u^2 + u over p = 2^255 - 19, u-coordinate only.
// Conditional swap. RFC 7748 uses a constant-time mask; BN_swap under an 'if'
// is NOT constant time and is used here only for clarity.
static void cswap(int swap, BIGNUM* a, BIGNUM* b) { if (swap) BN_swap(a, b); }

// out = X25519(k, u): inputs and output are 32 bytes, little-endian.
// trace != nullptr receives the 255 swap values (exercise 2).
static Bytes myX25519(const Bytes& kIn, const Bytes& uIn, std::vector<int>* trace = nullptr) {
    if (kIn.size() != 32 || uIn.size() != 32) die("X25519 input must be 32 bytes");
    BN_CTX* ctx = BN_CTX_new();
    NOTNULL(ctx);
    Bytes out(32);
    {
        BnFrame f(ctx);                                   // all temporaries first
        BIGNUM *p = f.get(), *k = f.get(), *x1 = f.get(), *x2 = f.get(), *z2 = f.get(),
               *x3 = f.get(), *z3 = f.get(), *a24 = f.get(), *A = f.get(), *AA = f.get(),
               *B = f.get(), *BB = f.get(), *E = f.get(), *C = f.get(), *D = f.get(),
               *DA = f.get(), *CB = f.get(), *t = f.get();
        Bytes kb = kIn, ub = uIn;
        kb[0] &= 248; kb[31] &= 127; kb[31] |= 64;       // clamp the scalar
        ub[31] &= 127;                                   // ignore the top bit of u
        NOTNULL(BN_lebin2bn(kb.data(), 32, k));          // little-endian
        NOTNULL(BN_lebin2bn(ub.data(), 32, x1));
        OPENSSL_cleanse(kb.data(), kb.size());
        OK1(BN_set_word(p, 1)); OK1(BN_lshift(p, p, 255)); OK1(BN_sub_word(p, 19));   // 2^255 - 19
        OK1(BN_nnmod(x1, x1, p, ctx));
        OK1(BN_set_word(a24, 121665));                   // (486662 - 2) / 4
        OK1(BN_one(x2)); BN_zero(z2);                    // (x2:z2) = point at infinity
        NOTNULL(BN_copy(x3, x1)); OK1(BN_one(z3));       // (x3:z3) = u
        int swap = 0;
        for (int i = 254; i >= 0; --i) {
            int bit = BN_is_bit_set(k, i);
            swap ^= bit;
            if (trace) trace->push_back(swap);
            cswap(swap, x2, x3); cswap(swap, z2, z3);
            swap = bit;
            OK1(BN_mod_add(A, x2, z2, p, ctx)); OK1(BN_mod_sqr(AA, A, p, ctx));
            OK1(BN_mod_sub(B, x2, z2, p, ctx)); OK1(BN_mod_sqr(BB, B, p, ctx));
            OK1(BN_mod_sub(E, AA, BB, p, ctx));
            OK1(BN_mod_add(C, x3, z3, p, ctx)); OK1(BN_mod_sub(D, x3, z3, p, ctx));
            OK1(BN_mod_mul(DA, D, A, p, ctx));  OK1(BN_mod_mul(CB, C, B, p, ctx));
            OK1(BN_mod_add(t, DA, CB, p, ctx)); OK1(BN_mod_sqr(x3, t, p, ctx));   // x3 = (DA+CB)^2
            OK1(BN_mod_sub(t, DA, CB, p, ctx)); OK1(BN_mod_sqr(t, t, p, ctx));
            OK1(BN_mod_mul(z3, x1, t, p, ctx));                                   // z3 = x1 (DA-CB)^2
            OK1(BN_mod_mul(x2, AA, BB, p, ctx));                                  // x2 = AA * BB
            OK1(BN_mod_mul(t, a24, E, p, ctx)); OK1(BN_mod_add(t, AA, t, p, ctx));
            OK1(BN_mod_mul(z2, E, t, p, ctx));                                    // z2 = E (AA + a24 E)
        }
        cswap(swap, x2, x3); cswap(swap, z2, z3);
        // result = x2 / z2 = x2 * z2^(p-2)   (z2 = 0 gives 0: the all-zero output)
        NOTNULL(BN_copy(t, p)); OK1(BN_sub_word(t, 2));
        OK1(BN_mod_exp(z2, z2, t, p, ctx));
        OK1(BN_mod_mul(x2, x2, z2, p, ctx));
        if (BN_bn2lebinpad(x2, out.data(), 32) != 32) die("BN_bn2lebinpad");
        BN_clear(k); BN_clear(x2); BN_clear(z2); BN_clear(x3); BN_clear(z3);   // pool is reused
    }
    BN_CTX_free(ctx);
    return out;
}

static Bytes x25519Base() { Bytes u(32, 0); u[0] = 9; return u; }    // base point u = 9
static const char* kAlicePriv = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a";

static void part2X25519() {
    std::printf("== Part 2: X25519 (RFC 7748) ==\n");
    // RFC 7748, Section 6.1
    Bytes aPriv = fromHex(kAlicePriv);
    Bytes bPriv = fromHex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
    Bytes aPubE = fromHex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
    Bytes bPubE = fromHex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
    Bytes zE    = fromHex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
    Bytes aPub = myX25519(aPriv, x25519Base()), bPub = myX25519(bPriv, x25519Base());
    check("by hand: Alice's public key matches RFC 7748", aPub == aPubE);
    check("by hand: Bob's public key matches RFC 7748", bPub == bPubE);
    Bytes z1 = myX25519(aPriv, bPub), z2 = myX25519(bPriv, aPub);
    printHex("shared K", z1, 32);
    check("by hand: both sides get the RFC shared secret", z1 == zE && z2 == zE);

    // RFC 7748, Section 5.2, first test vector
    Bytes k5 = fromHex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
    Bytes u5 = fromHex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
    check("by hand: RFC 7748 5.2 test vector 1",
          myX25519(k5, u5) == fromHex("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"));

    EVP_PKEY* A = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr, aPriv.data(), aPriv.size());
    EVP_PKEY* Bp = pubFromBytes(nullptr, bPubE);
    NOTNULL(A); NOTNULL(Bp);
    Bytes z3;
    check("EVP_PKEY_derive gives the same secret", evpDerive(A, Bp, z3) && z3 == zE);

    // Random keys: hand-written ladder == OpenSSL
    EVP_PKEY *r1 = genKey(nullptr), *r2 = genKey(nullptr);
    Bytes s1(32), zr;
    size_t l = s1.size();
    OK1(EVP_PKEY_get_raw_private_key(r1, s1.data(), &l));
    check("random keys: myX25519 == EVP_PKEY_derive",
          l == 32 && evpDerive(r1, r2, zr) && myX25519(s1, encodedPub(r2)) == zr);
    OPENSSL_cleanse(s1.data(), s1.size());
    EVP_PKEY_free(r1); EVP_PKEY_free(r2);

    // Low-order point u = 0: the result is all zeros, whatever the private key.
    Bytes zero(32, 0);
    check("by hand: X25519(k, 0) = 00...00 (contributes nothing secret)", myX25519(aPriv, zero) == zero);
    EVP_PKEY* bad = pubFromBytes(nullptr, zero);
    NOTNULL(bad);
    check("OpenSSL refuses to derive from the low-order point", !evpDerive(A, bad, z3));
    std::printf("\n");
    EVP_PKEY_free(A); EVP_PKEY_free(Bp); EVP_PKEY_free(bad);
}

// Part 3. ECIES (lab profile LAB03-ECIES-HKDF-SHA256-AES256GCM-v1)
//   Seal(Q_R): ephemeral (e, E = eG); Z = ECDH(e, Q_R)
//              info = label || 0x00 || E || Q_R
//              K = HKDF-SHA256(IKM = Z, salt = empty, info, 32)
//              header = "L3PK" | 01 | mode | 0000 | len(E) (2) | E | nonce (12) | ct_len (8)
//              C, T = AES-256-GCM(K, nonce, AAD = header, plaintext)
//   mode 0x03 = P-256 (E = 65 bytes), 0x04 = X25519 (E = 32 bytes)
static Bytes hkdfSha256(const Bytes& ikm, const Bytes& info, size_t L) {
    EVP_KDF* kdf = EVP_KDF_fetch(nullptr, "HKDF", nullptr);
    NOTNULL(kdf);
    EVP_KDF_CTX* kctx = EVP_KDF_CTX_new(kdf);
    NOTNULL(kctx);
    char digest[] = "SHA256";
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digest, 0),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, (void*)ikm.data(), ikm.size()),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, (void*)info.data(), info.size()),
        OSSL_PARAM_construct_end()};
    Bytes out(L);
    OK1(EVP_KDF_derive(kctx, out.data(), L, params));
    EVP_KDF_CTX_free(kctx); EVP_KDF_free(kdf);
    return out;
}

static Bytes kdfInfo(const Bytes& E, const Bytes& QR) {
    return cat({bytesOf("LAB03-ECIES-HKDF-SHA256-AES256GCM-v1"), Bytes{0x00}, E, QR});
}

// AES-256-GCM, one shot, 12-byte nonce, 16-byte tag. Returns false on tag failure.
static bool aesGcm(bool enc, const Bytes& key, const Bytes& nonce, const Bytes& aad,
                   const Bytes& in, Bytes& out, Bytes& tag) {
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    NOTNULL(ctx);
    OK1(EVP_CipherInit_ex2(ctx, EVP_aes_256_gcm(), key.data(), nonce.data(), enc ? 1 : 0, nullptr));
    int len = 0;
    OK1(EVP_CipherUpdate(ctx, nullptr, &len, aad.data(), (int)aad.size()));   // AAD only
    out.assign(in.size(), 0);
    OK1(EVP_CipherUpdate(ctx, out.data(), &len, in.data(), (int)in.size()));
    int total = len;
    if (!enc) OK1(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16, tag.data()));   // before Final
    bool ok = EVP_CipherFinal_ex(ctx, out.data() + total, &len) == 1;
    if (enc) { tag.assign(16, 0); OK1(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, tag.data())); }
    if (ok) out.resize(total + len);
    else { ERR_clear_error(); OPENSSL_cleanse(out.data(), out.size()); out.clear(); }   // no unverified plaintext
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

static void putU16(Bytes& b, uint16_t v) { b.push_back(v >> 8); b.push_back(v & 0xff); }
static void putU64(Bytes& b, uint64_t v) { for (int s = 56; s >= 0; s -= 8) b.push_back((v >> s) & 0xff); }
static uint64_t getU64(const unsigned char* p) { uint64_t v = 0; for (int i = 0; i < 8; ++i) v = v << 8 | p[i]; return v; }

static Bytes eciesSeal(EVP_PKEY* recipient, const char* curveOrNull, const Bytes& msg) {
    EVP_PKEY* eph = genKey(curveOrNull);                  // fresh ephemeral key
    Bytes Z, E = encodedPub(eph), QR = encodedPub(recipient);
    if (!evpDerive(eph, recipient, Z)) die("derive");
    EVP_PKEY_free(eph);                                   // e is used once and forgotten
    Bytes K = hkdfSha256(Z, kdfInfo(E, QR), 32);
    Bytes nonce(12), C, T;
    OK1(RAND_bytes(nonce.data(), (int)nonce.size()));
    Bytes h = {'L', '3', 'P', 'K', 0x01, (unsigned char)(curveOrNull ? 0x03 : 0x04), 0x00, 0x00};
    putU16(h, (uint16_t)E.size());
    h.insert(h.end(), E.begin(), E.end());
    h.insert(h.end(), nonce.begin(), nonce.end());
    putU64(h, msg.size());
    aesGcm(true, K, nonce, h, msg, C, T);
    OPENSSL_cleanse(Z.data(), Z.size()); OPENSSL_cleanse(K.data(), K.size());
    return cat({h, C, T});
}

// Strict parser: magic, version, mode vs key type, reserved bytes, len(E), ct_len.
static bool eciesOpen(EVP_PKEY* priv, const char* curveOrNull, const Bytes& pkg, Bytes& msg,
                      std::string& why) {
    const unsigned char mode = curveOrNull ? 0x03 : 0x04;
    const size_t elenExp = curveOrNull ? 65 : 32;
    msg.clear();
    if (pkg.size() < 10 || std::memcmp(pkg.data(), "L3PK\x01", 5) != 0) { why = "bad header"; return false; }
    if (pkg[5] != mode || pkg[6] != 0 || pkg[7] != 0) { why = "wrong mode / reserved bytes"; return false; }
    const size_t elen = (size_t)pkg[8] << 8 | pkg[9];
    if (elen != elenExp) { why = "bad len(E)"; return false; }
    const size_t hlen = 10 + elen + 12 + 8;
    if (pkg.size() < hlen + 16) { why = "truncated"; return false; }
    if (getU64(pkg.data() + hlen - 8) != pkg.size() - hlen - 16) { why = "ct_len mismatch"; return false; }
    Bytes E(pkg.begin() + 10, pkg.begin() + 10 + elen);
    Bytes nonce(pkg.begin() + 10 + elen, pkg.begin() + 22 + elen);
    Bytes h(pkg.begin(), pkg.begin() + hlen), C(pkg.begin() + hlen, pkg.end() - 16), T(pkg.end() - 16, pkg.end());
    EVP_PKEY* ephPub = pubFromBytes(curveOrNull, E);     // rejects off-curve points
    if (!ephPub) { why = "invalid ephemeral public key"; return false; }
    Bytes Z;
    bool ok = evpDerive(priv, ephPub, Z);                 // validate_peer = 1
    EVP_PKEY_free(ephPub);
    if (!ok) { why = "key agreement failed"; return false; }
    Bytes K = hkdfSha256(Z, kdfInfo(E, encodedPub(priv)), 32);
    ok = aesGcm(false, K, nonce, h, C, msg, T);
    OPENSSL_cleanse(Z.data(), Z.size()); OPENSSL_cleanse(K.data(), K.size());
    why = ok ? "ok" : "decryption failed";
    return ok;
}

static void part3Ecies() {
    std::printf("== Part 3: ECIES (ephemeral ECDH + HKDF + AES-256-GCM) ==\n");
    Bytes msg = bytesOf("The vault code is 7-3-1-9."), out;
    std::string why;
    struct { const char* curve; const char* name; } modes[] = {{"P-256", "P-256 "}, {nullptr, "X25519"}};
    for (auto& m : modes) {
        const std::string name = m.name;
        EVP_PKEY* bob = genKey(m.curve);
        Bytes pkg = eciesSeal(bob, m.curve, msg), pkg2 = eciesSeal(bob, m.curve, msg);
        std::printf(" %s package: %zu bytes (header %zu + ct %zu + tag 16)\n", m.name,
                    pkg.size(), pkg.size() - msg.size() - 16, msg.size());
        check(name + ": round trip", eciesOpen(bob, m.curve, pkg, out, why) && out == msg);
        check(name + ": two seals differ (fresh ephemeral key)", pkg != pkg2);
        struct Tamper { const char* what; size_t off; };  // offsets counted from the start
        const Tamper tampers[] = {{"flip the mode byte", 5}, {"flip a byte of E", 12},
                                  {"flip a ct byte", pkg.size() - 20}, {"flip a tag byte", pkg.size() - 1}};
        for (const Tamper& t : tampers) {
            Bytes bad = pkg;
            bad[t.off] ^= 0x01;
            bool opened = eciesOpen(bob, m.curve, bad, out, why);
            std::printf("   %-20s -> %s\n", t.what, why.c_str());
            check(name + ": " + t.what + " is rejected", !opened);
        }
        Bytes cut(pkg.begin(), pkg.end() - 30);
        bool opened = eciesOpen(bob, m.curve, cut, out, why);
        std::printf("   %-20s -> %s\n", "truncate 30 bytes", why.c_str());
        check(name + ": truncated package is rejected", !opened);
        EVP_PKEY* eve = genKey(m.curve);
        check(name + ": wrong private key cannot open", !eciesOpen(eve, m.curve, pkg, out, why));
        EVP_PKEY_free(bob); EVP_PKEY_free(eve);
    }
    std::printf("\n");
}

// Part 4. In-class exercises 1-2
static void part4Exercises() {
    std::printf("== Part 4: in-class exercises ==\n");
    // Ex 1: after clamping, k = 2^254 + 8 m  -> a multiple of the cofactor 8
    Bytes kb = fromHex(kAlicePriv);
    kb[0] &= 248; kb[31] &= 127; kb[31] |= 64;
    BIGNUM* k = BN_lebin2bn(kb.data(), 32, nullptr);
    NOTNULL(k);
    check("ex1: clamped scalar is a multiple of 8 (bits 0..2 = 0)", BN_mod_word(k, 8) == 0);
    check("ex1: bit 254 set, bit 255 clear (fixed ladder length)",
          BN_is_bit_set(k, 254) && !BN_is_bit_set(k, 255));
    BN_clear_free(k);

    // Ex 2: the swap sequence of the ladder is a function of the key bits
    std::vector<int> trace;
    myX25519(fromHex(kAlicePriv), x25519Base(), &trace);
    std::printf(" ex2: swap trace (bit 254 -> 0), first 64 steps:\n   ");
    for (size_t i = 0; i < 64 && i < trace.size(); ++i) std::printf("%d", trace[i]);
    int swaps = 0;
    for (int s : trace) swaps += s;
    std::printf("\n   %zu steps, %d with swap = 1: an 'if (bit)' branch would leak this pattern\n",
                trace.size(), swaps);
    check("ex2: ladder runs exactly 255 iterations for every key", trace.size() == 255);
    std::printf("\n");
}

int main() {
    part1Ecdh();
    part2X25519();
    part3Ecies();
    part4Exercises();
    return finish();
}
