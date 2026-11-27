// task_e_ecdsa.cpp -- Lab 04, Task E (in class)
//   Part 1: ECDSA (P-256, SHA-256) by hand with BIGNUM + EC_POINT_mul,
//           cross-checked with EVP_DigestSign / EVP_DigestVerify (DER signatures)
//   Part 2: deterministic nonces (RFC 6979) by hand, checked against RFC 6979 A.2.5
//   Part 3: attacks: nonce reuse recovers the private key; (r, n - s) malleability
//   Part 4: in-class exercises 1-4 (wrong s, counter nonce, P-384/SHA-512, low-s)
//
// Build: g++ -std=c++17 -Wall -Wextra task_e_ecdsa.cpp -o task_e -lcrypto
// Run:   ./task_e
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/obj_mac.h>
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

static Bytes digest(const Bytes& m, const EVP_MD* md) {
    Bytes h((size_t)EVP_MD_get_size(md));
    unsigned int len = 0;
    OK1(EVP_Digest(m.data(), m.size(), h.data(), &len, md, nullptr));
    return h;
}
static Bytes sha256(const Bytes& m) { return digest(m, EVP_sha256()); }

// Shared state for computations on one curve
struct Curve { EC_GROUP* g; const BIGNUM* n; BN_CTX* ctx; };
static Curve curveNew(int nid) {
    Curve C{EC_GROUP_new_by_curve_name(nid), nullptr, BN_CTX_new()};
    NOTNULL(C.g); NOTNULL(C.ctx);
    C.n = EC_GROUP_get0_order(C.g);                     // get0: borrowed, lives with the group
    return C;
}
static void curveFree(Curve& C) { EC_GROUP_free(C.g); BN_CTX_free(C.ctx); }

static EC_POINT* pubPoint(const Curve& C, EVP_PKEY* key) {   // Q of an EC key
    unsigned char q[133];
    size_t qLen = 0;
    OK1(EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PUB_KEY, q, sizeof q, &qLen));
    EC_POINT* Q = EC_POINT_new(C.g);
    NOTNULL(Q);
    OK1(EC_POINT_oct2point(C.g, Q, q, qLen, C.ctx));
    return Q;
}

// bits2int: the leftmost bitlen(n) bits of the hash, as an integer (SEC 1, 4.1.3)
static void bits2int(const Curve& C, const Bytes& h, BIGNUM* e) {
    NOTNULL(BN_bin2bn(h.data(), (int)h.size(), e));
    int extra = (int)h.size() * 8 - BN_num_bits(C.n);
    if (extra > 0) OK1(BN_rshift(e, e, extra));
}

// ECDSA by hand
//   Sign(d, M):   e = bits2int(H(M)); k in [1, n-1]; (x1, y1) = kG
//                 r = x1 mod n; s = k^-1 (e + r d) mod n;    (r, s), both != 0
//   Verify(Q, M, r, s): 1 <= r, s < n; w = s^-1; u1 = e w; u2 = r w
//                 X = u1 G + u2 Q; valid iff X != O and x(X) mod n == r
// d and k are secrets: callers set BN_FLG_CONSTTIME on them.
static void ecdsaSignWithK(const Curve& C, const BIGNUM* d, const Bytes& hash,
                           const BIGNUM* k, BIGNUM* r, BIGNUM* s) {
    BnFrame f(C.ctx);
    BIGNUM *e = f.get(), *x1 = f.get(), *kinv = f.get(), *t = f.get();
    EC_POINT* R = EC_POINT_new(C.g);
    NOTNULL(R);
    bits2int(C, hash, e);
    OK1(EC_POINT_mul(C.g, R, k, nullptr, nullptr, C.ctx));        // R = kG
    OK1(EC_POINT_get_affine_coordinates(C.g, R, x1, nullptr, C.ctx));
    OK1(BN_nnmod(r, x1, C.n, C.ctx));                             // r = x1 mod n
    NOTNULL(BN_mod_inverse(kinv, k, C.n, C.ctx));                 // constant time if k has the flag
    OK1(BN_mod_mul(t, r, d, C.n, C.ctx));                         // r d
    OK1(BN_mod_add(t, t, e, C.n, C.ctx));                         // e + r d
    OK1(BN_mod_mul(s, kinv, t, C.n, C.ctx));                      // s = k^-1 (e + r d)
    if (BN_is_zero(r) || BN_is_zero(s)) die("r or s is zero: choose another k");
    BN_clear(kinv); BN_clear(t);                                  // the pool is reused
    EC_POINT_clear_free(R);
}

static void ecdsaSign(const Curve& C, const BIGNUM* d, const Bytes& hash, BIGNUM* r, BIGNUM* s) {
    BIGNUM* k = BN_new();
    NOTNULL(k);
    BN_set_flags(k, BN_FLG_CONSTTIME);
    do { OK1(BN_priv_rand_range(k, C.n)); } while (BN_is_zero(k));   // fresh secret nonce
    ecdsaSignWithK(C, d, hash, k, r, s);
    BN_clear_free(k);
}

static bool ecdsaVerify(const Curve& C, const EC_POINT* Q, const Bytes& hash,
                        const BIGNUM* r, const BIGNUM* s) {
    if (BN_is_zero(r) || BN_is_zero(s) || BN_is_negative(r) || BN_is_negative(s) ||
        BN_cmp(r, C.n) >= 0 || BN_cmp(s, C.n) >= 0) return false;
    BnFrame f(C.ctx);
    BIGNUM *e = f.get(), *w = f.get(), *u1 = f.get(), *u2 = f.get(), *x = f.get();
    EC_POINT* X = EC_POINT_new(C.g);
    NOTNULL(X);
    bits2int(C, hash, e);
    NOTNULL(BN_mod_inverse(w, s, C.n, C.ctx));
    OK1(BN_mod_mul(u1, e, w, C.n, C.ctx));
    OK1(BN_mod_mul(u2, r, w, C.n, C.ctx));
    OK1(EC_POINT_mul(C.g, X, u1, Q, u2, C.ctx));                  // X = u1 G + u2 Q (one call)
    bool ok = false;
    if (!EC_POINT_is_at_infinity(C.g, X)) {
        OK1(EC_POINT_get_affine_coordinates(C.g, X, x, nullptr, C.ctx));
        OK1(BN_nnmod(x, x, C.n, C.ctx));
        ok = BN_cmp(x, r) == 0;
    }
    EC_POINT_free(X);
    return ok;
}

// DER encoding: ECDSA-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }
static Bytes toDer(const BIGNUM* r, const BIGNUM* s) {
    ECDSA_SIG* sig = ECDSA_SIG_new();
    BIGNUM *rc = BN_dup(r), *sc = BN_dup(s);
    NOTNULL(sig); NOTNULL(rc); NOTNULL(sc);
    OK1(ECDSA_SIG_set0(sig, rc, sc));                   // sig now owns rc, sc
    unsigned char* der = nullptr;
    int len = i2d_ECDSA_SIG(sig, &der);
    if (len <= 0) die("i2d_ECDSA_SIG");
    Bytes out(der, der + len);
    OPENSSL_free(der);
    ECDSA_SIG_free(sig);
    return out;
}
// Returns false for malformed DER or trailing bytes.
static bool fromDer(const Bytes& der, BIGNUM* r, BIGNUM* s) {
    const unsigned char* p = der.data();
    ECDSA_SIG* sig = d2i_ECDSA_SIG(nullptr, &p, (long)der.size());
    if (!sig) { ERR_clear_error(); return false; }
    const bool exact = p == der.data() + der.size();
    NOTNULL(BN_copy(r, ECDSA_SIG_get0_r(sig)));          // get0: borrowed pointers
    NOTNULL(BN_copy(s, ECDSA_SIG_get0_s(sig)));
    ECDSA_SIG_free(sig);
    return exact;
}

static Bytes evpSign(EVP_PKEY* key, const Bytes& msg, const EVP_MD* md = EVP_sha256()) {
    EVP_MD_CTX* mctx = EVP_MD_CTX_new();
    NOTNULL(mctx);
    OK1(EVP_DigestSignInit(mctx, nullptr, md, nullptr, key));
    size_t len = 0;
    OK1(EVP_DigestSign(mctx, nullptr, &len, msg.data(), msg.size()));    // maximum size (72)
    Bytes sig(len);
    OK1(EVP_DigestSign(mctx, sig.data(), &len, msg.data(), msg.size()));
    sig.resize(len);                                    // actual DER size: 70..72
    EVP_MD_CTX_free(mctx);
    return sig;
}
static bool evpVerify(EVP_PKEY* key, const Bytes& msg, const Bytes& sig, const EVP_MD* md = EVP_sha256()) {
    EVP_MD_CTX* mctx = EVP_MD_CTX_new();
    NOTNULL(mctx);
    OK1(EVP_DigestVerifyInit(mctx, nullptr, md, nullptr, key));
    bool ok = EVP_DigestVerify(mctx, sig.data(), sig.size(), msg.data(), msg.size()) == 1;
    if (!ok) ERR_clear_error();
    EVP_MD_CTX_free(mctx);
    return ok;
}

// Part 1. ECDSA by hand vs OpenSSL
static void part1(const Curve& C, EVP_PKEY* key, const BIGNUM* d, const EC_POINT* Q) {
    std::printf("== Part 1: ECDSA P-256 / SHA-256 ==\n");
    Bytes M = bytesOf("Transfer 10 BTC to Bob"), h = sha256(M);
    BIGNUM *r = BN_new(), *s = BN_new(), *r2 = BN_new(), *s2 = BN_new(), *zero = BN_new();
    for (BIGNUM* v : {r, s, r2, s2, zero}) NOTNULL(v);

    ecdsaSign(C, d, h, r, s);
    printBnBits("r", r);
    printBnBits("s", s);
    check("our verify accepts our signature", ecdsaVerify(C, Q, h, r, s));
    Bytes der = toDer(r, s);
    printHex("DER", der, 12);
    check("OpenSSL verifies our signature (DER)", evpVerify(key, M, der));

    Bytes evpSig = evpSign(key, M), evpSig2 = evpSign(key, M);
    check("OpenSSL's signature is well-formed DER", fromDer(evpSig, r2, s2));
    check("our verify accepts OpenSSL's signature", ecdsaVerify(C, Q, h, r2, s2));
    check("randomized: two OpenSSL signatures differ", evpSig != evpSig2);
    check("changed message is rejected", !ecdsaVerify(C, Q, sha256(bytesOf("Transfer 99 BTC to Bob")), r, s));
    check("r = 0 and s >= n are rejected before any curve math",
          !ecdsaVerify(C, Q, h, zero, s) && !ecdsaVerify(C, Q, h, r, C.n));
    Bytes trailing = der;
    trailing.push_back(0x00);
    check("DER with a trailing byte is rejected (strict parsing)",
          !fromDer(trailing, r2, s2) && !evpVerify(key, M, trailing));
    std::printf("\n");
    for (BIGNUM* v : {r, s, r2, s2, zero}) BN_free(v);
}

// Part 2. RFC 6979: k = HMAC-DRBG(d, H(M)), case qlen = hlen = 256
static Bytes hmacSha256(const Bytes& key, const Bytes& data) {
    Bytes out(32);
    unsigned int len = 0;
    NOTNULL(HMAC(EVP_sha256(), key.data(), (int)key.size(), data.data(), data.size(), out.data(), &len));
    return out;
}
static BIGNUM* rfc6979Nonce(const Curve& C, const BIGNUM* d, const Bytes& h1) {
    if (BN_num_bits(C.n) != 256 || h1.size() != 32) die("rfc6979Nonce: qlen = hlen = 256 only");
    Bytes x(32), hb(32);
    if (BN_bn2binpad(d, x.data(), 32) != 32) die("int2octets");           // int2octets(d)
    BIGNUM* e = BN_new();
    NOTNULL(e);
    bits2int(C, h1, e);
    OK1(BN_nnmod(e, e, C.n, C.ctx));
    if (BN_bn2binpad(e, hb.data(), 32) != 32) die("bits2octets");         // bits2octets(h1)
    BN_free(e);
    Bytes V(32, 0x01), K(32, 0x00);
    K = hmacSha256(K, cat({V, {0x00}, x, hb})); V = hmacSha256(K, V);
    K = hmacSha256(K, cat({V, {0x01}, x, hb})); V = hmacSha256(K, V);
    for (;;) {
        V = hmacSha256(K, V);                                             // T = V (one block)
        BIGNUM* k = BN_new();
        NOTNULL(k);
        bits2int(C, V, k);
        if (!BN_is_zero(k) && BN_cmp(k, C.n) < 0) {
            OPENSSL_cleanse(x.data(), x.size()); OPENSSL_cleanse(K.data(), K.size());
            BN_set_flags(k, BN_FLG_CONSTTIME);
            return k;
        }
        BN_free(k);
        K = hmacSha256(K, cat({V, {0x00}})); V = hmacSha256(K, V);
    }
}

static void part2Rfc6979(const Curve& C) {
    std::printf("== Part 2: deterministic nonce (RFC 6979, A.2.5) ==\n");
    BIGNUM *d = nullptr, *kExp = nullptr, *rExp = nullptr, *sExp = nullptr;
    if (!BN_hex2bn(&d,    "C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721") ||
        !BN_hex2bn(&kExp, "A6E3C57DD01ABE90086538398355DD4C3B17AA873382B0F24D6129493D8AAD60") ||
        !BN_hex2bn(&rExp, "EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716") ||
        !BN_hex2bn(&sExp, "F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8"))
        die("BN_hex2bn");
    BN_set_flags(d, BN_FLG_CONSTTIME);
    Bytes h = sha256(bytesOf("sample"));
    BIGNUM* k = rfc6979Nonce(C, d, h);
    printBnHex("k", k);
    check("k matches RFC 6979 test vector", BN_cmp(k, kExp) == 0);
    BIGNUM *r = BN_new(), *s = BN_new();
    NOTNULL(r); NOTNULL(s);
    ecdsaSignWithK(C, d, h, k, r, s);
    check("(r, s) match RFC 6979 test vector", BN_cmp(r, rExp) == 0 && BN_cmp(s, sExp) == 0);
    BIGNUM *k1 = rfc6979Nonce(C, d, h), *k2 = rfc6979Nonce(C, d, sha256(bytesOf("test")));
    check("same (d, M) gives the same k (deterministic)", BN_cmp(k, k1) == 0);
    check("a different message gives a different k", BN_cmp(k, k2) != 0);
    std::printf(" (no RNG needed at signing time: the PS3 / Android failures cannot happen)\n\n");
    for (BIGNUM* v : {d, kExp, k, k1, k2}) BN_clear_free(v);
    for (BIGNUM* v : {rExp, sExp, r, s}) BN_free(v);
}

// Part 3. Attacks
// Private key from two signatures whose nonces satisfy k2 = k1 + delta (mod n):
//   s1 k = e1 + r1 d,  s2 (k + delta) = e2 + r2 d
//   =>  d = (s1 e2 - s2 e1 - s1 s2 delta) / (s2 r1 - s1 r2)   (mod n)
// delta = 0 is plain nonce reuse, delta = 1 a "counter" nonce.
static void recoverKey(const Curve& C, const BIGNUM* e1, const BIGNUM* r1, const BIGNUM* s1,
                       const BIGNUM* e2, const BIGNUM* r2, const BIGNUM* s2,
                       unsigned long delta, BIGNUM* d) {
    BnFrame f(C.ctx);
    BIGNUM *num = f.get(), *den = f.get(), *t = f.get();
    OK1(BN_mod_mul(num, s1, e2, C.n, C.ctx));            // s1 e2
    OK1(BN_mod_mul(t, s2, e1, C.n, C.ctx));
    OK1(BN_mod_sub(num, num, t, C.n, C.ctx));            // - s2 e1
    OK1(BN_mod_mul(t, s1, s2, C.n, C.ctx));
    OK1(BN_mul_word(t, delta));
    OK1(BN_mod_sub(num, num, t, C.n, C.ctx));            // - s1 s2 delta
    OK1(BN_mod_mul(den, s2, r1, C.n, C.ctx));            // s2 r1
    OK1(BN_mod_mul(t, s1, r2, C.n, C.ctx));
    OK1(BN_mod_sub(den, den, t, C.n, C.ctx));            // - s1 r2
    NOTNULL(BN_mod_inverse(den, den, C.n, C.ctx));
    OK1(BN_mod_mul(d, num, den, C.n, C.ctx));
}

static void part3Attacks(const Curve& C, EVP_PKEY* key, const BIGNUM* d, const EC_POINT* Q) {
    std::printf("== Part 3: attacks ==\n");
    // (a) Nonce reuse: the same k for two messages
    Bytes h1 = sha256(bytesOf("message one")), h2 = sha256(bytesOf("message two"));
    BIGNUM *k = BN_new(), *r1 = BN_new(), *s1 = BN_new(), *r2 = BN_new(), *s2 = BN_new(), *e1 = BN_new(),
           *e2 = BN_new(), *num = BN_new(), *den = BN_new(), *kRec = BN_new(), *dRec = BN_new(),
           *dGen = BN_new(), *t = BN_new();
    for (BIGNUM* v : {k, r1, s1, r2, s2, e1, e2, num, den, kRec, dRec, dGen, t}) NOTNULL(v);
    BN_set_flags(k, BN_FLG_CONSTTIME);
    do { OK1(BN_priv_rand_range(k, C.n)); } while (BN_is_zero(k));
    ecdsaSignWithK(C, d, h1, k, r1, s1);
    ecdsaSignWithK(C, d, h2, k, r2, s2);                 // same k reused
    check("both signatures share r (the reuse is visible)", BN_cmp(r1, r2) == 0);
    bits2int(C, h1, e1);
    bits2int(C, h2, e2);
    // s1 - s2 = k^-1 (e1 - e2)  =>  k = (e1 - e2) / (s1 - s2)
    OK1(BN_mod_sub(num, e1, e2, C.n, C.ctx));
    OK1(BN_mod_sub(den, s1, s2, C.n, C.ctx));
    NOTNULL(BN_mod_inverse(den, den, C.n, C.ctx));
    OK1(BN_mod_mul(kRec, num, den, C.n, C.ctx));
    // s1 = k^-1 (e1 + r d)  =>  d = (s1 k - e1) / r
    OK1(BN_mod_mul(t, s1, kRec, C.n, C.ctx));
    OK1(BN_mod_sub(t, t, e1, C.n, C.ctx));
    NOTNULL(BN_mod_inverse(den, r1, C.n, C.ctx));
    OK1(BN_mod_mul(dRec, t, den, C.n, C.ctx));
    check("attacker recovers k", BN_cmp(kRec, k) == 0);
    check("attacker recovers the private key d", BN_cmp(dRec, d) == 0);
    EC_POINT* Qrec = EC_POINT_new(C.g);
    NOTNULL(Qrec);
    OK1(EC_POINT_mul(C.g, Qrec, dRec, nullptr, nullptr, C.ctx));
    check("d_recovered * G == Q", EC_POINT_cmp(C.g, Qrec, Q, C.ctx) == 0);
    recoverKey(C, e1, r1, s1, e2, r2, s2, 0, dGen);
    check("general formula (delta = 0) gives the same d", BN_cmp(dGen, d) == 0);

    // (b) Malleability: (r, n - s) is also valid
    Bytes M = bytesOf("Transfer 10 BTC to Bob");
    BIGNUM *r = BN_new(), *s = BN_new(), *sNeg = BN_new();
    NOTNULL(r); NOTNULL(s); NOTNULL(sNeg);
    Bytes orig = evpSign(key, M);
    if (!fromDer(orig, r, s)) die("fromDer");
    OK1(BN_sub(sNeg, C.n, s));
    Bytes twin = toDer(r, sNeg);
    check("(r, n - s) also verifies in OpenSSL", evpVerify(key, M, twin));
    check("... and it is a different byte string", twin != orig);
    std::printf(" -> a second valid signature without the key: signatures are not unique IDs\n");
    std::printf("    (Bitcoin requires low-s: s <= n/2)\n\n");
    for (BIGNUM* v : {k, kRec, dRec, dGen}) BN_clear_free(v);
    for (BIGNUM* v : {r1, s1, r2, s2, e1, e2, num, den, t, r, s, sNeg}) BN_free(v);
    EC_POINT_free(Qrec);
}

// Part 4. In-class exercises
static bool normalizeLowS(const Curve& C, BIGNUM* s) {   // s -> n - s when s > n/2
    BIGNUM* half = BN_dup(C.n);
    NOTNULL(half);
    OK1(BN_rshift1(half, half));                         // floor(n / 2)
    const bool high = BN_cmp(s, half) > 0;
    if (high) OK1(BN_sub(s, C.n, s));
    BN_free(half);
    return high;
}

static void part4Exercises(const Curve& C, EVP_PKEY* key, const BIGNUM* d, const EC_POINT* Q) {
    std::printf("== Part 4: in-class exercises ==\n");
    BIGNUM *k = BN_new(), *k2 = BN_new(), *r = BN_new(), *s = BN_new(), *e = BN_new(), *t = BN_new(),
           *kinv = BN_new(), *r1 = BN_new(), *s1 = BN_new(), *r2 = BN_new(), *s2 = BN_new(),
           *e1 = BN_new(), *e2 = BN_new(), *dRec = BN_new();
    for (BIGNUM* v : {k, k2, r, s, e, t, kinv, r1, s1, r2, s2, e1, e2, dRec}) NOTNULL(v);
    BN_set_flags(k, BN_FLG_CONSTTIME);
    BN_set_flags(k2, BN_FLG_CONSTTIME);

    // Ex 1: s' = k^-1 (e - r d) does not verify
    Bytes h = sha256(bytesOf("exercise"));
    do { OK1(BN_priv_rand_range(k, C.n)); } while (BN_is_zero(k));
    ecdsaSignWithK(C, d, h, k, r, s);
    bits2int(C, h, e);
    NOTNULL(BN_mod_inverse(kinv, k, C.n, C.ctx));
    OK1(BN_mod_mul(t, r, d, C.n, C.ctx));
    OK1(BN_mod_sub(t, e, t, C.n, C.ctx));
    OK1(BN_mod_mul(t, kinv, t, C.n, C.ctx));             // wrong s
    check("ex1: correct s verifies, s' = k^-1 (e - r d) does not",
          ecdsaVerify(C, Q, h, r, s) && !ecdsaVerify(C, Q, h, r, t));

    // Ex 2: counter nonce k2 = k1 + 1
    Bytes h1 = sha256(bytesOf("counter one")), h2 = sha256(bytesOf("counter two"));
    NOTNULL(BN_copy(k2, k));
    OK1(BN_add_word(k2, 1));
    OK1(BN_nnmod(k2, k2, C.n, C.ctx));
    ecdsaSignWithK(C, d, h1, k, r1, s1);
    ecdsaSignWithK(C, d, h2, k2, r2, s2);
    bits2int(C, h1, e1);
    bits2int(C, h2, e2);
    recoverKey(C, e1, r1, s1, e2, r2, s2, 1, dRec);
    std::printf(" ex2: r1 != r2 (%s), but d = (s1 e2 - s2 e1 - s1 s2) / (s2 r1 - s1 r2)\n",
                BN_cmp(r1, r2) ? "reuse not visible" : "same r");
    check("ex2: counter nonce k2 = k1 + 1 also leaks d", BN_cmp(dRec, d) == 0);

    // Ex 3: P-384 with SHA-512 -> bits2int keeps the leftmost 384 bits
    Curve C384 = curveNew(NID_secp384r1);
    EVP_PKEY* k384 = EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-384");
    NOTNULL(k384);
    EC_POINT* Q384 = pubPoint(C384, k384);
    Bytes M = bytesOf("P-384 / SHA-512 message"), h512 = digest(M, EVP_sha512());
    BIGNUM *eL = BN_new(), *full = BN_new(), *eMod = BN_new(), *rr = BN_new(), *ss = BN_new();
    for (BIGNUM* v : {eL, full, eMod, rr, ss}) NOTNULL(v);
    bits2int(C384, h512, eL);
    NOTNULL(BN_bin2bn(h512.data(), (int)h512.size(), full));
    OK1(BN_rshift(full, full, 512 - 384));
    check("ex3: bits2int(SHA-512) on P-384 == H >> 128 (leftmost 384 bits)", BN_cmp(eL, full) == 0);
    Bytes sig384 = evpSign(k384, M, EVP_sha512());
    if (!fromDer(sig384, rr, ss)) die("fromDer");
    check("ex3: our verify (P-384, SHA-512) accepts OpenSSL's signature", ecdsaVerify(C384, Q384, h512, rr, ss));
    NOTNULL(BN_bin2bn(h512.data(), (int)h512.size(), eMod));
    OK1(BN_nnmod(eMod, eMod, C384.n, C384.ctx));
    check("ex3: H mod n != bits2int(H) (reducing instead of truncating is wrong)", BN_cmp(eMod, eL) != 0);
    printHex("DER (P-384)", sig384, 12);

    // Ex 4: low-s normalisation over 100 signatures
    BIGNUM* half = BN_dup(C.n);
    NOTNULL(half);
    OK1(BN_rshift1(half, half));
    int changed = 0;
    bool allLow = true, allVerify = true;
    Bytes msg = bytesOf("low-s message");
    for (int i = 0; i < 100; ++i) {
        if (!fromDer(evpSign(key, msg), r, s)) die("fromDer");
        if (normalizeLowS(C, s)) ++changed;
        allLow &= BN_cmp(s, half) <= 0;
        allVerify &= evpVerify(key, msg, toDer(r, s));
    }
    std::printf(" ex4: 100 signatures, %d had high s and were flipped to n - s\n", changed);
    check("ex4: every normalised signature has s <= n/2", allLow);
    check("ex4: every normalised signature still verifies", allVerify);
    std::printf("\n");

    for (BIGNUM* v : {k, k2, kinv, dRec}) BN_clear_free(v);
    for (BIGNUM* v : {r, s, e, t, r1, s1, r2, s2, e1, e2, eL, full, eMod, rr, ss, half}) BN_free(v);
    EC_POINT_free(Q384); EVP_PKEY_free(k384); curveFree(C384);
}

int main() {
    Curve C = curveNew(NID_X9_62_prime256v1);
    EVP_PKEY* key = EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256");
    NOTNULL(key);
    BIGNUM* d = nullptr;
    OK1(EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_PRIV_KEY, &d));
    BN_set_flags(d, BN_FLG_CONSTTIME);                  // secret scalar
    EC_POINT* Q = pubPoint(C, key);

    part1(C, key, d, Q);
    part2Rfc6979(C);
    part3Attacks(C, key, d, Q);
    part4Exercises(C, key, d, Q);

    EC_POINT_free(Q); BN_clear_free(d); EVP_PKEY_free(key); curveFree(C);
    return finish();
}
