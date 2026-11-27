// task_f_eddsa.cpp -- Lab 04, Task F (in class)
//   Part 1: Ed25519 (RFC 8032) by hand with BIGNUM on the twisted Edwards curve
//           -x^2 + y^2 = 1 + d x^2 y^2 over p = 2^255 - 19; RFC 8032 tests 1-3
//           and OpenSSL in both directions
//   Part 2: malleability: strict S < L rejects (R, S + L); compare with ECDSA
//   Part 3: all signature algorithms of Lab 04 side by side (sizes and speed)
//   Part 4: in-class exercise 4 (inversions per scalar multiplication)
//
// Build: g++ -std=c++17 -Wall -Wextra -O2 task_f_eddsa.cpp -o task_f -lcrypto
// Run:   ./task_f
#include <openssl/bn.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include <chrono>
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

static Bytes sha512(const Bytes& m) {
    Bytes h(64);
    unsigned int len = 0;
    OK1(EVP_Digest(m.data(), m.size(), h.data(), &len, EVP_sha512(), nullptr));
    return h;
}

// Edwards25519 arithmetic (affine coordinates, for clarity not speed)
struct EPt { BIGNUM *x, *y; };                         // identity = (0, 1)
struct Ed { BIGNUM *p, *d, *L; BN_CTX* ctx; EPt B; };

static EPt newPt() {
    EPt P{BN_new(), BN_new()};
    NOTNULL(P.x); NOTNULL(P.y);
    BN_zero(P.x); OK1(BN_one(P.y));
    return P;
}
static void freePt(EPt& P) { BN_free(P.x); BN_free(P.y); }
static bool samePt(const EPt& P, const EPt& Q) { return BN_cmp(P.x, Q.x) == 0 && BN_cmp(P.y, Q.y) == 0; }

static unsigned long g_inversions = 0;                 // exercise 4

// Complete addition law (a = -1): valid for P == Q and for the identity.
//   x3 = (x1 y2 + x2 y1) / (1 + d x1 x2 y1 y2)
//   y3 = (y1 y2 + x1 x2) / (1 - d x1 x2 y1 y2)
static void edAdd(const Ed& E, EPt& R, const EPt& P, const EPt& Q) {
    BnFrame f(E.ctx);
    BIGNUM *a = f.get(), *b = f.get(), *c = f.get(), *t = f.get(), *x3 = f.get(), *y3 = f.get();
    OK1(BN_mod_mul(a, P.x, Q.y, E.p, E.ctx));
    OK1(BN_mod_mul(b, Q.x, P.y, E.p, E.ctx));
    OK1(BN_mod_add(x3, a, b, E.p, E.ctx));               // x1 y2 + x2 y1
    OK1(BN_mod_mul(a, P.y, Q.y, E.p, E.ctx));
    OK1(BN_mod_mul(b, P.x, Q.x, E.p, E.ctx));
    OK1(BN_mod_add(y3, a, b, E.p, E.ctx));               // y1 y2 + x1 x2
    OK1(BN_mod_mul(c, b, a, E.p, E.ctx));
    OK1(BN_mod_mul(c, c, E.d, E.p, E.ctx));              // c = d x1 x2 y1 y2
    OK1(BN_one(t));
    OK1(BN_mod_add(t, t, c, E.p, E.ctx));                // 1 + c
    NOTNULL(BN_mod_inverse(t, t, E.p, E.ctx));
    OK1(BN_mod_mul(x3, x3, t, E.p, E.ctx));
    OK1(BN_one(t));
    OK1(BN_mod_sub(t, t, c, E.p, E.ctx));                // 1 - c
    NOTNULL(BN_mod_inverse(t, t, E.p, E.ctx));
    OK1(BN_mod_mul(y3, y3, t, E.p, E.ctx));
    g_inversions += 2;
    NOTNULL(BN_copy(R.x, x3)); NOTNULL(BN_copy(R.y, y3));
}
static void edMul(const Ed& E, EPt& R, const BIGNUM* k, const EPt& P) {   // double-and-add
    EPt acc = newPt();
    for (int i = BN_num_bits(k) - 1; i >= 0; --i) {
        edAdd(E, acc, acc, acc);
        if (BN_is_bit_set(k, i)) edAdd(E, acc, acc, P);
    }
    NOTNULL(BN_copy(R.x, acc.x)); NOTNULL(BN_copy(R.y, acc.y));
    freePt(acc);
}

// Encoding (RFC 8032, 5.1.2): 32 bytes little-endian y, top bit = x mod 2
static Bytes encode(const EPt& P) {
    Bytes out(32);
    if (BN_bn2lebinpad(P.y, out.data(), 32) != 32) die("encode");
    if (BN_is_odd(P.x)) out[31] |= 0x80;
    return out;
}
// Decoding (5.1.3): x^2 = (y^2 - 1) / (d y^2 + 1); pick the root with the right parity
static bool decode(const Ed& E, const Bytes& in, EPt& P) {
    if (in.size() != 32) return false;
    Bytes b = in;
    const int sign = b[31] >> 7;
    b[31] &= 0x7F;
    BnFrame f(E.ctx);
    BIGNUM *y = f.get(), *u = f.get(), *v = f.get(), *x = f.get();
    NOTNULL(BN_lebin2bn(b.data(), 32, y));
    if (BN_cmp(y, E.p) >= 0) return false;               // non-canonical y
    OK1(BN_mod_sqr(u, y, E.p, E.ctx));
    OK1(BN_mod_mul(v, u, E.d, E.p, E.ctx));
    OK1(BN_add_word(v, 1));                              // v = d y^2 + 1
    OK1(BN_sub_word(u, 1)); OK1(BN_nnmod(u, u, E.p, E.ctx));   // u = y^2 - 1
    NOTNULL(BN_mod_inverse(v, v, E.p, E.ctx));
    OK1(BN_mod_mul(u, u, v, E.p, E.ctx));                // u = x^2
    if (BN_mod_sqrt(x, u, E.p, E.ctx) == nullptr) { ERR_clear_error(); return false; }
    OK1(BN_mod_sqr(v, x, E.p, E.ctx));                   // always check r^2 == a
    if (BN_cmp(v, u) != 0 || (BN_is_zero(x) && sign)) return false;
    if (BN_is_odd(x) != sign) OK1(BN_sub(x, E.p, x));
    NOTNULL(BN_copy(P.x, x)); NOTNULL(BN_copy(P.y, y));
    return true;
}
static BIGNUM* leModL(const Ed& E, const Bytes& h) {     // little-endian integer mod L
    BIGNUM* r = BN_lebin2bn(h.data(), (int)h.size(), nullptr);
    NOTNULL(r);
    OK1(BN_nnmod(r, r, E.L, E.ctx));
    return r;
}

static Ed edInit() {
    Ed E{BN_new(), BN_new(), nullptr, BN_CTX_new(), newPt()};
    NOTNULL(E.p); NOTNULL(E.d); NOTNULL(E.ctx);
    OK1(BN_one(E.p)); OK1(BN_lshift(E.p, E.p, 255)); OK1(BN_sub_word(E.p, 19));   // p = 2^255 - 19
    BIGNUM* t = BN_new();
    NOTNULL(t);
    OK1(BN_set_word(t, 121666));
    NOTNULL(BN_mod_inverse(t, t, E.p, E.ctx));
    OK1(BN_set_word(E.d, 121665));
    OK1(BN_mod_mul(E.d, E.d, t, E.p, E.ctx));
    OK1(BN_sub(E.d, E.p, E.d));                          // d = -121665/121666
    BN_free(t);
    // L = 2^252 + 27742317777372353535851937790883648493 (order of B)
    if (!BN_dec2bn(&E.L, "7237005577332262213973186563042994240857116359379907606001950938285454250989"))
        die("BN_dec2bn");
    // B: y = 4/5, x even. Its encoding is 0x58 followed by 31 bytes of 0x66.
    Bytes Benc(32, 0x66);
    Benc[0] = 0x58;
    if (!decode(E, Benc, E.B)) die("base point");
    return E;
}
static void edFree(Ed& E) { freePt(E.B); BN_free(E.p); BN_free(E.d); BN_free(E.L); BN_CTX_free(E.ctx); }

// Ed25519 (RFC 8032, Section 5.1)
//   h = SHA-512(seed); s = clamp(h[0..31]); prefix = h[32..63]; A = sB
//   Sign:   r = SHA-512(prefix || M) mod L; R = rB
//           k = SHA-512(R || A || M) mod L; S = (r + k s) mod L;    sig = R || S
//   Verify: S < L and [S]B == R + [k]A
struct EdKey { Bytes A; BIGNUM* s; Bytes prefix; };

static EdKey edKeyFromSeed(const Ed& E, const Bytes& seed) {
    Bytes h = sha512(seed);
    h[0] &= 248; h[31] &= 127; h[31] |= 64;               // clamp
    EdKey k{{}, BN_lebin2bn(h.data(), 32, nullptr), Bytes(h.begin() + 32, h.end())};
    NOTNULL(k.s);
    EPt A = newPt();
    edMul(E, A, k.s, E.B);
    k.A = encode(A);
    freePt(A);
    OPENSSL_cleanse(h.data(), h.size());
    return k;
}
static void edKeyFree(EdKey& k) { BN_clear_free(k.s); OPENSSL_cleanse(k.prefix.data(), k.prefix.size()); }

static Bytes edSign(const Ed& E, const EdKey& key, const Bytes& M) {
    BIGNUM* r = leModL(E, sha512(cat({key.prefix, M})));  // deterministic nonce
    EPt R = newPt();
    edMul(E, R, r, E.B);
    Bytes Renc = encode(R);
    BIGNUM *k = leModL(E, sha512(cat({Renc, key.A, M}))), *S = BN_new();
    NOTNULL(S);
    OK1(BN_mod_mul(S, k, key.s, E.L, E.ctx));
    OK1(BN_mod_add(S, S, r, E.L, E.ctx));                 // S = r + k s mod L
    Bytes Sb(32);
    if (BN_bn2lebinpad(S, Sb.data(), 32) != 32) die("encode S");
    BN_clear_free(r); BN_free(k); BN_free(S); freePt(R);
    return cat({Renc, Sb});
}

static bool edVerify(const Ed& E, const Bytes& Aenc, const Bytes& M, const Bytes& sig) {
    if (sig.size() != 64) return false;
    Bytes Renc(sig.begin(), sig.begin() + 32), Sb(sig.begin() + 32, sig.end());
    EPt A = newPt(), R = newPt(), lhs = newPt(), rhs = newPt();
    BIGNUM* S = BN_lebin2bn(Sb.data(), 32, nullptr);
    NOTNULL(S);
    bool ok = BN_cmp(S, E.L) < 0 && decode(E, Aenc, A) && decode(E, Renc, R);   // requires S < L
    if (ok) {
        BIGNUM* k = leModL(E, sha512(cat({Renc, Aenc, M})));
        edMul(E, lhs, S, E.B);                            // [S]B
        edMul(E, rhs, k, A);
        edAdd(E, rhs, rhs, R);                            // R + [k]A
        ok = samePt(lhs, rhs);
        BN_free(k);
    }
    BN_free(S); freePt(A); freePt(R); freePt(lhs); freePt(rhs);
    return ok;
}

// EVP: one-shot signing works for every algorithm (md = NULL for EdDSA).
// rsaPad = 0 leaves the key's default; PSS uses sLen = hLen and MGF1 = md.
static void setRsa(EVP_PKEY_CTX* pctx, const EVP_MD* md, int rsaPad) {
    if (!rsaPad) return;
    OKPOS(EVP_PKEY_CTX_set_rsa_padding(pctx, rsaPad));
    if (rsaPad == RSA_PKCS1_PSS_PADDING) {
        OKPOS(EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, RSA_PSS_SALTLEN_DIGEST));
        OKPOS(EVP_PKEY_CTX_set_rsa_mgf1_md(pctx, md));
    }
}
static Bytes evpSign(EVP_PKEY* key, const EVP_MD* md, int rsaPad, const Bytes& msg) {
    EVP_MD_CTX* mctx = EVP_MD_CTX_new();
    NOTNULL(mctx);
    EVP_PKEY_CTX* pctx = nullptr;                         // owned by mctx
    OK1(EVP_DigestSignInit(mctx, &pctx, md, nullptr, key));
    setRsa(pctx, md, rsaPad);
    size_t len = 0;
    OK1(EVP_DigestSign(mctx, nullptr, &len, msg.data(), msg.size()));
    Bytes sig(len);
    OK1(EVP_DigestSign(mctx, sig.data(), &len, msg.data(), msg.size()));
    sig.resize(len);
    EVP_MD_CTX_free(mctx);
    return sig;
}
static bool evpVerify(EVP_PKEY* key, const EVP_MD* md, int rsaPad, const Bytes& msg, const Bytes& sig) {
    EVP_MD_CTX* mctx = EVP_MD_CTX_new();
    NOTNULL(mctx);
    EVP_PKEY_CTX* pctx = nullptr;
    OK1(EVP_DigestVerifyInit(mctx, &pctx, md, nullptr, key));
    setRsa(pctx, md, rsaPad);
    bool ok = EVP_DigestVerify(mctx, sig.data(), sig.size(), msg.data(), msg.size()) == 1;
    if (!ok) ERR_clear_error();
    EVP_MD_CTX_free(mctx);
    return ok;
}

// Part 1 + 2. Ed25519 by hand, malleability
struct Rfc8032Vector { const char* seed; const char* pub; const char* msg; const char* sig; };
static const Rfc8032Vector kVectors[] = {         // RFC 8032, Section 7.1, tests 1-3
    {"9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
     "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
     "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
     "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"},
    {"4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
     "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
     "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
     "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"},
    {"c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
     "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82",
     "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
     "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"},
};

static void part1And2(const Ed& E) {
    std::printf("== Part 1: Ed25519 by hand (RFC 8032) ==\n");
    int i = 1;
    for (const auto& v : kVectors) {
        EdKey key = edKeyFromSeed(E, fromHex(v.seed));
        Bytes M = fromHex(v.msg), sig = edSign(E, key, M);
        const std::string t = "RFC 8032 test " + std::to_string(i++) + ": ";
        check(t + "A = sB matches", key.A == fromHex(v.pub));
        check(t + "signature matches", sig == fromHex(v.sig));
        check(t + "our verify accepts it", edVerify(E, key.A, M, sig));
        edKeyFree(key);
    }

    Bytes seed = fromHex(kVectors[0].seed);
    EdKey key = edKeyFromSeed(E, seed);
    EVP_PKEY* ossl = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, seed.data(), seed.size());
    NOTNULL(ossl);
    Bytes M = bytesOf("I, Alice, owe Bob 5 USD.");
    Bytes mine = edSign(E, key, M), theirs = evpSign(ossl, nullptr, 0, M);
    printHex("sig(M)", mine, 16);
    check("our signature == OpenSSL's (deterministic, byte for byte)", mine == theirs);
    check("OpenSSL verifies our signature", evpVerify(ossl, nullptr, 0, M, mine));
    check("our verify accepts OpenSSL's signature", edVerify(E, key.A, M, theirs));
    check("changed message is rejected", !edVerify(E, key.A, bytesOf("I, Alice, owe Bob 500 USD."), mine));
    Bytes flipped = mine;
    flipped[0] ^= 0x01;
    check("modified R is rejected", !edVerify(E, key.A, M, flipped));

    std::printf("\n== Part 2: malleability ==\n");
    // (R, S + L) is the "same" S mod L. Strict verifiers must reject it.
    BIGNUM* S = BN_lebin2bn(mine.data() + 32, 32, nullptr);
    NOTNULL(S);
    OK1(BN_add(S, S, E.L));
    Bytes twin = mine;
    if (BN_bn2lebinpad(S, twin.data() + 32, 32) != 32) die("S + L does not fit");
    check("our verify rejects (R, S + L)", !edVerify(E, key.A, M, twin));
    check("OpenSSL rejects (R, S + L)", !evpVerify(ossl, nullptr, 0, M, twin));
    std::printf(" -> unlike ECDSA's (r, n - s), Ed25519 signatures are unique when S < L is enforced\n\n");
    BN_free(S); edKeyFree(key); EVP_PKEY_free(ossl);
}

// Part 3. All signature algorithms side by side
static void part3Compare() {
    std::printf("== Part 3: all Lab 04 signature algorithms ==\n");
    std::printf(" %-20s %8s %8s %10s %10s\n", "algorithm", "SPKI (B)", "sig (B)", "sign/s", "verify/s");
    struct Alg { const char* name; const char* type; const char* curve; size_t bits;
                 const EVP_MD* md; int pad; };
    const Alg algs[] = {
        {"RSA-2048 PKCS1 v1.5", "RSA", nullptr, 2048, EVP_sha256(), RSA_PKCS1_PADDING},
        {"RSA-3072 PSS", "RSA", nullptr, 3072, EVP_sha256(), RSA_PKCS1_PSS_PADDING},
        {"ECDSA P-256", "EC", "P-256", 0, EVP_sha256(), 0},
        {"ECDSA P-384", "EC", "P-384", 0, EVP_sha384(), 0},
        {"ECDSA secp256k1", "EC", "secp256k1", 0, EVP_sha256(), 0},
        {"Ed25519", "ED25519", nullptr, 0, nullptr, 0},             // md must be NULL
        {"Ed448", "ED448", nullptr, 0, nullptr, 0},
    };
    Bytes msg = bytesOf("benchmark message");
    bool allOk = true;
    for (const Alg& a : algs) {
        EVP_PKEY* key = a.curve ? EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", a.curve)
                      : a.bits  ? EVP_PKEY_Q_keygen(nullptr, nullptr, "RSA", a.bits)   // size_t
                                : EVP_PKEY_Q_keygen(nullptr, nullptr, a.type);
        NOTNULL(key);
        const int pubLen = i2d_PUBKEY(key, nullptr);      // size of the SPKI public key
        using clk = std::chrono::steady_clock;
        Bytes sig;
        int nSign = 0, nVer = 0;
        auto t0 = clk::now();
        while (clk::now() - t0 < std::chrono::milliseconds(150)) { sig = evpSign(key, a.md, a.pad, msg); ++nSign; }
        const double tSign = std::chrono::duration<double>(clk::now() - t0).count();
        t0 = clk::now();
        while (clk::now() - t0 < std::chrono::milliseconds(150)) { allOk &= evpVerify(key, a.md, a.pad, msg, sig); ++nVer; }
        const double tVer = std::chrono::duration<double>(clk::now() - t0).count();
        std::printf(" %-20s %8d %8zu %10.0f %10.0f\n", a.name, pubLen, sig.size(), nSign / tSign, nVer / tVer);
        EVP_PKEY_free(key);
    }
    check("every signature verified", allOk);
    std::printf(" (SPKI = DER public-key file size; speeds depend on the CPU)\n\n");
}

// Part 4. Exercise 4: cost of affine Edwards arithmetic
static void part4Exercises(const Ed& E) {
    std::printf("== Part 4: in-class exercises ==\n");
    EdKey key = edKeyFromSeed(E, fromHex(kVectors[0].seed));
    EPt R = newPt();
    g_inversions = 0;
    edMul(E, R, key.s, E.B);
    std::printf(" ex4: one [s]B with affine edAdd: %lu field inversions (2 per addition)\n", g_inversions);
    std::printf("      extended (X:Y:Z:T) coordinates need 1 inversion in total (final encoding)\n");
    check("ex4: affine [s]B needs hundreds of inversions", g_inversions > 300);
    freePt(R); edKeyFree(key);
    std::printf("\n");
}

int main() {
    Ed E = edInit();
    EPt O = newPt();
    edMul(E, O, E.L, E.B);
    check("L * B = identity (0, 1)", BN_is_zero(O.x) && BN_is_one(O.y));
    freePt(O);
    std::printf("\n");

    part1And2(E);
    part3Compare();
    part4Exercises(E);

    edFree(E);
    return finish();
}
