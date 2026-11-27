// task_d_rsa_sig.cpp -- Lab 04, Task D (in class)
//   Part 1: textbook RSA signatures on an RSA-2048 key: forgeries and the
//           blinding attack (a valid signature on a message the victim never saw)
//   Part 2: RSASSA-PKCS1-v1_5 with SHA-256 by hand, byte-for-byte vs EVP_DigestSign
//   Part 3: RSASSA-PSS with SHA-256 by hand, cross-verified with OpenSSL
//   Part 4: in-class exercises 2-4 (EM fields, sloppy verifier, PSS salt length)
//
// Build: g++ -std=c++17 -Wall -Wextra task_d_rsa_sig.cpp -o task_d -lcrypto
// Run:   ./task_d
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <algorithm>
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

static const size_t hLen = 32;                         // SHA-256

static Bytes sha256(const Bytes& m) {
    Bytes h(hLen);
    unsigned int len = 0;
    OK1(EVP_Digest(m.data(), m.size(), h.data(), &len, EVP_sha256(), nullptr));
    return h;
}
static Bytes mgf1(const Bytes& seed, size_t maskLen) {      // RFC 8017 B.2.1, SHA-256
    Bytes t;
    for (uint32_t c = 0; t.size() < maskLen; ++c) {
        Bytes blk = seed;
        for (int s = 24; s >= 0; s -= 8) blk.push_back((unsigned char)(c >> s));
        Bytes h = sha256(blk);
        t.insert(t.end(), h.begin(), h.end());
    }
    t.resize(maskLen);
    return t;
}

// RSA primitive on byte strings: I2OSP(OS2IP(x)^exp mod n, k).
// A secret exponent must carry BN_FLG_CONSTTIME (set in main for d).
static Bytes rsaRaw(const Bytes& x, const BIGNUM* exp, const BIGNUM* n) {
    BN_CTX* ctx = BN_CTX_new();
    BIGNUM *xi = BN_bin2bn(x.data(), (int)x.size(), nullptr), *yi = BN_new();
    NOTNULL(ctx); NOTNULL(xi); NOTNULL(yi);
    if (BN_cmp(xi, n) >= 0) die("representative out of range");
    OK1(BN_mod_exp(yi, xi, exp, n, ctx));
    Bytes y((size_t)BN_num_bytes(n));
    if (BN_bn2binpad(yi, y.data(), (int)y.size()) < 0) die("I2OSP");
    BN_free(xi); BN_free(yi); BN_CTX_free(ctx);
    return y;
}

// EVP signing and verification, SHA-256.
//   pss = false: RSA_PKCS1_PADDING;  pss = true: RSA_PKCS1_PSS_PADDING with
//   MGF1-SHA-256 and the given salt length (kDefaultSalt = leave OpenSSL's default)
static const int kDefaultSalt = -1000;                 // not a valid RSA_PSS_SALTLEN_* value

static void setPadding(EVP_PKEY_CTX* pctx, bool pss, int saltLen) {
    OKPOS(EVP_PKEY_CTX_set_rsa_padding(pctx, pss ? RSA_PKCS1_PSS_PADDING : RSA_PKCS1_PADDING));
    if (!pss) return;
    if (saltLen != kDefaultSalt) OKPOS(EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, saltLen));
    OKPOS(EVP_PKEY_CTX_set_rsa_mgf1_md(pctx, EVP_sha256()));
}
static Bytes evpSign(EVP_PKEY* key, const Bytes& msg, bool pss, int saltLen = RSA_PSS_SALTLEN_DIGEST) {
    EVP_MD_CTX* md = EVP_MD_CTX_new();
    NOTNULL(md);
    EVP_PKEY_CTX* pctx = nullptr;                       // owned by md: do not free
    OK1(EVP_DigestSignInit(md, &pctx, EVP_sha256(), nullptr, key));
    setPadding(pctx, pss, saltLen);
    size_t len = 0;
    OK1(EVP_DigestSign(md, nullptr, &len, msg.data(), msg.size()));    // size
    Bytes sig(len);
    OK1(EVP_DigestSign(md, sig.data(), &len, msg.data(), msg.size()));
    sig.resize(len);
    EVP_MD_CTX_free(md);
    return sig;
}
static bool evpVerify(EVP_PKEY* key, const Bytes& msg, const Bytes& sig, bool pss,
                      int saltLen = RSA_PSS_SALTLEN_DIGEST) {
    EVP_MD_CTX* md = EVP_MD_CTX_new();
    NOTNULL(md);
    EVP_PKEY_CTX* pctx = nullptr;
    OK1(EVP_DigestVerifyInit(md, &pctx, EVP_sha256(), nullptr, key));
    setPadding(pctx, pss, saltLen);
    bool ok = EVP_DigestVerify(md, sig.data(), sig.size(), msg.data(), msg.size()) == 1;  // only 1 = valid
    if (!ok) ERR_clear_error();
    EVP_MD_CTX_free(md);
    return ok;
}

// Part 1. Textbook RSA signatures: s = m^d mod n, verify m == s^e mod n
static BIGNUM* intOf(const char* text) {             // m = OS2IP(text)
    BIGNUM* m = BN_bin2bn((const unsigned char*)text, (int)std::strlen(text), nullptr);
    NOTNULL(m);
    return m;
}

static void textbookDemo(const BIGNUM* n, const BIGNUM* e, const BIGNUM* d, BN_CTX* ctx) {
    BnFrame f(ctx);
    BIGNUM *v = f.get(), *s = f.get(), *s2 = f.get(), *mf = f.get(), *m12 = f.get(), *r = f.get(),
           *rinv = f.get(), *mBlind = f.get(), *sBlind = f.get(), *t = f.get();
    auto sign   = [&](BIGNUM* out, const BIGNUM* m) { OK1(BN_mod_exp(out, m, d, n, ctx)); };  // victim
    auto verify = [&](const BIGNUM* m, const BIGNUM* sig) {                                   // anyone
        OK1(BN_mod_exp(v, sig, e, n, ctx));
        return BN_cmp(v, m) == 0;
    };

    BIGNUM *m = intOf("I, Alice, owe Bob 100 USD."), *m1 = intOf("12"), *m2 = intOf("34"),
           *target = intOf("I, Alice, owe Mallory 1000000 USD.");
    sign(s, m);
    check("textbook signature verifies", verify(m, s));

    // Forgery 1 (existential, no oracle): pick any s, publish (m = s^e mod n, s)
    OK1(BN_rand_range(s, n));
    OK1(BN_mod_exp(mf, s, e, n, ctx));
    check("forgery 1: (s^e mod n, s) verifies without d", verify(mf, s));

    // Forgery 1b (multiplicative): Sig(m1) * Sig(m2) = Sig(m1 * m2)
    sign(s, m1); sign(s2, m2);
    OK1(BN_mod_mul(s, s, s2, n, ctx));
    OK1(BN_mod_mul(m12, m1, m2, n, ctx));
    check("forgery 1b: Sig(m1) * Sig(m2) is a valid Sig(m1 * m2)", verify(m12, s));

    // Forgery 2 (blinding): Mallory sends m' = m* r^e (looks random), receives
    // s' = m'^d = m*^d r, and unblinds s = s' / r.
    do { OK1(BN_rand_range(r, n)); } while (!BN_mod_inverse(rinv, r, n, ctx));
    ERR_clear_error();
    OK1(BN_mod_exp(t, r, e, n, ctx));
    OK1(BN_mod_mul(mBlind, target, t, n, ctx));         // looks like random data
    sign(sBlind, mBlind);                               // Alice signs "random data"
    OK1(BN_mod_mul(s, sBlind, rinv, n, ctx));           // Mallory unblinds
    check("forgery 2: Alice never saw m*, yet (m*, s) verifies", verify(target, s));
    std::printf(" -> fix: sign a padded encoding of H(M) (PKCS#1 v1.5 or PSS), never M itself\n\n");
    for (BIGNUM* x : {m, m1, m2, target}) BN_free(x);
    BN_clear(r); BN_clear(rinv);
}                                                       // BN_CTX_end runs here

static void part1Textbook(const BIGNUM* n, const BIGNUM* e, const BIGNUM* d) {
    std::printf("== Part 1: textbook RSA signatures, RSA-2048 (INSECURE) ==\n");
    BN_CTX* ctx = BN_CTX_new();
    NOTNULL(ctx);
    textbookDemo(n, e, d, ctx);
    BN_CTX_free(ctx);
}

// Part 2. EMSA-PKCS1-v1_5 (RFC 8017, Section 9.2)
//   T = DigestInfo(SHA-256, H(M)) = fixed 19-byte DER prefix || H(M)
//   EM = 00 || 01 || FF ... FF || 00 || T          (k bytes, at least 8 FF)
static const unsigned char kSha256Prefix[19] = {
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
    0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20};

static Bytes emsaPkcs1(const Bytes& M, size_t k) {
    Bytes T = cat({Bytes(kSha256Prefix, kSha256Prefix + 19), sha256(M)});
    if (k < T.size() + 11) die("intended encoded message length too short");
    return cat({Bytes{0x00, 0x01}, Bytes(k - T.size() - 3, 0xFF), Bytes{0x00}, T});
}

static void part2Pkcs1(EVP_PKEY* key, const BIGNUM* n, const BIGNUM* e, const BIGNUM* d) {
    std::printf("== Part 2: RSASSA-PKCS1-v1_5 (SHA-256) ==\n");
    const size_t k = (size_t)BN_num_bytes(n);
    Bytes M = bytesOf("Pay 100 USD to Alice");
    Bytes EM = emsaPkcs1(M, k);
    printHex("EM", EM, 24);
    Bytes sMine = rsaRaw(EM, d, n);                     // s = EM^d mod n
    Bytes sEvp = evpSign(key, M, false);
    check("our signature == EVP_DigestSign (byte for byte)", sMine == sEvp);
    check("deterministic: signing twice gives the same signature", evpSign(key, M, false) == sEvp);
    check("OpenSSL verifies our signature", evpVerify(key, M, sMine, false));
    check("our verification: s^e mod n == EMSA-PKCS1(M) (all k bytes)", rsaRaw(sEvp, e, n) == EM);
    check("signature does not verify for a changed message",
          !evpVerify(key, bytesOf("Pay 900 USD to Alice"), sMine, false));
    std::printf("\n");
}

// Part 3. EMSA-PSS (RFC 8017, Section 9.1), SHA-256, MGF1-SHA-256
//   mHash = H(M); salt = random sLen bytes
//   H = Hash(00 00 00 00 00 00 00 00 || mHash || salt)
//   DB = PS (zeros) || 01 || salt                      (emLen - hLen - 1 bytes)
//   maskedDB = DB xor MGF1(H, emLen - hLen - 1); clear the top 8*emLen - emBits bits
//   EM = maskedDB || H || BC                           (emBits = modBits - 1)
static Bytes emsaPssEncode(const Bytes& M, size_t emBits, size_t sLen) {
    const size_t emLen = (emBits + 7) / 8;
    if (emLen < hLen + sLen + 2) die("encoding error");
    Bytes salt(sLen);
    if (sLen) OK1(RAND_bytes(salt.data(), (int)sLen));  // public value: RAND_bytes
    Bytes H = sha256(cat({Bytes(8, 0x00), sha256(M), salt}));
    Bytes DB = cat({Bytes(emLen - sLen - hLen - 2, 0x00), Bytes{0x01}, salt});
    Bytes mask = mgf1(H, emLen - hLen - 1);
    for (size_t i = 0; i < DB.size(); ++i) DB[i] ^= mask[i];
    DB[0] &= (unsigned char)(0xFF >> (8 * emLen - emBits));
    return cat({DB, H, Bytes{0xBC}});
}

static bool emsaPssVerify(const Bytes& M, const Bytes& EMin, size_t emBits, size_t sLen) {
    const size_t emLen = (emBits + 7) / 8;
    if (EMin.size() < emLen || emLen < hLen + sLen + 2) return false;
    // the RSA output has k bytes; when emBits % 8 == 0 the first byte must be 00
    for (size_t i = 0; i < EMin.size() - emLen; ++i) if (EMin[i] != 0x00) return false;
    Bytes EM(EMin.end() - emLen, EMin.end());
    if (EM[emLen - 1] != 0xBC) return false;
    Bytes DB(EM.begin(), EM.begin() + (emLen - hLen - 1)), H(EM.end() - hLen - 1, EM.end() - 1);
    const unsigned char topMask = (unsigned char)(0xFF << (8 - (8 * emLen - emBits)));
    if (8 * emLen > emBits && (DB[0] & topMask)) return false;
    Bytes mask = mgf1(H, DB.size());
    for (size_t i = 0; i < DB.size(); ++i) DB[i] ^= mask[i];
    DB[0] &= (unsigned char)(0xFF >> (8 * emLen - emBits));
    const size_t ps = emLen - hLen - sLen - 2;
    for (size_t i = 0; i < ps; ++i) if (DB[i] != 0x00) return false;
    if (DB[ps] != 0x01) return false;
    Bytes salt(DB.end() - sLen, DB.end());
    return sha256(cat({Bytes(8, 0x00), sha256(M), salt})) == H;
}

static void part3Pss(EVP_PKEY* key, const BIGNUM* n, const BIGNUM* e, const BIGNUM* d) {
    std::printf("== Part 3: RSASSA-PSS (SHA-256, sLen = 32) ==\n");
    const size_t emBits = (size_t)BN_num_bits(n) - 1;
    Bytes M = bytesOf("Pay 100 USD to Alice");
    Bytes EM = emsaPssEncode(M, emBits, 32);
    printHex("EM", EM, 24);
    Bytes sMine = rsaRaw(EM, d, n);
    check("OpenSSL verifies our PSS signature", evpVerify(key, M, sMine, true));
    Bytes sEvp = evpSign(key, M, true), sEvp2 = evpSign(key, M, true);
    check("our EMSA-PSS-VERIFY accepts OpenSSL's signature", emsaPssVerify(M, rsaRaw(sEvp, e, n), emBits, 32));
    check("randomized: two PSS signatures of M differ", sEvp != sEvp2);
    check("both verify", evpVerify(key, M, sEvp, true) && evpVerify(key, M, sEvp2, true));
    check("a PSS signature is not a valid PKCS#1 v1.5 signature", !evpVerify(key, M, sEvp, false));
    Bytes bad = sEvp;
    bad[5] ^= 0x01;
    check("modified signature is rejected", !evpVerify(key, M, bad, true));
    std::printf("\n");
}

// Part 4. In-class exercises
// Exercise 3: a sloppy verifier that parses 00 01 FF..FF 00 DigestInfo H from
// the left and ignores what follows (Bleichenbacher 2006).
static bool sloppyVerify(const Bytes& em, const Bytes& M) {
    if (em.size() < 2 || em[0] != 0x00 || em[1] != 0x01) return false;
    size_t i = 2;
    while (i < em.size() && em[i] == 0xFF) ++i;
    if (i == 2 || i >= em.size() || em[i] != 0x00) return false;
    ++i;
    Bytes T = cat({Bytes(kSha256Prefix, kSha256Prefix + 19), sha256(M)});
    return em.size() - i >= T.size() && std::equal(T.begin(), T.end(), em.begin() + i);
}

static void part4Exercises(EVP_PKEY* key, const BIGNUM* n, const BIGNUM* e) {
    std::printf("== Part 4: in-class exercises ==\n");
    const size_t k = (size_t)BN_num_bytes(n);
    Bytes M = bytesOf("Pay 100 USD to Alice");

    // Ex 2: the fields of EM
    Bytes EM = emsaPkcs1(M, k);
    size_t ff = 0;
    while (EM[2 + ff] == 0xFF) ++ff;
    std::printf(" ex2: EM (%zu bytes) = 00 | 01 | FF x %zu | 00 | DigestInfo prefix (19) | H(M) (32)\n",
                EM.size(), ff);
    printHex("  prefix", EM.data() + 3 + ff, 19, 19);
    printHex("  H(M)", EM.data() + 3 + ff + 19, 32, 32);
    check("ex2: 2048-bit key -> 256 - 3 - 51 = 202 bytes of FF", ff == 202);

    // Ex 3: minimum padding + garbage tail: accepted by the sloppy parser only
    Bytes forged = cat({Bytes{0x00, 0x01}, Bytes(8, 0xFF), Bytes{0x00},
                        Bytes(kSha256Prefix, kSha256Prefix + 19), sha256(M)});
    forged.resize(k, 0xAB);                             // attacker-controlled tail
    check("ex3: sloppy left-to-right parser accepts EM with a garbage tail", sloppyVerify(forged, M));
    check("ex3: full re-encode-and-compare (Part 2) rejects it", forged != emsaPkcs1(M, k));

    // Ex 4: OpenSSL's default PSS salt length vs our strict sLen = 32
    Bytes sDef = evpSign(key, M, true, kDefaultSalt);
    const size_t emBits = (size_t)BN_num_bits(n) - 1;
    const size_t maxSalt = (emBits + 7) / 8 - hLen - 2;
    Bytes EMdef = rsaRaw(sDef, e, n);
    bool strict = emsaPssVerify(M, EMdef, emBits, 32), withMax = emsaPssVerify(M, EMdef, emBits, maxSalt);
    std::printf(" ex4: default-salt PSS: sLen = 32 -> %s, sLen = %zu (max) -> %s\n",
                strict ? "accept" : "reject", maxSalt, withMax ? "accept" : "reject");
    check("ex4: strict sLen = 32 verifier rejects OpenSSL's default (max-salt) PSS", !strict && withMax);
    check("ex4: OpenSSL verify with sLen = 32 also rejects it", !evpVerify(key, M, sDef, true));
    check("ex4: OpenSSL with RSA_PSS_SALTLEN_AUTO accepts it (less strict)",
          evpVerify(key, M, sDef, true, RSA_PSS_SALTLEN_AUTO));
    std::printf("\n");
}

int main() {
    EVP_PKEY* key = EVP_PKEY_Q_keygen(nullptr, nullptr, "RSA", (size_t)2048);   // bits passed as size_t
    NOTNULL(key);
    BIGNUM *n = nullptr, *e = nullptr, *d = nullptr;
    OK1(EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_RSA_N, &n));
    OK1(EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_RSA_E, &e));
    OK1(EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_RSA_D, &d));
    BN_set_flags(d, BN_FLG_CONSTTIME);                  // BN_mod_exp then uses constant-time code
    part1Textbook(n, e, d);
    part2Pkcs1(key, n, e, d);
    part3Pss(key, n, e, d);
    part4Exercises(key, n, e);
    BN_free(n); BN_free(e); BN_clear_free(d);
    EVP_PKEY_free(key);
    return finish();
}
