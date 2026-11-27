// task_b_ec_keys.cpp -- Lab 04, Task B (in class)
//   Part 1: keys for P-256, P-384, secp256k1, X25519, Ed25519, Ed448 (+ RSA-3072)
//   Part 2: inside a P-256 key: Q = d*G, compressed form, pairwise check
//   Part 3: keys from raw values (RFC 8032 seed, EVP_PKEY_fromdata) + validation
//   Part 4: save P-256 and Ed25519 keys as PEM/DER (SPKI, PKCS#8), reload, compare
//   Part 5: in-class exercises 1, 3, 4
//
// Build: g++ -std=c++17 -Wall -Wextra task_b_ec_keys.cpp -o task_b -lcrypto
// Run:   ./task_b      (writes ec_*.pem/der, ed25519_*.pem/der, explicit.pem here)
#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/objects.h>
#include <openssl/param_build.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <algorithm>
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

// EC keys need a curve name; X25519 / Ed25519 / Ed448 are fixed curves.
static EVP_PKEY* genKey(const char* alg, const char* curve = nullptr) {
    EVP_PKEY* k = curve ? EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", curve)
                        : EVP_PKEY_Q_keygen(nullptr, nullptr, alg);
    NOTNULL(k);
    return k;
}
static EVP_PKEY* genRsa(size_t bits) {          // variadic argument must be size_t
    EVP_PKEY* k = EVP_PKEY_Q_keygen(nullptr, nullptr, "RSA", bits);
    NOTNULL(k);
    return k;
}

// Key ID = SHA-256 of the DER SubjectPublicKeyInfo (same rule as Lab 2)
static Bytes keyId(EVP_PKEY* key) {
    unsigned char* der = nullptr;
    int len = i2d_PUBKEY(key, &der);
    if (len <= 0) die("i2d_PUBKEY");
    Bytes id(32);
    unsigned int outLen = 0;
    OK1(EVP_Digest(der, (size_t)len, id.data(), &outLen, EVP_sha256(), nullptr));
    OPENSSL_free(der);
    return id;
}
static int spkiSize(EVP_PKEY* key) { return i2d_PUBKEY(key, nullptr); }   // size only

static Bytes ecPubOctets(EVP_PKEY* key) {       // SEC 1 encoded point
    Bytes q(133);                               // large enough for P-521
    size_t len = 0;
    OK1(EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PUB_KEY, q.data(), q.size(), &len));
    q.resize(len);
    return q;
}

// EC public key from (curve name, encoded point); nullptr if the point is invalid
static EVP_PKEY* ecPubFromBytes(const char* curve, const Bytes& q) {
    OSSL_PARAM_BLD* bld = OSSL_PARAM_BLD_new();
    NOTNULL(bld);
    OK1(OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME, curve, 0));
    OK1(OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_PUB_KEY, q.data(), q.size()));
    OSSL_PARAM* params = OSSL_PARAM_BLD_to_param(bld);
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr);
    NOTNULL(params); NOTNULL(ctx);
    OKPOS(EVP_PKEY_fromdata_init(ctx));
    EVP_PKEY* k = nullptr;
    if (EVP_PKEY_fromdata(ctx, &k, EVP_PKEY_PUBLIC_KEY, params) <= 0) { ERR_clear_error(); k = nullptr; }
    EVP_PKEY_CTX_free(ctx); OSSL_PARAM_free(params); OSSL_PARAM_BLD_free(bld);
    return k;
}

// Part 1. Key generation for all Lab 04 algorithms
static void part1Generate(int& spkiP256, int& spkiRsa) {
    std::printf("== Part 1: key generation ==\n");
    std::printf(" %-12s %-14s %5s %9s %s\n", "algorithm", "type", "bits", "SPKI size", "use");
    struct Row { const char* label; const char* alg; const char* curve; const char* use; };
    const Row rows[] = {
        {"P-256", "EC", "P-256", "ECDH, ECDSA"},
        {"P-384", "EC", "P-384", "ECDH, ECDSA"},
        {"secp256k1", "EC", "secp256k1", "ECDSA (Bitcoin)"},
        {"X25519", "X25519", nullptr, "key agreement only"},
        {"Ed25519", "ED25519", nullptr, "signatures only"},
        {"Ed448", "ED448", nullptr, "signatures only"},
    };
    for (const Row& r : rows) {
        EVP_PKEY* k = genKey(r.alg, r.curve);
        if (std::strcmp(r.label, "P-256") == 0) spkiP256 = spkiSize(k);
        std::printf(" %-12s %-14s %5d %9d %s\n", r.label, EVP_PKEY_get0_type_name(k),
                    EVP_PKEY_get_bits(k), spkiSize(k), r.use);
        EVP_PKEY_free(k);
    }
    EVP_PKEY* rsa = genRsa(3072);
    spkiRsa = spkiSize(rsa);
    std::printf(" %-12s %-14s %5d %9d %s\n", "RSA-3072", "RSA", EVP_PKEY_get_bits(rsa),
                spkiRsa, "same security as P-256");
    EVP_PKEY_free(rsa);
    std::printf("\n");
}

// Part 2. Inside a P-256 key: private scalar d, public point Q = d*G
static void part2Inside() {
    std::printf("== Part 2: inside a P-256 key ==\n");
    EVP_PKEY* key = genKey("EC", "P-256");
    char curve[64];
    OK1(EVP_PKEY_get_utf8_string_param(key, OSSL_PKEY_PARAM_GROUP_NAME, curve, sizeof curve, nullptr));
    BIGNUM* d = nullptr;
    OK1(EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_PRIV_KEY, &d));
    Bytes pub = ecPubOctets(key);
    std::printf(" curve           %s\n", curve);
    std::printf(" d               %d-bit secret scalar (not printed)\n", BN_num_bits(d));
    printHex("Q (encoded)", pub, 20);

    BN_CTX* ctx = BN_CTX_new();
    EC_GROUP* grp = EC_GROUP_new_by_curve_name(OBJ_txt2nid(curve));
    NOTNULL(ctx); NOTNULL(grp);
    EC_POINT *Q = EC_POINT_new(grp), *Q2 = EC_POINT_new(grp);
    NOTNULL(Q); NOTNULL(Q2);
    BN_set_flags(d, BN_FLG_CONSTTIME);                  // secret scalar
    OK1(EC_POINT_mul(grp, Q, d, nullptr, nullptr, ctx));
    OK1(EC_POINT_oct2point(grp, Q2, pub.data(), pub.size(), ctx));
    check("stored public key == d * G", EC_POINT_cmp(grp, Q, Q2, ctx) == 0);
    check("1 <= d < n", !BN_is_zero(d) && BN_cmp(d, EC_GROUP_get0_order(grp)) < 0);

    // Exercise 2: compressed form of Q; the prefix carries 1 bit (parity of y)
    Bytes comp(33);
    if (EC_POINT_point2oct(grp, Q, POINT_CONVERSION_COMPRESSED, comp.data(), comp.size(), ctx) != 33)
        die("EC_POINT_point2oct");
    printHex("Q (compressed)", comp, 20);
    check("compressed = (02|03) || x, parity bit = y mod 2",
          comp[0] == 0x02 + (pub[64] & 1) && std::equal(comp.begin() + 1, comp.end(), pub.begin() + 1));
    EVP_PKEY_CTX* pc = EVP_PKEY_CTX_new_from_pkey(nullptr, key, nullptr);
    NOTNULL(pc);
    check("EVP_PKEY_pairwise_check (Q == dG inside OpenSSL)", EVP_PKEY_pairwise_check(pc) == 1);
    std::printf("\n");
    EVP_PKEY_CTX_free(pc);
    EC_POINT_free(Q); EC_POINT_free(Q2); EC_GROUP_free(grp);
    BN_CTX_free(ctx); BN_clear_free(d); EVP_PKEY_free(key);
}

// Part 3. Keys from raw values
static void part3Raw() {
    std::printf("== Part 3: keys from raw values ==\n");
    // (a) Ed25519 from the 32-byte seed of RFC 8032, Section 7.1, test 1
    Bytes seed = fromHex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    Bytes expectPub = fromHex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    EVP_PKEY* ed = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, seed.data(), seed.size());
    NOTNULL(ed);
    Bytes pub(32);
    size_t len = pub.size();                            // in: buffer size, out: bytes written
    OK1(EVP_PKEY_get_raw_public_key(ed, pub.data(), &len));
    printHex("Ed25519 pub", pub.data(), len, 32);
    check("public key matches RFC 8032 test 1", len == 32 && pub == expectPub);

    // (b) P-256 public key from an encoded point (what a verifier receives)
    EVP_PKEY* full = genKey("EC", "P-256");
    Bytes q = ecPubOctets(full);
    EVP_PKEY* pubOnly = ecPubFromBytes("P-256", q);
    NOTNULL(pubOnly);
    check("key rebuilt from (curve, Q) equals the original", EVP_PKEY_eq(pubOnly, full) == 1);
    EVP_PKEY_CTX* vctx = EVP_PKEY_CTX_new_from_pkey(nullptr, pubOnly, nullptr);
    NOTNULL(vctx);
    check("EVP_PKEY_public_check accepts it", EVP_PKEY_public_check(vctx) == 1);

    // (c) a tampered point must not even become a key
    Bytes bad = q;
    bad[64] ^= 0x01;
    EVP_PKEY* rej = ecPubFromBytes("P-256", bad);
    check("off-curve encoded point is rejected by EVP_PKEY_fromdata", rej == nullptr);
    EVP_PKEY_free(rej);
    std::printf("\n");
    EVP_PKEY_CTX_free(vctx);
    EVP_PKEY_free(pubOnly); EVP_PKEY_free(full); EVP_PKEY_free(ed);
}

// Part 4. Key files (algorithm-independent functions, as in Lab 2)
static void writeKeyFiles(EVP_PKEY* key, const std::string& prefix) {
    BIO* b = BIO_new_file((prefix + "_private.pem").c_str(), "wb"); NOTNULL(b);
    OK1(PEM_write_bio_PrivateKey(b, key, nullptr, nullptr, 0, nullptr, nullptr));
    BIO_free(b);
    b = BIO_new_file((prefix + "_public.pem").c_str(), "wb");       NOTNULL(b);
    OK1(PEM_write_bio_PUBKEY(b, key));
    BIO_free(b);
    b = BIO_new_file((prefix + "_private.der").c_str(), "wb");      NOTNULL(b);
    OK1(i2d_PKCS8PrivateKey_bio(b, key, nullptr, nullptr, 0, nullptr, nullptr));
    BIO_free(b);
    b = BIO_new_file((prefix + "_public.der").c_str(), "wb");       NOTNULL(b);
    OK1(i2d_PUBKEY_bio(b, key));
    BIO_free(b);
}
static EVP_PKEY* loadKey(const std::string& path, bool isPrivate, bool isPem) {
    BIO* b = BIO_new_file(path.c_str(), "rb");
    NOTNULL(b);
    EVP_PKEY* k = isPrivate
        ? (isPem ? PEM_read_bio_PrivateKey(b, nullptr, nullptr, nullptr) : d2i_PrivateKey_bio(b, nullptr))
        : (isPem ? PEM_read_bio_PUBKEY(b, nullptr, nullptr, nullptr) : d2i_PUBKEY_bio(b, nullptr));
    BIO_free(b);
    NOTNULL(k);
    return k;
}

static void part4Files() {
    std::printf("== Part 4: PEM and DER files ==\n");
    struct { const char* prefix; EVP_PKEY* key; } items[] = {
        {"ec", genKey("EC", "P-256")}, {"ed25519", genKey("ED25519")}};
    for (auto& it : items) {
        std::string p = it.prefix;
        writeKeyFiles(it.key, p);
        EVP_PKEY *a = loadKey(p + "_private.pem", true, true), *b = loadKey(p + "_private.der", true, false),
                 *c = loadKey(p + "_public.pem", false, true), *d = loadKey(p + "_public.der", false, false);
        bool ok = EVP_PKEY_eq(a, c) == 1 && EVP_PKEY_eq(b, d) == 1 && EVP_PKEY_eq(a, d) == 1 &&
                  EVP_PKEY_eq(b, c) == 1 && EVP_PKEY_eq(a, it.key) == 1;
        std::printf(" wrote %s_{private,public}.{pem,der}\n", it.prefix);
        check(p + ": all four files hold the same key", ok);
        Bytes id1 = keyId(c), id2 = keyId(d);
        check(p + ": key ID identical for PEM and DER", id1 == id2);
        printHex("key ID", id1, 16);
        for (EVP_PKEY* k : {a, b, c, d}) EVP_PKEY_free(k);
        EVP_PKEY_free(it.key);
    }
    std::printf("\n");
}

// Part 5. In-class exercises 1, 3, 4
static void part5Exercises(int spkiP256, int spkiRsa) {
    std::printf("== Part 5: in-class exercises ==\n");
    // Ex 1: SPKI ratio; secp256k1 OID is 5 bytes (1.3.132.0.10) vs 8 for prime256v1
    std::printf(" ex1: SPKI RSA-3072 / P-256 = %d / %d = %.2f\n", spkiRsa, spkiP256,
                (double)spkiRsa / spkiP256);
    EVP_PKEY* k1 = genKey("EC", "secp256k1");
    check("ex1: secp256k1 SPKI is 3 bytes shorter (OID 5 bytes vs 8)", spkiP256 - spkiSize(k1) == 3);
    EVP_PKEY_free(k1);

    // Ex 3: explicit parameters, generated with the command given in the guide
    if (std::system("openssl ecparam -name prime256v1 -param_enc explicit -genkey -noout "
                    "-out explicit.pem 2>/dev/null") == 0) {
        EVP_PKEY* ex = loadKey("explicit.pem", true, true);
        char name[64] = "(none)";
        int fromExplicit = -1;
        if (EVP_PKEY_get_utf8_string_param(ex, OSSL_PKEY_PARAM_GROUP_NAME, name, sizeof name, nullptr) != 1)
            std::strcpy(name, "(none)");
        if (EVP_PKEY_get_int_param(ex, OSSL_PKEY_PARAM_EC_DECODED_FROM_EXPLICIT_PARAMS, &fromExplicit) != 1)
            fromExplicit = -1;
        ERR_clear_error();
        std::printf(" ex3: explicit.pem -> group name \"%s\", decoded-from-explicit = %d\n", name, fromExplicit);
        check("ex3: only the decoded-from-explicit flag reveals explicit parameters", fromExplicit == 1);
        EVP_PKEY_free(ex);
    } else {
        std::printf(" ex3: 'openssl' command not found, skipped\n");
    }

    // Ex 4: an Ed25519 key cannot be used for key agreement
    EVP_PKEY* ed = genKey("ED25519");
    EVP_PKEY_CTX* c = EVP_PKEY_CTX_new_from_pkey(nullptr, ed, nullptr);
    NOTNULL(c);
    bool refused = EVP_PKEY_derive_init(c) <= 0;
    ERR_clear_error();
    check("ex4: EVP_PKEY_derive_init refuses an Ed25519 key", refused);
    EVP_PKEY_CTX_free(c); EVP_PKEY_free(ed);
    std::printf("\n");
}

int main() {
    int spkiP256 = 0, spkiRsa = 0;
    part1Generate(spkiP256, spkiRsa);
    part2Inside();
    part3Raw();
    part4Files();
    part5Exercises(spkiP256, spkiRsa);
    return finish();
}
