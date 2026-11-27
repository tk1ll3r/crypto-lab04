// task_a1_ec_group.cpp -- Lab 04, Task A1
// OpenSSL elliptic-curve group tool:
//   1. list the built-in curves          (EC_get_builtin_curves)
//   2. show the domain parameters of one  (p, a, b, G, n, h of an EC_GROUP)
//   3. list the EC-based TLS key-exchange groups offered by the providers
//      (OSSL_PROVIDER_get_capabilities, capability "TLS-GROUP")
//
// Build: g++ -std=c++17 -Wall -Wextra task_a1_ec_group.cpp -o task_a1 -lcrypto
// Run:   ./task_a1                 interactive menu
//        ./task_a1 list | show <curve> | tls      one command, no menu
//        <curve> = short name (prime256v1, secp384r1), NIST name (P-256),
//                  number from the list, or NID
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/obj_mac.h>
#include <openssl/objects.h>
#include <openssl/params.h>
#include <openssl/provider.h>
#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

// Helpers
[[noreturn]] static void die(const char* what) {
    std::fprintf(stderr, "FAILED: %s\n", what);
    ERR_print_errors_fp(stderr);
    std::exit(1);
}
#define OK1(call)    do { if ((call) != 1) die(#call); } while (0)
#define NOTNULL(ptr) do { if ((ptr) == nullptr) die(#ptr " is NULL"); } while (0)

static void printBnHex(const char* label, const BIGNUM* x) {
    char* s = BN_bn2hex(x);
    NOTNULL(s);
    std::printf(" %-14s0x%s\n", label, s);
    OPENSSL_free(s);                            // strings from BN_bn2* need OPENSSL_free
}

// The built-in curves, in the order OpenSSL returns them.
// First call with (NULL, 0) returns the count, second call fills the array.
static std::vector<EC_builtin_curve> builtinCurves() {
    size_t n = EC_get_builtin_curves(nullptr, 0);
    std::vector<EC_builtin_curve> curves(n);
    if (n == 0 || EC_get_builtin_curves(curves.data(), n) != n) die("EC_get_builtin_curves");
    return curves;
}

static const char* fieldName(const EC_GROUP* g) {
    switch (EC_GROUP_get_field_type(g)) {
    case NID_X9_62_prime_field:          return "prime";
    case NID_X9_62_characteristic_two_field: return "binary";
    default:                             return "?";
    }
}

// 1. List built-in EC curves
static void listCurves() {
    std::vector<EC_builtin_curve> curves = builtinCurves();
    std::printf("\n%zu built-in curves\n", curves.size());
    std::printf(" %3s %5s  %-18s %-7s %5s %-6s  %s\n", "#", "NID", "short name", "NIST", "bits", "field",
                "comment");
    for (size_t i = 0; i < curves.size(); ++i) {
        const int nid = curves[i].nid;
        const char* sn = OBJ_nid2sn(nid);
        const char* nist = EC_curve_nid2nist(nid);      // NULL if the curve has no NIST name
        EC_GROUP* g = EC_GROUP_new_by_curve_name(nid);
        int bits = 0;
        const char* field = "?";
        if (g) { bits = EC_GROUP_get_degree(g); field = fieldName(g); }
        else ERR_clear_error();
        std::printf(" %3zu %5d  %-18s %-7s %5d %-6s  %s\n", i + 1, nid, sn ? sn : "?", nist ? nist : "-",
                    bits, field, curves[i].comment ? curves[i].comment : "");
        EC_GROUP_free(g);
    }
    std::printf("\n");
}

// Curve from user input: number in the list, NID, NIST name or short/long name.
static int curveNid(const std::string& in) {
    if (in.empty()) return NID_undef;
    if (std::all_of(in.begin(), in.end(), [](unsigned char c) { return std::isdigit(c); })) {
        std::vector<EC_builtin_curve> curves = builtinCurves();
        long v = std::strtol(in.c_str(), nullptr, 10);
        if (v >= 1 && (size_t)v <= curves.size()) return curves[(size_t)v - 1].nid;
        for (const EC_builtin_curve& c : curves) if (c.nid == v) return c.nid;
        return NID_undef;
    }
    int nid = EC_curve_nist2nid(in.c_str());           // "P-256"
    if (nid == NID_undef) nid = OBJ_sn2nid(in.c_str());  // "prime256v1"
    if (nid == NID_undef) nid = OBJ_ln2nid(in.c_str());
    if (nid == NID_undef) nid = OBJ_txt2nid(in.c_str()); // OID text "1.2.840.10045.3.1.7"
    return nid;
}

// 2. Show EC domain parameters
static void showCurve(const std::string& name) {
    const int nid = curveNid(name);
    EC_GROUP* g = nid == NID_undef ? nullptr : EC_GROUP_new_by_curve_name(nid);
    if (!g) {
        ERR_clear_error();
        std::printf("\nUnknown curve \"%s\". Use a name from option 1 (e.g. prime256v1, P-384, secp256k1).\n\n",
                    name.c_str());
        return;
    }
    BN_CTX* ctx = BN_CTX_new();
    BIGNUM *p = BN_new(), *a = BN_new(), *b = BN_new(), *t = BN_new();
    EC_POINT* X = EC_POINT_new(g);
    NOTNULL(ctx); NOTNULL(p); NOTNULL(a); NOTNULL(b); NOTNULL(t); NOTNULL(X);
    OK1(EC_GROUP_get_curve(g, p, a, b, ctx));
    const EC_POINT* G = EC_GROUP_get0_generator(g);     // get0: owned by the group
    const BIGNUM* n = EC_GROUP_get0_order(g);
    const BIGNUM* h = EC_GROUP_get0_cofactor(g);
    const bool prime = EC_GROUP_get_field_type(g) == NID_X9_62_prime_field;

    char oid[80] = "?";
    if (ASN1_OBJECT* o = OBJ_nid2obj(nid)) OBJ_obj2txt(oid, sizeof oid, o, 1);
    const char* nist = EC_curve_nid2nist(nid);
    std::printf("\nCurve %s (NID %d, OID %s%s%s)\n", OBJ_nid2sn(nid), nid, oid,
                nist ? ", NIST " : "", nist ? nist : "");
    std::printf(" field         %s, %d bits\n", fieldName(g), EC_GROUP_get_degree(g));
    std::printf(" equation      %s\n", prime ? "y^2 = x^3 + a x + b (mod p)"
                                             : "y^2 + x y = x^3 + a x^2 + b over GF(2^m)");
    printBnHex(prime ? "p" : "poly", p);
    printBnHex("a", a);
    if (prime) {
        OK1(BN_sub(t, p, a));
        if (BN_is_word(t, 3)) std::printf(" %-14s(a = -3 mod p)\n", "");
        else if (BN_is_zero(a)) std::printf(" %-14s(a = 0)\n", "");
    }
    printBnHex("b", b);
    char* gu = EC_POINT_point2hex(g, G, POINT_CONVERSION_UNCOMPRESSED, ctx);
    char* gc = EC_POINT_point2hex(g, G, POINT_CONVERSION_COMPRESSED, ctx);
    NOTNULL(gu); NOTNULL(gc);
    std::printf(" %-14s%s\n", "G (04|x|y)", gu);
    std::printf(" %-14s%s\n", "G compressed", gc);
    OPENSSL_free(gu); OPENSSL_free(gc);
    printBnHex("n (order)", n);
    printBnHex("h (cofactor)", h);
    std::printf(" %-14s%d bits\n", "order size", BN_num_bits(n));
    std::printf(" %-14s~%d bits (Pollard rho, about sqrt(n))\n", "security", BN_num_bits(n) / 2);
    if (size_t seedLen = EC_GROUP_get_seed_len(g)) {
        const unsigned char* seed = EC_GROUP_get0_seed(g);
        std::printf(" %-14s", "seed");
        for (size_t i = 0; i < seedLen; ++i) std::printf("%02X", seed[i]);
        std::printf("\n");
    }
    // Quick consistency check of the parameters: G on the curve and n G = O
    bool onCurve = EC_POINT_is_on_curve(g, G, ctx) == 1;
    OK1(EC_POINT_mul(g, X, nullptr, G, n, ctx));
    bool order = EC_POINT_is_at_infinity(g, X) == 1;
    std::printf(" %-14sG on curve: %s, n*G = O: %s\n\n", "check", onCurve ? "yes" : "NO", order ? "yes" : "NO");

    EC_POINT_free(X); BN_free(p); BN_free(a); BN_free(b); BN_free(t);
    BN_CTX_free(ctx); EC_GROUP_free(g);
}

// 3. List EC-based TLS key-exchange groups
static const char* tlsVersion(int v) {
    switch (v) {
    case 0:      return "any";
    case -1:     return "none";
    case 0x0300: return "SSLv3";
    case 0x0301: return "TLS1.0";
    case 0x0302: return "TLS1.1";
    case 0x0303: return "TLS1.2";
    case 0x0304: return "TLS1.3";
    default:     return "?";
    }
}

struct GroupScan { int shown; int skipped; };

// Called once per TLS-GROUP capability of a provider.
static int onTlsGroup(const OSSL_PARAM params[], void* arg) {
    GroupScan* scan = static_cast<GroupScan*>(arg);
    const char *name = nullptr, *internal = nullptr, *alg = nullptr;
    unsigned int id = 0, secBits = 0;
    int minTls = 0, maxTls = 0;
    const OSSL_PARAM* q;
    if ((q = OSSL_PARAM_locate_const(params, OSSL_CAPABILITY_TLS_GROUP_NAME)) == nullptr ||
        !OSSL_PARAM_get_utf8_string_ptr(q, &name)) return 0;      // malformed: stop
    if ((q = OSSL_PARAM_locate_const(params, OSSL_CAPABILITY_TLS_GROUP_NAME_INTERNAL)))
        OSSL_PARAM_get_utf8_string_ptr(q, &internal);
    if ((q = OSSL_PARAM_locate_const(params, OSSL_CAPABILITY_TLS_GROUP_ALG)))
        OSSL_PARAM_get_utf8_string_ptr(q, &alg);
    if ((q = OSSL_PARAM_locate_const(params, OSSL_CAPABILITY_TLS_GROUP_ID)))
        OSSL_PARAM_get_uint(q, &id);
    if ((q = OSSL_PARAM_locate_const(params, OSSL_CAPABILITY_TLS_GROUP_SECURITY_BITS)))
        OSSL_PARAM_get_uint(q, &secBits);
    if ((q = OSSL_PARAM_locate_const(params, OSSL_CAPABILITY_TLS_GROUP_MIN_TLS)))
        OSSL_PARAM_get_int(q, &minTls);
    if ((q = OSSL_PARAM_locate_const(params, OSSL_CAPABILITY_TLS_GROUP_MAX_TLS)))
        OSSL_PARAM_get_int(q, &maxTls);

    // EC-based = ECDHE on a named curve ("EC") or X25519 / X448; FFDHE groups use "DH".
    const bool ec = alg && (std::strcmp(alg, "EC") == 0 || std::strcmp(alg, "X25519") == 0 ||
                            std::strcmp(alg, "X448") == 0);
    if (!ec) { ++scan->skipped; return 1; }
    ++scan->shown;
    std::printf(" %-16s 0x%04X  %-7s %-16s %4u     %-6s .. %s\n", name, id, alg,
                internal ? internal : "-", secBits, tlsVersion(minTls), tlsVersion(maxTls));
    return 1;                                            // continue with the next group
}

static int scanProvider(OSSL_PROVIDER* prov, void* arg) {
    std::printf(" [provider: %s]\n", OSSL_PROVIDER_get0_name(prov));
    return OSSL_PROVIDER_get_capabilities(prov, "TLS-GROUP", onTlsGroup, arg);
}

static void listTlsGroups() {
    // Make sure the default provider is loaded (it is loaded on demand otherwise).
    OSSL_PROVIDER* def = OSSL_PROVIDER_load(nullptr, "default");
    NOTNULL(def);
    std::printf("\nEC-based TLS key-exchange groups\n");
    std::printf(" %-16s %-7s %-7s %-16s %-7s %s\n", "TLS name", "IANA ID", "alg", "OpenSSL curve", "sec bits",
                "TLS versions");
    GroupScan scan{0, 0};
    if (OSSL_PROVIDER_do_all(nullptr, scanProvider, &scan) != 1) die("OSSL_PROVIDER_do_all");
    std::printf(" %d EC-based groups (%d finite-field DH groups not shown)\n\n", scan.shown, scan.skipped);
    OSSL_PROVIDER_unload(def);
}

static void menu() {
    for (;;) {
        std::printf("OPENSSL ELLIPTIC-CURVE GROUP TOOL\n"
                    "1. List built-in EC curves\n"
                    "2. Show EC domain parameters\n"
                    "3. List EC-based TLS key-exchange groups\n"
                    "4. Exit\n"
                    "Select option: ");
        std::fflush(stdout);
        std::string line;
        if (!std::getline(std::cin, line)) { std::printf("\n"); return; }   // EOF
        if (line == "1") listCurves();
        else if (line == "2") {
            std::printf("Curve name (e.g. prime256v1, P-384, secp256k1, or # from option 1): ");
            std::fflush(stdout);
            std::string name;
            if (!std::getline(std::cin, name)) return;
            showCurve(name);
        }
        else if (line == "3") listTlsGroups();
        else if (line == "4") return;
        else std::printf("\nInvalid option \"%s\"\n\n", line.c_str());
    }
}

int main(int argc, char** argv) {
    std::printf("OpenSSL version: %s\n", OpenSSL_version(OPENSSL_VERSION));
    if (argc == 1) { menu(); return 0; }
    const std::string cmd = argv[1];
    if (cmd == "list" && argc == 2) listCurves();
    else if (cmd == "show" && argc == 3) showCurve(argv[2]);
    else if (cmd == "tls" && argc == 2) listTlsGroups();
    else {
        std::fprintf(stderr, "usage: %s [list | show <curve> | tls]\n", argv[0]);
        return 2;
    }
    return 0;
}
