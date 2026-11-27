// task_a_ec_arith.cpp -- Lab 04, Task A (in class)
// Elliptic-curve arithmetic over a prime field, written by hand with BIGNUM
// and compared with OpenSSL's EC_POINT functions.
//   Part 1: the group law on NIST P-256, case by case
//   Part 2: double-and-add on P-256, P-384 and secp256k1 vs EC_POINT_mul
//   Part 3: point validation, SEC 1 encoding, an invalid-curve point
//   Part 4: in-class exercises 1-3 (2G by the formula, a = -3, inversion count)
//
// Build: g++ -std=c++17 -Wall -Wextra task_a_ec_arith.cpp -o task_a -lcrypto
// Run:   ./task_a
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/err.h>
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

// A point in affine coordinates; inf = true means the point at infinity O.
// Curve: y^2 = x^3 + a x + b (mod p)
struct Curve { BIGNUM *p, *a, *b; };
struct Pt { BIGNUM *x, *y; bool inf; };

static Pt newPt() { Pt P{BN_new(), BN_new(), true}; NOTNULL(P.x); NOTNULL(P.y); return P; }
static void freePt(Pt& P) { BN_free(P.x); BN_free(P.y); }
static void copyPt(Pt& R, const Pt& P) {
    NOTNULL(BN_copy(R.x, P.x)); NOTNULL(BN_copy(R.y, P.y)); R.inf = P.inf;
}
static bool samePt(const Pt& A, const Pt& B) {
    if (A.inf || B.inf) return A.inf == B.inf;
    return BN_cmp(A.x, B.x) == 0 && BN_cmp(A.y, B.y) == 0;
}

static bool onCurve(const Curve& E, const Pt& P, BN_CTX* ctx) {
    if (P.inf) return true;
    BnFrame f(ctx);
    BIGNUM *l = f.get(), *r = f.get(), *t = f.get();
    OK1(BN_mod_sqr(l, P.y, E.p, ctx));                   // y^2
    OK1(BN_mod_sqr(r, P.x, E.p, ctx));
    OK1(BN_mod_mul(r, r, P.x, E.p, ctx));                // x^3
    OK1(BN_mod_mul(t, E.a, P.x, E.p, ctx));
    OK1(BN_mod_add(r, r, t, E.p, ctx));                  // + a x
    OK1(BN_mod_add(r, r, E.b, E.p, ctx));                // + b
    return BN_cmp(l, r) == 0;
}

// Field inversions done by ecAdd (exercise 3)
static unsigned long g_inversions = 0;

// Point addition R = P + Q (chord-and-tangent rule). R may alias P or Q.
//   P = O -> R = Q;  Q = O -> R = P;  x1 = x2, y1 = -y2 (mod p) -> R = O
//   lambda = (y2 - y1)/(x2 - x1)   if P != Q   (chord)
//   lambda = (3 x1^2 + a)/(2 y1)   if P == Q   (tangent)
//   x3 = lambda^2 - x1 - x2,  y3 = lambda (x1 - x3) - y1
// b never appears: the formulas work on ANY curve with the same a.
static void ecAdd(const Curve& E, Pt& R, const Pt& P, const Pt& Q, BN_CTX* ctx) {
    if (P.inf) { copyPt(R, Q); return; }
    if (Q.inf) { copyPt(R, P); return; }
    BnFrame f(ctx);
    BIGNUM *num = f.get(), *den = f.get(), *lam = f.get(), *x3 = f.get(), *y3 = f.get();

    if (BN_cmp(P.x, Q.x) == 0) {
        OK1(BN_mod_add(num, P.y, Q.y, E.p, ctx));        // y1 + y2
        if (BN_is_zero(num)) { R.inf = true; return; }   // Q = -P -> O
        OK1(BN_mod_sqr(num, P.x, E.p, ctx));             // tangent: 3 x1^2 + a
        OK1(BN_mul_word(num, 3));
        OK1(BN_mod_add(num, num, E.a, E.p, ctx));
        OK1(BN_mod_add(den, P.y, P.y, E.p, ctx));        //          2 y1
    } else {
        OK1(BN_mod_sub(num, Q.y, P.y, E.p, ctx));        // chord:   y2 - y1
        OK1(BN_mod_sub(den, Q.x, P.x, E.p, ctx));        //          x2 - x1
    }
    NOTNULL(BN_mod_inverse(den, den, E.p, ctx));         // division = * inverse
    ++g_inversions;
    OK1(BN_mod_mul(lam, num, den, E.p, ctx));

    OK1(BN_mod_sqr(x3, lam, E.p, ctx));                  // x3 = lam^2 - x1 - x2
    OK1(BN_mod_sub(x3, x3, P.x, E.p, ctx));
    OK1(BN_mod_sub(x3, x3, Q.x, E.p, ctx));
    OK1(BN_mod_sub(y3, P.x, x3, E.p, ctx));              // y3 = lam (x1 - x3) - y1
    OK1(BN_mod_mul(y3, lam, y3, E.p, ctx));
    OK1(BN_mod_sub(y3, y3, P.y, E.p, ctx));

    NOTNULL(BN_copy(R.x, x3)); NOTNULL(BN_copy(R.y, y3)); R.inf = false;
}

// Scalar multiplication R = k P, double-and-add from the most significant bit
// (same structure as square-and-multiply in Lab 2). NOT constant time.
static void ecMul(const Curve& E, Pt& R, const BIGNUM* k, const Pt& P, BN_CTX* ctx) {
    Pt acc = newPt();                                    // acc = O
    for (int i = BN_num_bits(k) - 1; i >= 0; --i) {
        ecAdd(E, acc, acc, acc, ctx);                    // double
        if (BN_is_bit_set(k, i)) ecAdd(E, acc, acc, P, ctx);   // add
    }
    copyPt(R, acc);
    freePt(acc);
}

// Bridges between our Pt and OpenSSL's EC_POINT
static void fromOpenSSL(const EC_GROUP* g, const EC_POINT* P, Pt& out, BN_CTX* ctx) {
    out.inf = EC_POINT_is_at_infinity(g, P) == 1;
    if (!out.inf) OK1(EC_POINT_get_affine_coordinates(g, P, out.x, out.y, ctx));
}
static EC_POINT* toOpenSSL(const EC_GROUP* g, const Pt& P, BN_CTX* ctx) {
    EC_POINT* R = EC_POINT_new(g);
    NOTNULL(R);
    if (!P.inf) OK1(EC_POINT_set_affine_coordinates(g, R, P.x, P.y, ctx));   // checks on-curve
    return R;                                            // a new point is O
}
static bool sameAs(const EC_GROUP* g, const Pt& P, const EC_POINT* Q, BN_CTX* ctx) {
    Pt T = newPt();
    fromOpenSSL(g, Q, T, ctx);
    bool ok = samePt(P, T);
    freePt(T);
    return ok;
}

// A named curve: (p, a, b) and G read from OpenSSL, plus its order n.
struct NamedCurve { Curve E; EC_GROUP* g; const BIGNUM* n; Pt G; };
static NamedCurve loadCurve(int nid, BN_CTX* ctx) {
    NamedCurve C{{BN_new(), BN_new(), BN_new()}, EC_GROUP_new_by_curve_name(nid), nullptr, newPt()};
    NOTNULL(C.E.p); NOTNULL(C.E.a); NOTNULL(C.E.b); NOTNULL(C.g);
    OK1(EC_GROUP_get_curve(C.g, C.E.p, C.E.a, C.E.b, ctx));   // domain parameters
    C.n = EC_GROUP_get0_order(C.g);                           // get0: borrowed
    fromOpenSSL(C.g, EC_GROUP_get0_generator(C.g), C.G, ctx);
    return C;
}
static void freeCurve(NamedCurve& C) {
    BN_free(C.E.p); BN_free(C.E.a); BN_free(C.E.b); freePt(C.G); EC_GROUP_free(C.g);
}

// Part 1. The group law on P-256, case by case
static void part1GroupLaw(BN_CTX* ctx) {
    std::printf("== Part 1: group law on NIST P-256 ==\n");
    NamedCurve C = loadCurve(NID_X9_62_prime256v1, ctx);
    printBnBits("p", C.E.p);
    printBnBits("n (order)", C.n);
    printBnBits("G.x", C.G.x);
    check("G is on the curve (our check)", onCurve(C.E, C.G, ctx));

    const EC_POINT* Gs = EC_GROUP_get0_generator(C.g);
    EC_POINT* R = EC_POINT_new(C.g);
    NOTNULL(R);
    Pt P2 = newPt(), P3 = newPt(), T = newPt(), O = newPt(), negG = newPt();

    ecAdd(C.E, P2, C.G, C.G, ctx);                      // tangent case
    OK1(EC_POINT_dbl(C.g, R, Gs, ctx));
    printBnBits("2G.x", P2.x);
    check("doubling: G + G == EC_POINT_dbl(G)", sameAs(C.g, P2, R, ctx));

    ecAdd(C.E, P3, P2, C.G, ctx);                       // chord case
    EC_POINT* P2s = toOpenSSL(C.g, P2, ctx);
    OK1(EC_POINT_add(C.g, R, P2s, Gs, ctx));
    check("addition: 2G + G == EC_POINT_add(2G, G)", sameAs(C.g, P3, R, ctx));

    ecAdd(C.E, T, C.G, O, ctx);                         // identity
    check("identity: G + O == G", samePt(T, C.G));

    NOTNULL(BN_copy(negG.x, C.G.x));                    // -G = (x, p - y)
    OK1(BN_sub(negG.y, C.E.p, C.G.y));
    negG.inf = false;
    ecAdd(C.E, T, C.G, negG, ctx);
    check("inverse:   G + (-G) == O", T.inf);

    BIGNUM* k = BN_new();
    NOTNULL(k);
    NOTNULL(BN_copy(k, C.n));
    OK1(BN_sub_word(k, 1));
    ecMul(C.E, T, k, C.G, ctx);
    check("(n-1) G == -G", samePt(T, negG));

    bool same = true;
    Pt acc = newPt();
    for (int i = 1; i <= 50; ++i) {                     // iG by repeated addition
        ecAdd(C.E, acc, acc, C.G, ctx);
        OK1(BN_set_word(k, i));
        OK1(EC_POINT_mul(C.g, R, k, nullptr, nullptr, ctx));
        same &= sameAs(C.g, acc, R, ctx);
    }
    check("iG by repeated addition == EC_POINT_mul, i = 1..50", same);

    Pt A = newPt(), B = newPt(), L = newPt(), Rr = newPt();
    OK1(BN_rand_range(k, C.n)); ecMul(C.E, A, k, C.G, ctx);   // public test points
    OK1(BN_rand_range(k, C.n)); ecMul(C.E, B, k, C.G, ctx);
    ecAdd(C.E, L, A, B, ctx); ecAdd(C.E, L, L, C.G, ctx);     // (A + B) + G
    ecAdd(C.E, Rr, B, C.G, ctx); ecAdd(C.E, Rr, A, Rr, ctx);  // A + (B + G)
    check("associativity: (A + B) + G == A + (B + G)", samePt(L, Rr));
    ecAdd(C.E, L, A, B, ctx); ecAdd(C.E, Rr, B, A, ctx);
    check("commutativity: A + B == B + A", samePt(L, Rr));
    std::printf("\n");

    for (Pt* p : {&P2, &P3, &T, &O, &negG, &acc, &A, &B, &L, &Rr}) freePt(*p);
    EC_POINT_free(R); EC_POINT_free(P2s); BN_free(k); freeCurve(C);
}

// Part 2. Double-and-add on three standard curves
static void part2Curves(BN_CTX* ctx) {
    std::printf("== Part 2: double-and-add vs EC_POINT_mul ==\n");
    struct { int nid; const char* name; } curves[] = {
        {NID_X9_62_prime256v1, "P-256"}, {NID_secp384r1, "P-384"}, {NID_secp256k1, "secp256k1"}};
    for (auto& c : curves) {
        NamedCurve C = loadCurve(c.nid, ctx);
        EC_POINT* R = EC_POINT_new(C.g);
        BIGNUM* k = BN_new();
        Pt M = newPt();
        NOTNULL(R); NOTNULL(k);
        bool same = true;
        for (int i = 0; i < 10; ++i) {
            OK1(BN_rand_range(k, C.n));                 // random scalar in [0, n)
            ecMul(C.E, M, k, C.G, ctx);
            OK1(EC_POINT_mul(C.g, R, k, nullptr, nullptr, ctx));
            same &= sameAs(C.g, M, R, ctx);
        }
        std::printf(" %-10s p: %d bits, a = %s\n", c.name, BN_num_bits(C.E.p),
                    BN_is_zero(C.E.a) ? "0" : "p - 3");
        check("  10 random k: double-and-add == EC_POINT_mul", same);
        ecMul(C.E, M, C.n, C.G, ctx);
        check("  n G == O", M.inf);
        NOTNULL(BN_copy(k, C.n));
        OK1(BN_add_word(k, 1));
        ecMul(C.E, M, k, C.G, ctx);
        check("  (n+1) G == G", samePt(M, C.G));
        freePt(M); BN_free(k); EC_POINT_free(R); freeCurve(C);
    }
    std::printf("\n");
}

// Part 3. Validation, encoding and an invalid-curve point
static void part3Validation(BN_CTX* ctx) {
    std::printf("== Part 3: point validation and encoding (P-256) ==\n");
    NamedCurve C = loadCurve(NID_X9_62_prime256v1, ctx);
    BIGNUM* k = BN_new();
    EC_POINT *Ps = EC_POINT_new(C.g), *Q = EC_POINT_new(C.g);
    NOTNULL(k); NOTNULL(Ps); NOTNULL(Q);
    OK1(BN_rand_range(k, C.n));
    OK1(EC_POINT_mul(C.g, Ps, k, nullptr, nullptr, ctx));
    unsigned char unc[65], cmp[33];
    size_t lu = EC_POINT_point2oct(C.g, Ps, POINT_CONVERSION_UNCOMPRESSED, unc, sizeof unc, ctx);
    size_t lc = EC_POINT_point2oct(C.g, Ps, POINT_CONVERSION_COMPRESSED, cmp, sizeof cmp, ctx);
    if (lu != 65 || lc != 33) die("EC_POINT_point2oct");
    printHex("uncompressed", unc, lu, 20);
    printHex("compressed", cmp, lc, 20);
    check("uncompressed starts with 04, compressed with 02/03",
          unc[0] == 0x04 && (cmp[0] == 0x02 || cmp[0] == 0x03));
    check("compressed prefix = 02 + (y mod 2)", cmp[0] == 0x02 + (unc[64] & 1));
    OK1(EC_POINT_oct2point(C.g, Q, cmp, lc, ctx));       // decompress: solves for y
    check("compressed point decodes to the same point", EC_POINT_cmp(C.g, Q, Ps, ctx) == 0);

    unsigned char bad[65];
    std::memcpy(bad, unc, 65);
    bad[64] ^= 0x01;                                     // change y: off the curve
    check("off-curve point is rejected by EC_POINT_oct2point",
          EC_POINT_oct2point(C.g, Q, bad, 65, ctx) != 1);
    ERR_clear_error();

    // Invalid-curve point: (x, y) on y^2 = x^3 + a x + b' with b' = b + 1.
    Curve E2{C.E.p, C.E.a, BN_new()};
    NOTNULL(E2.b);
    NOTNULL(BN_copy(E2.b, C.E.b));
    OK1(BN_add_word(E2.b, 1));
    Pt A = newPt();
    BIGNUM *rhs = BN_new(), *t = BN_new();
    NOTNULL(rhs); NOTNULL(t);
    for (unsigned long x = 1;; ++x) {                    // first x with a square rhs
        OK1(BN_set_word(A.x, x));
        OK1(BN_mod_sqr(rhs, A.x, E2.p, ctx)); OK1(BN_mod_mul(rhs, rhs, A.x, E2.p, ctx));
        OK1(BN_mod_mul(t, E2.a, A.x, E2.p, ctx)); OK1(BN_mod_add(rhs, rhs, t, E2.p, ctx));
        OK1(BN_mod_add(rhs, rhs, E2.b, E2.p, ctx));
        if (BN_mod_sqrt(A.y, rhs, E2.p, ctx)) break;
        ERR_clear_error();                               // not a square: try the next x
    }
    A.inf = false;
    printBn("attacker x", A.x);
    check("attacker's point is NOT on P-256", !onCurve(C.E, A, ctx));
    check("... but it is on the curve with b' = b + 1", onCurve(E2, A, ctx));
    EC_GROUP* g2 = EC_GROUP_new_curve_GFp(E2.p, E2.a, E2.b, ctx);   // the attacker's curve
    NOTNULL(g2);
    EC_POINT *A2 = toOpenSSL(g2, A, ctx), *R2 = EC_POINT_new(g2);
    NOTNULL(R2);
    Pt M = newPt();
    ecMul(C.E, M, k, A, ctx);                            // "P-256" code, wrong-curve input
    OK1(EC_POINT_mul(g2, R2, nullptr, A2, k, ctx));
    check("our P-256 ecMul silently computes k*A on the other curve", sameAs(g2, M, R2, ctx));
    unsigned char enc[65];
    enc[0] = 0x04;
    if (BN_bn2binpad(A.x, enc + 1, 32) != 32 || BN_bn2binpad(A.y, enc + 33, 32) != 32) die("encode");
    check("EC_POINT_oct2point on P-256 rejects it", EC_POINT_oct2point(C.g, Q, enc, 65, ctx) != 1);
    ERR_clear_error();
    std::printf(" -> without the on-curve check, k * (attacker point) leaks k modulo small factors\n");
    std::printf("    of the other curve's order (invalid-curve attack)\n\n");

    freePt(A); freePt(M); BN_free(E2.b); BN_free(rhs); BN_free(t); BN_clear_free(k);
    EC_POINT_free(Ps); EC_POINT_free(Q); EC_POINT_free(A2); EC_POINT_free(R2);
    EC_GROUP_free(g2); freeCurve(C);
}

// Part 4. In-class exercises 1-3
static void part4Exercises(BN_CTX* ctx) {
    std::printf("== Part 4: in-class exercises ==\n");
    NamedCurve C = loadCurve(NID_X9_62_prime256v1, ctx);
    BIGNUM *lam = BN_new(), *num = BN_new(), *den = BN_new(), *x3 = BN_new(), *y3 = BN_new(),
           *f = BN_new(), *g = BN_new(), *k = BN_new(), *known = nullptr;
    for (BIGNUM* v : {lam, num, den, x3, y3, f, g, k}) NOTNULL(v);

    // Ex 1: 2G from the tangent formula with a = -3: lambda = (3x^2 - 3) / (2y)
    OK1(BN_mod_sqr(num, C.G.x, C.E.p, ctx));
    OK1(BN_mul_word(num, 3));
    OK1(BN_sub_word(num, 3));
    OK1(BN_nnmod(num, num, C.E.p, ctx));
    OK1(BN_mod_add(den, C.G.y, C.G.y, C.E.p, ctx));
    NOTNULL(BN_mod_inverse(den, den, C.E.p, ctx));
    OK1(BN_mod_mul(lam, num, den, C.E.p, ctx));
    OK1(BN_mod_sqr(x3, lam, C.E.p, ctx));
    OK1(BN_mod_sub(x3, x3, C.G.x, C.E.p, ctx));
    OK1(BN_mod_sub(x3, x3, C.G.x, C.E.p, ctx));          // x3 = lam^2 - 2x
    OK1(BN_mod_sub(y3, C.G.x, x3, C.E.p, ctx));
    OK1(BN_mod_mul(y3, lam, y3, C.E.p, ctx));
    OK1(BN_mod_sub(y3, y3, C.G.y, C.E.p, ctx));          // y3 = lam (x - x3) - y
    printBnHex("lambda", lam);
    printBnHex("x(2G)", x3);
    printBnHex("y(2G)", y3);
    if (!BN_hex2bn(&known, "7CF27B188D034F7E8A52380304B51AC3C08969E277F21B35A60B48FC47669978"))
        die("BN_hex2bn");
    check("ex1: x(2G) by the formula == published value 7CF27B18...", BN_cmp(x3, known) == 0);

    // Ex 2: a = -3  =>  3x^2 + a = 3(x - 1)(x + 1)
    NOTNULL(BN_copy(f, C.G.x)); OK1(BN_sub_word(f, 1));
    NOTNULL(BN_copy(g, C.G.x)); OK1(BN_add_word(g, 1));
    OK1(BN_mod_mul(f, f, g, C.E.p, ctx));
    OK1(BN_mul_word(f, 3)); OK1(BN_nnmod(f, f, C.E.p, ctx));
    check("ex2: P-256 tangent numerator 3x^2 - 3 == 3(x - 1)(x + 1)", BN_cmp(f, num) == 0);

    // Ex 3: field inversions in ecMul for a 256-bit k
    do { OK1(BN_rand_range(k, C.n)); } while (BN_num_bits(k) != 256);
    Pt R = newPt();
    g_inversions = 0;
    ecMul(C.E, R, k, C.G, ctx);
    int ones = 0;
    for (int i = 0; i < BN_num_bits(k); ++i) ones += BN_is_bit_set(k, i);
    std::printf(" 256-bit k with %d one-bits -> %lu inversions\n", ones, g_inversions);
    check("ex3: inversions == (bits - 1) doublings + (ones - 1) additions",
          g_inversions == (unsigned long)(BN_num_bits(k) - 1 + ones - 1));
    std::printf("\n");

    for (BIGNUM* v : {lam, num, den, x3, y3, f, g, k, known}) BN_free(v);
    freePt(R); freeCurve(C);
}

int main() {
    BN_CTX* ctx = BN_CTX_new();
    NOTNULL(ctx);
    part1GroupLaw(ctx);
    part2Curves(ctx);
    part3Validation(ctx);
    part4Exercises(ctx);
    BN_CTX_free(ctx);
    return finish();
}
