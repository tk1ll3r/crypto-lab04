# NT219 Lab 04: ECC and digital signatures

C++17 and OpenSSL 3. Each task is one self-contained file that builds with a single command, as in the in-class guide.

| Task | File | Content |
|------|------|---------|
| A  | `task_a_ec_arith.cpp`  | Group law and double-and-add by hand on P-256, P-384, secp256k1; SEC 1 encoding; invalid-curve point |
| A1 | `task_a1_ec_group.cpp` | Built-in curves (`EC_get_builtin_curves`), domain parameters, EC-based TLS groups |
| B  | `task_b_ec_keys.cpp`   | Keys for six curves, Q = dG, keys from raw values, PEM/DER files |
| C  | `task_c_ecdh.cpp`      | ECDH by hand, X25519 Montgomery ladder (RFC 7748), ECIES |
| D  | `task_d_rsa_sig.cpp`   | Textbook RSA forgeries, blinding attack, PKCS#1 v1.5 and PSS by hand |
| E  | `task_e_ecdsa.cpp`     | ECDSA by hand, RFC 6979, nonce-reuse key recovery, malleability, low-s |
| F  | `task_f_eddsa.cpp`     | Ed25519 by hand (RFC 8032 tests 1-3), comparison of seven signature schemes |

## Build and run

```bash
g++ -std=c++17 -Wall -Wextra task_a_ec_arith.cpp  -o task_a  -lcrypto && ./task_a
g++ -std=c++17 -Wall -Wextra task_a1_ec_group.cpp -o task_a1 -lcrypto && ./task_a1
g++ -std=c++17 -Wall -Wextra task_b_ec_keys.cpp   -o task_b  -lcrypto && ./task_b
g++ -std=c++17 -Wall -Wextra task_c_ecdh.cpp      -o task_c  -lcrypto && ./task_c
g++ -std=c++17 -Wall -Wextra task_d_rsa_sig.cpp   -o task_d  -lcrypto && ./task_d
g++ -std=c++17 -Wall -Wextra task_e_ecdsa.cpp     -o task_e  -lcrypto && ./task_e
g++ -std=c++17 -Wall -Wextra -O2 task_f_eddsa.cpp -o task_f  -lcrypto && ./task_f
```

`./task_a1` opens a menu; `./task_a1 list`, `./task_a1 show P-256` and `./task_a1 tls` run one option directly.

With the Makefile:

```bash
make run     # build and run every task
make check   # rebuild with -Wpedantic -Werror and AddressSanitizer/UBSan, then run
make clean   # remove binaries and the key files written by task_b
```

Tasks A–F check themselves and end with `ALL CHECKS PASSED`. Sample outputs are in `outputs/`.

Tested with g++ 13.3 and OpenSSL 3.0.13 on Ubuntu 24.04.
