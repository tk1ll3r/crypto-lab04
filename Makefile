# Lab 04 -- ECC and digital signatures. Every task is one self-contained file
# built with the exact command of the in-class guide.
#   make run      build and run all tasks (task_a1 with list, show P-256, tls)
#   make task_c   build one task
#   make check    rebuild with -Wpedantic -Werror + AddressSanitizer/UBSan and run
#   make clean    remove binaries and the key files written by task_b
CXX ?= g++

TASKS := task_a task_a1 task_b task_c task_d task_e task_f

all: $(TASKS)

task_a: task_a_ec_arith.cpp
	$(CXX) -std=c++17 -Wall -Wextra task_a_ec_arith.cpp -o task_a -lcrypto
task_a1: task_a1_ec_group.cpp
	$(CXX) -std=c++17 -Wall -Wextra task_a1_ec_group.cpp -o task_a1 -lcrypto
task_b: task_b_ec_keys.cpp
	$(CXX) -std=c++17 -Wall -Wextra task_b_ec_keys.cpp -o task_b -lcrypto
task_c: task_c_ecdh.cpp
	$(CXX) -std=c++17 -Wall -Wextra task_c_ecdh.cpp -o task_c -lcrypto
task_d: task_d_rsa_sig.cpp
	$(CXX) -std=c++17 -Wall -Wextra task_d_rsa_sig.cpp -o task_d -lcrypto
task_e: task_e_ecdsa.cpp
	$(CXX) -std=c++17 -Wall -Wextra task_e_ecdsa.cpp -o task_e -lcrypto
task_f: task_f_eddsa.cpp
	$(CXX) -std=c++17 -Wall -Wextra -O2 task_f_eddsa.cpp -o task_f -lcrypto

run: all
	@for t in $(TASKS); do echo "########## $$t"; if [ $$t = task_a1 ]; then ./$$t list && ./$$t show P-256 && ./$$t tls; else ./$$t; fi || exit 1; echo; done

check:
	@for f in task_*_*.cpp; do \
	  $(CXX) -std=c++17 -Wall -Wextra -Wpedantic -Werror -g -O1 -fsanitize=address,undefined \
	    $$f -o $${f%.cpp}.asan -lcrypto || exit 1; \
	  if [ $$f = task_a1_ec_group.cpp ]; then \
	    for a in list "show P-256" tls; do ./$${f%.cpp}.asan $$a < /dev/null > /dev/null || exit 1; done; \
	  else ./$${f%.cpp}.asan < /dev/null > /dev/null || exit 1; fi; \
	  echo "$$f: -Wpedantic -Werror + ASan/UBSan OK"; \
	done; rm -f *.asan

clean:
	rm -f $(TASKS) task_a1 *.asan ec_*.pem ec_*.der ed25519_*.pem ed25519_*.der explicit.pem

.PHONY: all run check clean
