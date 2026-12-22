SSL ?= $(firstword $(wildcard .deps/openssl /opt/homebrew/opt/openssl@3 /usr/local/opt/openssl@3))
CFLAGS = -std=c11 -Wall -Wextra -O2 -Isrc
ifeq ($(shell uname -s),Darwin)
CFLAGS += -mmacosx-version-min=15.0
endif
ifneq ($(SSL),)
CFLAGS += -I$(SSL)/include
TLS = $(SSL)/lib/libssl.a
LIB = $(SSL)/lib/libcrypto.a
else
TLS = -lssl
LIB = -lcrypto
endif
CORE = src/sm2.c src/sm4.c src/file.c src/ot.c
ot: $(CORE) src/main.c src/lan.c src/http.c src/folder.c src/io.h src/ot.h
	$(CC) $(CFLAGS) $(CORE) src/main.c src/lan.c src/http.c src/folder.c $(TLS) $(LIB) -o ot
check: ot
	mkdir -p work
	$(CC) $(CFLAGS) -DOT_TEST $(CORE) tests.c $(LIB) -o work/test
	./work/test
clean:
	rm -f ot work/test
.PHONY: check clean

.PHONY: bench
bench:
	mkdir -p work experiments
	$(CC) $(CFLAGS) -Dwrap=real_wrap -Dunwrap=real_unwrap -c src/sm2.c -o work/bench_sm2.o
	$(CC) $(CFLAGS) -Dsm4_ctr=real_ctr -c src/sm4.c -o work/bench_sm4.o
	$(CC) $(CFLAGS) -DOT_BENCH src/file.c src/ot.c benchmark.c work/bench_sm2.o work/bench_sm4.o $(LIB) -o work/benchmark
	@set -e; d=$$(mktemp -d experiments/run-$$(date +%Y%m%d-%H%M%S)-XXXXXX); \
	echo "$$d"; cp -R src Makefile benchmark.c tests.c "$$d/"; \
	(date "+%FT%T%z"; uname -sm; sw_vers 2>/dev/null || true; $(CC) --version; echo "$(CFLAGS)") > "$$d/environment.txt"; \
	./work/benchmark > "$$d/raw.csv" 2> "$$d/check.log"; \
	date "+%FT%T%z" >> "$$d/environment.txt"; cat "$$d/check.log"
