# Two WebAssembly modules and the host libraries that drive them. The parser has no keys; the signer
# has nothing else. docs/module-abi.md is the convention both follow.
#
#   make              build both modules
#   make test         vectors, every host library and the layout (check-wasm needs wasm-tools)
#   make deps         fetch libsecp256k1 at its pinned commit (the signer needs it)
LLVM     ?= /opt/homebrew/opt/llvm/bin
WASI     ?= /opt/homebrew/opt/wasi-libc/share/wasi-sysroot
RTLIB    ?= /opt/homebrew/opt/wasi-runtimes/share/wasi-runtimes/lib/wasm32-unknown-wasip1
WASM_OPT ?= wasm-opt
TOOLS    := LLVM=$(LLVM) WASI=$(WASI) RTLIB=$(RTLIB) WASM_OPT=$(WASM_OPT)

# Lime1: WebAssembly 1.0 plus seven phase-5 features, defined in WebAssembly/tool-conventions/Lime.md
# and promised not to change. Passing it to the linker makes it a gate: if a dependency ever starts
# using SIMD or threads, the link fails instead of the module quietly requiring more of a runtime.
LIME1 := mutable-globals,multivalue,sign-ext,nontrapping-fptoint,bulk-memory-opt,extended-const,call-indirect-overlong
LIME_FLAGS := -mcpu=lime1 -Xlinker --features=$(LIME1)

# Pinned, not a tag: a library that holds keys must not vary by the day it was fetched
SECP      := third_party/secp256k1
SECP_REV  := 46db787112beabdb5e17e0dc35680716f1057e7b
COMB      ?= -DCOMB_BLOCKS=2 -DCOMB_TEETH=5
SECP_DEFS := -DENABLE_MODULE_EXTRAKEYS=1 -DENABLE_MODULE_SCHNORRSIG=1 -DENABLE_MODULE_RECOVERY=1 -DECMULT_WINDOW_SIZE=2 \
             -DUSE_EXTERNAL_DEFAULT_CALLBACKS=1 $(COMB)
WAMR_REV := 25bd7eb63e828e4bd242cc9b38d260b4b31c6605
WAMR_ROOT ?= third_party/wasm-micro-runtime
WAMR_BUILD := build/wamr
WAMR_SYSTEM := $(shell uname -s)
WAMR_PLATFORM := $(shell echo $(WAMR_SYSTEM) | tr 'A-Z' 'a-z')
WAMR_LIB_EXT := $(if $(filter Darwin,$(WAMR_SYSTEM)),dylib,so)
NODE_INCLUDE ?= $(shell node -p 'process.execPath.replace(/bin\/node$$/, "include/node")')
ifeq ($(WAMR_SYSTEM),Darwin)
WAMR_NODE_LINK := -bundle -undefined dynamic_lookup
else
WAMR_NODE_LINK := -shared -fPIC
endif

SIGNER_SRC := signer/wasm_main.c signer/core.c signer/address.c signer/bip32.c signer/sighash.c \
  signer/bip39.c signer/seedqr.c signer/bip85.c signer/multisig.c signer/cbor.c signer/ripemd160.c signer/sha512.c signer/secp_callbacks.c \
  signer/secp256k1_unity.c signer/multisig_cbor.c \
  parser/c/src/tx.c parser/c/src/sha256.c
PARSER_C_SRC := $(wildcard parser/c/src/*.c)
C_FORMAT_FILES := $(PARSER_C_SRC) parser/tools/wamr_node.c $(wildcard parser/c/include/*.h parser/tests/*.c signer/*.c signer/tests/*.c) \
  $(filter-out signer/bip39_words.h,$(wildcard signer/*.h))

all: build/parser.wasm build/parser-no-ur.wasm build/signer.wasm
.PHONY: all

deps:
	mkdir -p third_party
	git clone --filter=blob:none https://github.com/bitcoin-core/secp256k1.git $(SECP)
	cd $(SECP) && git checkout --detach $(SECP_REV)
.PHONY: deps

wamr-deps:
	mkdir -p $(dir $(WAMR_ROOT))
	git clone --depth 1 --branch WAMR-2.4.5 https://github.com/wasm-micro-runtime/wasm-micro-runtime.git $(WAMR_ROOT)
	cd $(WAMR_ROOT) && test "$$(git rev-parse HEAD)" = "$(WAMR_REV)"
.PHONY: wamr-deps

$(WAMR_BUILD)/libiwasm.$(WAMR_LIB_EXT):
	cmake -S $(WAMR_ROOT)/product-mini/platforms/$(WAMR_PLATFORM) -B $(WAMR_BUILD) \
	  -DWAMR_BUILD_INTERP=1 -DWAMR_BUILD_FAST_INTERP=0 -DWAMR_BUILD_DEBUG_INTERP=0 \
	  -DWAMR_BUILD_AOT=0 -DWAMR_BUILD_SIMD=0 -DWAMR_BUILD_LIBC_BUILTIN=0 \
	  -DWAMR_BUILD_LIBC_WASI=0 -DBUILD_SHARED_LIBS=ON
	cmake --build $(WAMR_BUILD) --parallel

build/wamr.node: parser/tools/wamr_node.c $(WAMR_BUILD)/libiwasm.$(WAMR_LIB_EXT)
	$(CC) $(WAMR_NODE_LINK) -DNODE_GYP_MODULE_NAME=wamr_node -I$(NODE_INCLUDE) \
	  -I$(WAMR_ROOT)/core/iwasm/include $< -L$(WAMR_BUILD) -liwasm \
	  -Wl,-rpath,$(abspath $(WAMR_BUILD)) -o $@

check-wamr: build/parser.wasm build/signer.wasm build/wamr.node
	$(MAKE) -C parser build/vectors/own_p2wpkh_1in.psbt
	PARSER_RUNTIME=wamr node parser/tools/run_tests.mjs build/parser.wasm parser/build/vectors \
	  parser/tests/rpc_psbt.json parser/tests/ur_vectors.json
	WASM_RUNTIME=wamr node signer/hosts/js/test.mjs
	node signer/hosts/js/dump.mjs build/signer.wasm build/parser.wasm $(PSBT_VECTOR) > build/host-v8.out
	WASM_RUNTIME=wamr node signer/hosts/js/dump.mjs build/signer.wasm build/parser.wasm $(PSBT_VECTOR) > build/host-wamr.out
	diff build/host-v8.out build/host-wamr.out && echo "V8 and WAMR agree"
.PHONY: check-wamr

# The Python host on WAMR against the JavaScript host on V8: the path a SeedSigner fork would take
check-python: build/parser.wasm build/signer.wasm $(WAMR_BUILD)/libiwasm.$(WAMR_LIB_EXT)
	$(MAKE) -C parser build/vectors/own_p2wpkh_1in.psbt
	node signer/hosts/js/dump.mjs build/signer.wasm build/parser.wasm $(PSBT_VECTOR) > build/host-v8.out
	BITWASM_SIGNER_LIBIWASM=$(abspath $(WAMR_BUILD))/libiwasm.$(WAMR_LIB_EXT) \
	  python3 signer/hosts/python/dump.py build/signer.wasm build/parser.wasm $(PSBT_VECTOR) > build/host-python.out
	diff build/host-v8.out build/host-python.out && echo "JavaScript on V8 and Python on WAMR agree"
.PHONY: check-python

# The seed and key layer against libwally-core, which Core has no RPC for (tools/check_against_wally.py).
# libwally is an oracle here and never a dependency: it is asked the same questions, no shipped module links to it
WALLY_PYTHON ?= python3
WALLY_VENV := build/wally
check-wally-diff: build/signer.wasm $(WAMR_BUILD)/libiwasm.$(WAMR_LIB_EXT)
	@$(WALLY_PYTHON) -c "import wallycore" 2>/dev/null || { echo \
	  "no wallycore for $(WALLY_PYTHON): make wally-deps, then make check-wally-diff WALLY_PYTHON=$(WALLY_VENV)/bin/python"; exit 1; }
	BITWASM_SIGNER_LIBIWASM=$(abspath $(WAMR_BUILD))/libiwasm.$(WAMR_LIB_EXT) \
	  $(WALLY_PYTHON) tools/check_against_wally.py build/signer.wasm
.PHONY: check-wally-diff

# wallycore publishes no wheel for the newest CPython, so the oracle gets a 3.11 environment of its own
wally-deps:
	uv venv -p 3.11 $(WALLY_VENV)
	uv pip install --python $(WALLY_VENV)/bin/python wallycore
.PHONY: wally-deps

check-deps:
	@test -d $(SECP) || { echo "run make deps first"; exit 1; }
	@cd $(SECP) && test "$$(git rev-parse HEAD)" = "$(SECP_REV)" \
	  && echo "secp256k1 at its pinned commit" || { echo "secp256k1 is NOT at $(SECP_REV)"; exit 1; }
.PHONY: check-deps

# --- which parser ---
#
# Both implementations return the same plan for every vector (parser/BENCHMARK.md has the numbers and
# why they differ). C is the default because it is what the device can afford: on WAMR's interpreter
# the Rust parse costs 3.5x the instructions, and its AOT form wants more pool than the RP2350 has.
#
#   make                      the C
#   make PARSER_IMPL=rust     the Rust
PARSER_IMPL ?= c

ifeq ($(PARSER_IMPL),rust)
build/parser.wasm: build/parser-rs.wasm
	@mkdir -p build && cp $< $@
	@shasum -a 256 $@
else
# The C keeps its own Makefile, so the build that produces the released bytes does not change by being
# rewritten here
build/parser.wasm: $(wildcard parser/c/src/*.c parser/c/include/*.h)
	$(MAKE) -C parser build/parser.wasm $(TOOLS)
	@mkdir -p build && cp parser/build/parser.wasm $@
	@shasum -a 256 $@
endif

# The C parser without UR (parser/README.md), for hosts that reassemble animated QR codes themselves
build/parser-no-ur.wasm: $(wildcard parser/c/src/*.c parser/c/include/*.h)
	$(MAKE) -C parser build/parser-no-ur.wasm $(TOOLS)
	@mkdir -p build && cp parser/build/parser-no-ur.wasm $@
	@shasum -a 256 $@

# Which one the last build used, so that a stale build/parser.wasm cannot be mistaken for the other
which-parser: build/parser.wasm
	@h=$$(shasum -a 256 build/parser.wasm | cut -d' ' -f1); \
	c=$$(shasum -a 256 parser/build/parser.wasm 2>/dev/null | cut -d' ' -f1); \
	r=$$(shasum -a 256 build/parser-rs.wasm 2>/dev/null | cut -d' ' -f1); \
	if [ "$$h" = "$$c" ]; then echo "build/parser.wasm is the C ($$h)"; \
	elif [ "$$h" = "$$r" ]; then echo "build/parser.wasm is the Rust ($$h)"; \
	else echo "build/parser.wasm matches neither; rebuild it ($$h)"; exit 1; fi
.PHONY: which-parser

# The one-caller limit keeps wasm-opt from inlining every function with one caller, NOINLINE ones in core.c included
build/signer.wasm: $(SIGNER_SRC) signer/*.h parser/c/include/*.h | check-deps
	mkdir -p build
	$(LLVM)/clang --target=wasm32-wasip1 --sysroot=$(WASI) -nostartfiles -nodefaultlibs \
	  -Oz -Wall -Wextra -Wno-unused-function -DNDEBUG $(LIME_FLAGS) -Isigner -Iparser/c/include \
	  -I$(SECP)/include -I$(SECP)/src $(SECP_DEFS) \
	  -Wl,--no-entry -Wl,--gc-sections -Wl,--strip-all -Wl,-z,stack-size=16384 \
	  -Wl,--export=__heap_base -Wl,--export=__data_end \
	  -Wl,--initial-memory=196608 -Wl,--no-growable-memory \
	  --no-wasm-opt -Wl,--keep-section=target_features \
	  -o $@ $(SIGNER_SRC) -lc $(RTLIB)/libclang_rt.builtins.a
	$(WASM_OPT) $@ -Oz --one-caller-inline-max-function-size=0 -o $@
	@shasum -a 256 $@

# The structure offsets in the specs and in every host library, against what C says they are. A
# number written by hand in a document is wrong the moment a struct changes, and nothing else notices
build/layout: signer/tests/layout.c signer/core.h parser/c/include/plan.h
	@mkdir -p build
	$(CC) -Isigner -Iparser/c/include -o $@ $<

check-layout: build/layout
	python3 tools/check_layout.py $<
.PHONY: check-layout

format-c:
	$(LLVM)/clang-format -i $(C_FORMAT_FILES)
.PHONY: format-c

check-c-format:
	$(LLVM)/clang-format --dry-run --Werror $(C_FORMAT_FILES)
.PHONY: check-c-format

check-c-tidy:
	$(LLVM)/clang-tidy $(PARSER_C_SRC) -- -std=c11 -Iparser/c/include --target=wasm32-wasip1 --sysroot=$(WASI)
.PHONY: check-c-tidy

check-c-unsigned-int:
	python3 tools/check_unsigned_int.py $(C_FORMAT_FILES)
.PHONY: check-c-unsigned-int

# Vectors, fuzzing and the parser's own three host libraries
check-parser: build/parser.wasm
	$(MAKE) -C parser test $(TOOLS)
.PHONY: check-parser

# The signer's C, built natively and checked against the published SeedQR, BIP39, BIP32 and BIP341 vectors
SIGNER_C_SRC := $(filter-out signer/wasm_main.c,$(SIGNER_SRC))
build/test_%: signer/tests/test_%.c $(SIGNER_C_SRC) signer/*.h signer/tests/*.h | check-deps
	@mkdir -p build
	$(CC) -O1 -Isigner -Iparser/c/include -I$(SECP)/include -I$(SECP)/src $(SECP_DEFS) -o $@ $< $(SIGNER_C_SRC)

check-signer-c: build/test_seedqr build/test_bip39 build/test_xpub build/test_find build/test_bip85 \
  build/test_message build/test_multisig build/test_core
	build/test_seedqr && build/test_bip39 && build/test_xpub && build/test_find && build/test_bip85 && \
	  build/test_message && build/test_multisig && build/test_core
.PHONY: check-signer-c

check-signer-js: build/signer.wasm build/parser.wasm
	node signer/hosts/js/test.mjs
.PHONY: check-signer-js

check-signer-kotlin: build/signer.wasm build/parser.wasm
	$(MAKE) -C signer/hosts/kotlin check
.PHONY: check-signer-kotlin

check-signer-swift: build/signer.wasm build/parser.wasm
	$(MAKE) -C signer/hosts/swift check
.PHONY: check-signer-swift

# Independent hosts driving the same module have to agree byte for byte. If they do not, one of them
# is reading the layout wrong, which no single-host test would catch: a lone host's tests pass just as
# happily when the library and its expectations are wrong together.
# One shell for the whole recipe, so a guard can actually skip the rest. REQUIRE_KOTLIN=1 and
# REQUIRE_SWIFT=1 turn a missing tool into a failure; CI requires Kotlin but cannot require Swift,
# because WasmKit needs Swift 6.3 or newer and the runners do not have it
PSBT_VECTOR := parser/build/vectors/own_mixed_nwu.psbt
check-hosts-agree: build/signer.wasm build/parser.wasm
	@set -e; \
	node signer/hosts/js/dump.mjs build/signer.wasm build/parser.wasm $(PSBT_VECTOR) > build/host-js.out; \
	if command -v kotlinc >/dev/null; then \
	  $(MAKE) -s -C signer/hosts/kotlin dump.jar; \
	  $(MAKE) -s -C signer/hosts/kotlin dump PSBT=$(PWD)/$(PSBT_VECTOR) > build/host-kotlin.out; \
	  diff build/host-js.out build/host-kotlin.out && echo "JavaScript and Kotlin agree"; \
	elif [ "$(REQUIRE_KOTLIN)" = "1" ]; then echo "kotlinc not found and REQUIRE_KOTLIN=1"; exit 1; \
	else echo "kotlinc not found; skipping the Kotlin host"; fi; \
	if command -v swift >/dev/null && swift --version | grep -Eq 'version (6\.(3|[4-9]|[1-9][0-9]+)|([7-9]|[1-9][0-9]+))[. ]'; then \
	  $(MAKE) -s -C signer/hosts/swift dump PSBT=$(PWD)/$(PSBT_VECTOR) 2>/dev/null \
	    | grep -vE '^Building|^Build complete|^\[' > build/host-swift.out; \
	  diff build/host-js.out build/host-swift.out && echo "JavaScript and Swift agree"; \
	elif [ "$(REQUIRE_SWIFT)" = "1" ]; then echo "Swift 6.3+ not found and REQUIRE_SWIFT=1"; exit 1; \
	else echo "Swift 6.3+ not found; skipping the Swift host"; fi
.PHONY: check-hosts-agree

# Bitcoin Core as the oracle. Core decides what a PSBT means, so agreeing with it is worth more than
# agreeing with our own expectations. Both modules are driven from JavaScript here, so this needs
# neither a native host nor Python. Its own port, so a node already on the default one is undisturbed
BTCDIR  ?= build/btcregtest
BTCPORT ?= 18999
BTCCLI   = bitcoin-cli -datadir=$(PWD)/$(BTCDIR) -regtest -rpcport=$(BTCPORT)
check-core-diff: build/parser.wasm build/signer.wasm parser/build/vectors/own_p2wpkh_1in.psbt
	@set -e; \
	command -v bitcoind >/dev/null || { echo "bitcoind not found (brew install bitcoin)"; exit 1; }; \
	$(BTCCLI) stop >/dev/null 2>&1 || true; sleep 1; \
	rm -rf $(BTCDIR) && mkdir -p $(BTCDIR); \
	bitcoind -regtest -datadir=$(PWD)/$(BTCDIR) -rpcport=$(BTCPORT) -daemon -fallbackfee=0.0001; \
	for i in $$(seq 1 30); do $(BTCCLI) getblockchaininfo >/dev/null 2>&1 && break; sleep 1; done; \
	$(BTCCLI) getblockchaininfo >/dev/null || { echo "the regtest node did not come up"; exit 1; }; \
	rc=0; \
	node tools/check_against_core.mjs "$(BTCCLI)" build/parser.wasm build/signer.wasm \
	  parser/build/vectors/*.psbt || rc=1; \
	$(BTCCLI) stop >/dev/null 2>&1 || true; \
	exit $$rc
.PHONY: check-core-diff

# Spends the or_d shapes on regtest with signer.wasm's signature: mined after the timelock, refused before it
check-core-spend: build/parser.wasm build/signer.wasm
	@set -e; \
	command -v bitcoind >/dev/null || { echo "bitcoind not found (brew install bitcoin)"; exit 1; }; \
	$(BTCCLI) stop >/dev/null 2>&1 || true; sleep 1; \
	rm -rf $(BTCDIR) && mkdir -p $(BTCDIR); \
	bitcoind -regtest -datadir=$(PWD)/$(BTCDIR) -rpcport=$(BTCPORT) -daemon -txindex -fallbackfee=0.0001; \
	for i in $$(seq 1 30); do $(BTCCLI) getblockchaininfo >/dev/null 2>&1 && break; sleep 1; done; \
	rc=0; \
	node tools/check_spend_on_regtest.mjs "$(BTCCLI)" build/parser.wasm build/signer.wasm || rc=1; \
	$(BTCCLI) stop >/dev/null 2>&1 || true; \
	exit $$rc
.PHONY: check-core-spend

# --- the port from C to Rust, in progress ---
#
# Both are built and required to agree on every vector and on fuzzed input. The C is the reference
# until the port is complete: a port checked only against its own tests is a port whose bugs become
# its tests. See parser/rust/README.md for what has moved across so far.
RUST_TOOLCHAIN := 1.95.0
RUST_WASM := parser/rust/target/wasm32-unknown-unknown/release/bitwasm_signer_parser.wasm

$(RUST_WASM): $(wildcard parser/rust/src/*.rs parser/rust/src/*/*.rs) parser/rust/Cargo.toml
	cd parser/rust && rustup run $(RUST_TOOLCHAIN) cargo build --release --target wasm32-unknown-unknown



# The Rust module has to meet the same bar as the C: nothing to call, and no feature creep
# wasm-opt has to be told the features: cargo leaves no target_features section for it to read, the
# way the C build's --keep-section=target_features does
RS_FEATURES := --enable-bulk-memory-opt --enable-nontrapping-float-to-int --enable-sign-ext \
               --enable-mutable-globals --enable-multivalue --enable-extended-const
build/parser-rs.wasm: $(RUST_WASM)
	@mkdir -p build
	$(WASM_OPT) $< -Oz --strip-debug --strip-producers $(RS_FEATURES) -o $@
	@shasum -a 256 $@

# The whole 13,368-byte plan, the prevtx offsets and what finalize produces, compared against the C
# through the real ABI. Comparing the plan whole means a field this check does not know about cannot
# hide a difference
check-rust-plan: build/parser.wasm build/parser-rs.wasm parser/build/vectors/own_p2wpkh_1in.psbt
	node parser/tools/check_rust_plan.mjs build/parser.wasm build/parser-rs.wasm parser/build/vectors
.PHONY: check-rust-plan

# The suite the C is tested with, run against the Rust module. It drives the module by its exported
# names, so porting the tests was never necessary
check-rust-suite: build/parser-rs.wasm parser/build/vectors/own_p2wpkh_1in.psbt
	cd parser && node tools/run_tests.mjs ../build/parser-rs.wasm build/vectors \
	  tests/rpc_psbt.json tests/ur_vectors.json
.PHONY: check-rust-suite

check-rust-shape: build/parser-rs.wasm
	@n=$$(wasm-tools print build/parser-rs.wasm | grep -c '(import ' || true); \
	test "$$n" = "0" || { echo "the Rust module has $$n import(s)"; exit 1; }
	wasm-tools validate --features=-all,floats,saturating-float-to-int,bulk-memory-opt,-mutable-global,sign-extension \
	  build/parser-rs.wasm
	@echo "the Rust module has no imports and stays inside Lime1"
.PHONY: check-rust-shape

check-rust: check-rust-plan check-rust-suite check-rust-shape
.PHONY: check-rust

# --- the plan again, from libwally-core's PSBT parser: an implementation by other authors to compare against
WALLY     := third_party/libwally-core
WALLY_REV := d37ad98f717f61890c728c2f7f403577f1d53346
WALLY_LIB := build/wally-lib

wally-parser-deps:
	mkdir -p third_party
	git clone --filter=blob:none https://github.com/ElementsProject/libwally-core.git $(WALLY)
	cd $(WALLY) && git checkout --detach $(WALLY_REV) && git submodule update --init --depth 1 src/secp256k1
.PHONY: wally-parser-deps

# Not -DCMAKE_TRY_COMPILE_TARGET_TYPE=STATIC_LIBRARY: without a link, the check finds memset_s, which wasi-libc lacks
$(WALLY_LIB)/src/libwallycore.a:
	cmake -S $(WALLY) -B $(WALLY_LIB) -DCMAKE_SYSTEM_NAME=WASI -DCMAKE_C_COMPILER=$(LLVM)/clang \
	  -DCMAKE_C_COMPILER_TARGET=wasm32-wasip1 -DCMAKE_SYSROOT=$(WASI) -DCMAKE_BUILD_TYPE=MinSizeRel \
	  -DCMAKE_EXE_LINKER_FLAGS="-L$(RTLIB) -lclang_rt.builtins" \
	  -DCMAKE_C_FLAGS="-mcpu=lime1 -ffunction-sections -fdata-sections" \
	  -DWALLYCORE_MINIMAL=ON -DWALLYCORE_BUILD_ELEMENTS=OFF -DSECP256K1_USE_EXTERNAL_DEFAULT_CALLBACKS=ON \
	  -DWALLYCORE_HAVE_STACK_PROTECTOR=OFF
	cmake --build $(WALLY_LIB) -j8

# libwally allocates, so the heap is fixed instead: malloc fails rather than grow the memory
build/parser-wally.wasm: parser/wally/parser.c parser/c/include/*.h $(WALLY_LIB)/src/libwallycore.a
	$(LLVM)/clang --target=wasm32-wasip1 --sysroot=$(WASI) -nostartfiles -nodefaultlibs \
	  -Oz -Wall -Wextra $(LIME_FLAGS) -Iparser/c/include -I$(WALLY)/include \
	  -Wl,--no-entry -Wl,--gc-sections -Wl,--strip-all -Wl,-z,stack-size=65536 \
	  -Wl,--initial-memory=1048576 -Wl,--no-growable-memory \
	  -o $@ $< $(WALLY_LIB)/src/libwallycore.a $(WALLY_LIB)/src/secp256k1/lib/libsecp256k1.a \
	  -lc $(RTLIB)/libclang_rt.builtins.a
	@shasum -a 256 $@

check-wally-plan: build/parser.wasm build/parser-wally.wasm
	$(MAKE) -C parser build/vectors/own_p2wpkh_1in.psbt
	node parser/tools/check_wally_plan.mjs build/parser.wasm build/parser-wally.wasm parser/build/vectors
.PHONY: check-wally-plan

# --- qr.wasm: QR codes from greyscale pixels, written from the spec in Rust ---
#
# Tested against symbols from an encoder it shares no code with (Nayuki's QR-Code-generator, pinned
# below): its tables, its grids decoded directly, and the grids drawn turned, tilted, blurred and noisy.
QRGEN     := third_party/QR-Code-generator
QRGEN_REV := 3c6d0b3cefb4e049dc337e82237c9644399716a8
QR_WASM   := qr/target/wasm32-unknown-unknown/release/bitwasm_signer_qr.wasm

qr-deps:
	mkdir -p third_party
	git clone --filter=blob:none https://github.com/nayuki/QR-Code-generator.git $(QRGEN)
	cd $(QRGEN) && git checkout --detach $(QRGEN_REV)
.PHONY: qr-deps

$(QR_WASM): $(wildcard qr/src/*.rs) qr/Cargo.toml
	cd qr && rustup run $(RUST_TOOLCHAIN) cargo build --release --target wasm32-unknown-unknown

build/qr.wasm: $(QR_WASM)
	@mkdir -p build
	$(WASM_OPT) $< -Oz --strip-debug --strip-producers $(RS_FEATURES) -o $@
	@shasum -a 256 $@

check-qr: build/qr.wasm
	python3 qr/tests/gen_vectors.py $(QRGEN)/python build/qr
	cd qr && rustup run $(RUST_TOOLCHAIN) cargo test --release
	cd qr && rustup run $(RUST_TOOLCHAIN) cargo test --release --features small
	python3 tools/check_wasm.py build/qr.wasm
.PHONY: check-qr

# The host libraries ship as plain .mjs that anyone can read and import with no build step. This
# type-checks them in place and regenerates the .d.mts beside them, failing if the committed ones are
# stale — so a TypeScript consumer gets types without this repository shipping a build artifact as
# the thing you run. TypeScript is pinned by version and by the hash of its tarball, like every
# other tool here
TS_VERSION := 5.9.3
TS_SHA     := 10e108c9cf7d5f2879053dff18515fb405abf2ccef63eaaf017d9c571687a1d3
TSC         = build/ts/package/bin/tsc

build/ts/package/bin/tsc:
	@mkdir -p build/ts
	cd build/ts && npm pack typescript@$(TS_VERSION) >/dev/null
	echo "$(TS_SHA)  build/ts/typescript-$(TS_VERSION).tgz" | (shasum -a 256 -c - || sha256sum -c -)
	cd build/ts && tar xzf typescript-$(TS_VERSION).tgz

# The figure in docs/everywhere.md
everywhere: tools/draw_everywhere.mjs
	node $< docs/everywhere.svg
.PHONY: everywhere

check-types: $(TSC)
	@set -e; \
	command -v node >/dev/null || { echo "node not found"; exit 1; }; \
	node $(TSC) -p tsconfig.json; \
	for f in parser/hosts/js/parser signer/hosts/js/signer; do \
	  diff -u $$f.d.mts build/types/$$f.d.mts \
	    || { echo "$$f.d.mts is stale: it has been regenerated, so commit the result"; exit 1; }; \
	done; \
	echo "the host libraries type-check, and the committed .d.mts files are current"
.PHONY: check-types

# What we ship has to have the right shape, checked rather than intended
check-wasm: build/parser.wasm build/parser-no-ur.wasm build/signer.wasm
	python3 tools/check_wasm.py build/parser.wasm build/parser-no-ur.wasm build/signer.wasm
.PHONY: check-wasm

# Builds with the pinned toolchain and requires the bytes to be the ones in checksums.txt. This is
# what ties a .wasm a host loaded back to this source; CI runs the same comparison.
check-repro: | build
	./tools/toolchain.sh >/dev/null
	@set -e; \
	for m in parser parser-no-ur signer; do \
	  h=$$(shasum -a 256 build/$$m.wasm | cut -d' ' -f1); \
	  grep -q "$$h" checksums.txt \
	    || { echo "$$m.wasm is $$h, which is not in checksums.txt"; exit 1; }; \
	  echo "  $$m.wasm $$h"; \
	done; \
	echo "both modules match checksums.txt"
.PHONY: check-repro

VIEWER := examples/viewer

$(VIEWER)/build/address.wasm: signer/address.c signer/ripemd160.c parser/c/src/sha256.c $(VIEWER)/addr_wasm.c
	mkdir -p $(VIEWER)/build
	$(LLVM)/clang --target=wasm32-wasip1 --sysroot=$(WASI) -nostartfiles -nodefaultlibs \
	  -Oz -Wall -Wextra $(LIME_FLAGS) -Isigner -Iparser/c/include \
	  -Wl,--no-entry -Wl,--gc-sections -Wl,--strip-all \
	  --no-wasm-opt -Wl,--keep-section=target_features \
	  -Wl,--initial-memory=131072 -Wl,--no-growable-memory \
	  -o $@ $(VIEWER)/addr_wasm.c signer/address.c signer/ripemd160.c parser/c/src/sha256.c -lc $(RTLIB)/libclang_rt.builtins.a
	$(WASM_OPT) $@ -Oz -o $@

viewer: build/parser.wasm $(VIEWER)/build/address.wasm build/qr.wasm
	uv run -q $(VIEWER)/build_viewer.py build/viewer.html
.PHONY: viewer

test: check-types check-layout check-parser check-signer-c check-signer-js check-hosts-agree
	@echo
	@echo "both modules, the vectors, and the JavaScript hosts passed."
	@echo "the JVM and Swift hosts need kotlinc and Swift 6.3+: make check-signer-kotlin check-signer-swift"
.PHONY: test

clean:
	rm -rf build
	$(MAKE) -C parser clean 2>/dev/null || true
.PHONY: clean
