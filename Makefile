# Master Makefile for cryptocoder-org/crypto-puzzles CUDA workbench.
# Override ARCH for your GPU: sm_89 (RTX 4090), sm_86 (RTX 3090/A100-class), sm_90 (H100).
NVCC ?= nvcc
ARCH ?= sm_89
CFLAGS := -O3 -arch=$(ARCH) -Ishared

BIN_DIR := bin

.PHONY: all selftest clean gsmg p2g blm arweave arm64-bsgs selftest-arm64

all: gsmg p2g blm arweave

$(BIN_DIR):
	mkdir -p $(BIN_DIR)

arm64-bsgs: $(BIN_DIR)
	$(MAKE) -C tools/arm64-bsgs
	rm -f $(BIN_DIR)/arm64-bsgs
	cp tools/arm64-bsgs/arm64-bsgs $(BIN_DIR)/arm64-bsgs

selftest-arm64: arm64-bsgs
	./$(BIN_DIR)/arm64-bsgs --selftest

gsmg: $(BIN_DIR)
	$(NVCC) $(CFLAGS) -maxrregcount=128 -o $(BIN_DIR)/gsmg_gpu work/gsmg-1.256-btc/gsmg_zero_blindspot_gpu.cu

p2g: $(BIN_DIR)
	$(NVCC) $(CFLAGS) -o $(BIN_DIR)/p2g_aes_gpu work/path-to-greatness-ltc/p2g_aes_gpu.cu

blm: $(BIN_DIR)
	$(NVCC) $(CFLAGS) -maxrregcount=128 -o $(BIN_DIR)/blm_bip39_gpu work/blm-0.2-btc/blm_bip39_gpu.cu

arweave: $(BIN_DIR)
	$(NVCC) $(CFLAGS) -o $(BIN_DIR)/arweave_tiamat_gpu work/arweave-puzzle-3-and-10/arweave_tiamat_gpu.cu

selftest: all
	./$(BIN_DIR)/gsmg_gpu --selftest
	./$(BIN_DIR)/p2g_aes_gpu --selftest
	./$(BIN_DIR)/blm_bip39_gpu --selftest --dict shared/bip39_english.txt
	./$(BIN_DIR)/arweave_tiamat_gpu --selftest

clean:
	rm -rf $(BIN_DIR)
