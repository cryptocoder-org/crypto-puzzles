NVCC ?= nvcc
ARCH ?= sm_89

all: blm_bip39_gpu

blm_bip39_gpu: blm_bip39_gpu.cu ../../shared/crypto_common.cuh
	$(NVCC) -O3 -arch=$(ARCH) -maxrregcount=128 -I../../shared -o blm_bip39_gpu blm_bip39_gpu.cu

selftest: blm_bip39_gpu
	./blm_bip39_gpu --selftest --dict ../../shared/bip39_english.txt

clean:
	rm -f blm_bip39_gpu
