NVCC ?= nvcc
ARCH ?= sm_89

all: p2g_aes_gpu

p2g_aes_gpu: p2g_aes_gpu.cu ../../shared/crypto_common.cuh
	$(NVCC) -O3 -arch=$(ARCH) -I../../shared -o p2g_aes_gpu p2g_aes_gpu.cu

selftest: p2g_aes_gpu
	./p2g_aes_gpu --selftest

clean:
	rm -f p2g_aes_gpu
