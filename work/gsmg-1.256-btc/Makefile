NVCC ?= nvcc
ARCH ?= sm_89

all: gsmg_gpu

gsmg_gpu: gsmg_zero_blindspot_gpu.cu ../../shared/crypto_common.cuh
	$(NVCC) -O3 -arch=$(ARCH) -maxrregcount=128 -I../../shared -o gsmg_gpu gsmg_zero_blindspot_gpu.cu

selftest: gsmg_gpu
	./gsmg_gpu --selftest

clean:
	rm -f gsmg_gpu
