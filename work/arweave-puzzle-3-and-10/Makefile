NVCC ?= nvcc
ARCH ?= sm_89

all: arweave_tiamat_gpu

arweave_tiamat_gpu: arweave_tiamat_gpu.cu ../../shared/crypto_common.cuh
	$(NVCC) -O3 -arch=$(ARCH) -I../../shared -o arweave_tiamat_gpu arweave_tiamat_gpu.cu

selftest: arweave_tiamat_gpu
	./arweave_tiamat_gpu --selftest

clean:
	rm -f arweave_tiamat_gpu
