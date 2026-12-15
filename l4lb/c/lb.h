#pragma once
// Kernel uapi, libbpf and clang's own stdbool.h / stddef.h only, no glibc: see
// the Makefile.
#include <stdbool.h>
#include <stddef.h>
#include <linux/types.h>
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

// The fixed-width integer types, from the uapi's. Not <stdint.h>: outside
// -ffreestanding clang's stdint.h includes glibc's, and -ffreestanding also
// turns off the builtins (memcpy, memset) the code relies on.
typedef __u8 uint8_t;
typedef __u16 uint16_t;
typedef __u32 uint32_t;
typedef __u64 uint64_t;
typedef __s8 int8_t;
typedef __s16 int16_t;
typedef __s32 int32_t;
typedef __s64 int64_t;

struct bpf_crypto_params {
	char type[14];
	uint8_t reserved[2];
	char algo[128];
	uint8_t key[256];
	uint32_t key_len;
	uint32_t authsize;
};
struct callback_head {
        struct callback_head *next;
        void (*func)(struct callback_head *);
};
typedef struct {
        int counter;
} atomic_t;

struct refcount_struct {
        atomic_t refs;
};
typedef struct refcount_struct refcount_t;
struct bpf_crypto_type {
        void * (*alloc_tfm)(const char *);
        void (*free_tfm)(void *);
        int (*has_algo)(const char *);
        int (*setkey)(void *, const uint8_t *, unsigned int);
        int (*setauthsize)(void *, unsigned int);
        int (*encrypt)(void *, const uint8_t *, uint8_t *, unsigned int, uint8_t *);
        int (*decrypt)(void *, const uint8_t *, uint8_t *, unsigned int, uint8_t *);
        unsigned int (*ivsize)(void *);
        unsigned int (*statesize)(void *);
        uint32_t (*get_flags)(void *);
        void *owner;
        char name[14];
};
typedef struct bpf_crypto_ctx {
        const struct bpf_crypto_type *type;
        void *tfm;
        uint32_t siv_len;
        struct callback_head rcu;
        refcount_t usage;
} bpf_crypto_ctx_t;

// https://github.com/torvalds/linux/blob/master/tools/testing/selftests/bpf/progs/crypto_common.h#L47

bpf_crypto_ctx_t *bpf_crypto_ctx_create(const struct bpf_crypto_params *params,
					     uint32_t params__sz, int *err) __ksym;
int bpf_crypto_decrypt(bpf_crypto_ctx_t *ctx, const struct bpf_dynptr *src,
            const struct bpf_dynptr *dst, const struct bpf_dynptr *iv) __ksym;
int bpf_crypto_encrypt(bpf_crypto_ctx_t *ctx, const struct bpf_dynptr *src,
            const struct bpf_dynptr *dst, const struct bpf_dynptr *iv) __ksym;
void bpf_crypto_ctx_release(bpf_crypto_ctx_t *ctx) __ksym;

// __kptr is btf_type_tag("kptr"): the tag in the object's BTF is what makes the
// kernel treat ctx as a kptr field, which bpf_kptr_xchg needs. Clang before 15
// leaves the tag out (the Makefile's check-kptr catches it).
struct __crypto_ctx_value {
	struct bpf_crypto_ctx  __kptr* ctx;
};


struct array_map {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__type(key, int);
	__type(value, struct __crypto_ctx_value);
	__uint(max_entries, 1);
} __crypto_ctx_map SEC(".maps");
