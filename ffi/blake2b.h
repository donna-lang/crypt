#ifndef CRYPT_BLAKE2B_H
#define CRYPT_BLAKE2B_H

#include <stddef.h>
#include <stdint.h>

#define BLAKE2B_OUTBYTES 64
#define BLAKE2B_KEYBYTES 64
#define BLAKE2B_BLOCKBYTES 128

typedef struct {
  uint64_t h[8];
  uint64_t t[2];
  size_t c;
  size_t outlen;
  unsigned char buf[128];
} blake2b_ctx;

int blake2b_init(blake2b_ctx *ctx, size_t outlen);
int blake2b_update(blake2b_ctx *ctx, const unsigned char *data, size_t len);
int blake2b_final(blake2b_ctx *ctx, unsigned char *out);

#endif
