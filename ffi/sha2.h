#ifndef CRYPT_SHA2_H
#define CRYPT_SHA2_H

#include <stdint.h>
#include <stddef.h>

void crypt_sha224(const unsigned char *data, size_t len, char *hex_out);
void crypt_sha256(const unsigned char *data, size_t len, char *hex_out);
void crypt_sha384(const unsigned char *data, size_t len, char *hex_out);
void crypt_sha512(const unsigned char *data, size_t len, char *hex_out);

#endif
