#ifndef CRYPT_SHA1_H
#define CRYPT_SHA1_H

#include <stddef.h>

void crypt_sha1(const unsigned char *data, size_t len, char *hex_out);

#endif
