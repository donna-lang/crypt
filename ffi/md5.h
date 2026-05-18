#ifndef CRYPT_MD5_H
#define CRYPT_MD5_H

#include <stddef.h>

void crypt_md5(const unsigned char *data, size_t len, char *hex_out);

#endif
