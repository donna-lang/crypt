#ifndef CRYPT_ARGON2_H
#define CRYPT_ARGON2_H

#include <stddef.h>
#include <stdint.h>

#define ARGON2_SALT_LEN 16
#define ARGON2_HASH_LEN 32
#define ARGON2_TIME_COST 3
#define ARGON2_MEM_COST 12
#define ARGON2_LANES 1

char *crypt_argon2_hash(const unsigned char *password, size_t pwdlen);
int crypt_argon2_verify(const unsigned char *password, size_t pwdlen, const char *encoded);

#endif
