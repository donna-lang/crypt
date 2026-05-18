#ifndef CRYPT_FFI_H
#define CRYPT_FFI_H

char *donna_crypt_salt(int n);
char *donna_crypt_sha224(const char *input);
char *donna_crypt_sha256(const char *input);
char *donna_crypt_sha384(const char *input);
char *donna_crypt_sha512(const char *input);
char *donna_crypt_sha1(const char *input);
char *donna_crypt_md5(const char *input);
char *donna_crypt_argon2_hash(const char *password);
int donna_crypt_argon2_verify(const char *password, const char *encoded);

#endif
