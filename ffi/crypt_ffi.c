#include "crypt_ffi.h"
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>

// ── SHA-2 (SHA-224 / SHA-256 / SHA-384 / SHA-512) ───────────────

static const uint32_t K256[64] = {
  0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
  0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
  0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
  0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
  0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
  0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
  0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
  0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};

static const uint64_t K512[80] = {
  0x428a2f98d728ae22ULL,0x7137449123ef65cdULL,0xb5c0fbcfec4d3b2fULL,0xe9b5dba58189dbbcULL,
  0x3956c25bf348b538ULL,0x59f111f1b605d019ULL,0x923f82a4af194f9bULL,0xab1c5ed5da6d8118ULL,
  0xd807aa98a3030242ULL,0x12835b0145706fbeULL,0x243185be4ee4b28cULL,0x550c7dc3d5ffb4e2ULL,
  0x72be5d74f27b896fULL,0x80deb1fe3b1696b1ULL,0x9bdc06a725c71235ULL,0xc19bf174cf692694ULL,
  0xe49b69c19ef14ad2ULL,0xefbe4786384f25e3ULL,0x0fc19dc68b8cd5b5ULL,0x240ca1cc77ac9c65ULL,
  0x2de92c6f592b0275ULL,0x4a7484aa6ea6e483ULL,0x5cb0a9dcbd41fbd4ULL,0x76f988da831153b5ULL,
  0x983e5152ee66dfabULL,0xa831c66d2db43210ULL,0xb00327c898fb213fULL,0xbf597fc7beef0ee4ULL,
  0xc6e00bf33da88fc2ULL,0xd5a79147930aa725ULL,0x06ca6351e003826fULL,0x142929670a0e6e70ULL,
  0x27b70a8546d22ffcULL,0x2e1b21385c26c926ULL,0x4d2c6dfc5ac42aedULL,0x53380d139d95b3dfULL,
  0x650a73548baf63deULL,0x766a0abb3c77b2a8ULL,0x81c2c92e47edaee6ULL,0x92722c851482353bULL,
  0xa2bfe8a14cf10364ULL,0xa81a664bbc423001ULL,0xc24b8b70d0f89791ULL,0xc76c51a30654be30ULL,
  0xd192e819d6ef5218ULL,0xd69906245565a910ULL,0xf40e35855771202aULL,0x106aa07032bbd1b8ULL,
  0x19a4c116b8d2d0c8ULL,0x1e376c085141ab53ULL,0x2748774cdf8eeb99ULL,0x34b0bcb5e19b48a8ULL,
  0x391c0cb3c5c95a63ULL,0x4ed8aa4ae3418acbULL,0x5b9cca4f7763e373ULL,0x682e6ff3d6b2b8a3ULL,
  0x748f82ee5defb2fcULL,0x78a5636f43172f60ULL,0x84c87814a1f0ab72ULL,0x8cc702081a6439ecULL,
  0x90befffa23631e28ULL,0xa4506cebde82bde9ULL,0xbef9a3f7b2c67915ULL,0xc67178f2e372532bULL,
  0xca273eceea26619cULL,0xd186b8c721c0c207ULL,0xeada7dd6cde0eb1eULL,0xf57d4f7fee6ed178ULL,
  0x06f067aa72176fbaULL,0x0a637dc5a2c898a6ULL,0x113f9804bef90daeULL,0x1b710b35131c471bULL,
  0x28db77f523047d84ULL,0x32caab7b40c72493ULL,0x3c9ebe0a15c9bebcULL,0x431d67c49c100d4cULL,
  0x4cc5d4becb3e42b6ULL,0x597f299cfc657e2aULL,0x5fcb6fab3ad6faecULL,0x6c44198c4a475817ULL
};

#define ROTR32(x,n) (((x)>>(n))|((x)<<(32-(n))))
#define CH32(x,y,z) (((x)&(y))^(~(x)&(z)))
#define MAJ32(x,y,z) (((x)&(y))^((x)&(z))^((y)&(z)))
#define SIG0256(x) (ROTR32((x),2)^ROTR32((x),13)^ROTR32((x),22))
#define SIG1256(x) (ROTR32((x),6)^ROTR32((x),11)^ROTR32((x),25))
#define SIG2256(x) (ROTR32((x),7)^ROTR32((x),18)^((x)>>3))
#define SIG3256(x) (ROTR32((x),17)^ROTR32((x),19)^((x)>>10))

#define ROTR64(x,n) (((x)>>(n))|((x)<<(64-(n))))
#define CH64(x,y,z) (((x)&(y))^(~(x)&(z)))
#define MAJ64(x,y,z) (((x)&(y))^((x)&(z))^((y)&(z)))
#define SIG0512(x) (ROTR64((x),28)^ROTR64((x),34)^ROTR64((x),39))
#define SIG1512(x) (ROTR64((x),14)^ROTR64((x),18)^ROTR64((x),41))
#define SIG2512(x) (ROTR64((x),1)^ROTR64((x),8)^((x)>>7))
#define SIG3512(x) (ROTR64((x),19)^ROTR64((x),61)^((x)>>6))

static void sha256_transform(uint32_t s[8], const unsigned char block[64]) {
  uint32_t W[64], a,b,c,d,e,f,g,h,T1,T2; int t;
  for (t=0;t<16;t++) W[t]=(uint32_t)block[t*4]<<24|(uint32_t)block[t*4+1]<<16|(uint32_t)block[t*4+2]<<8|block[t*4+3];
  for (t=16;t<64;t++) W[t]=SIG3256(W[t-2])+W[t-7]+SIG2256(W[t-15])+W[t-16];
  a=s[0];b=s[1];c=s[2];d=s[3];e=s[4];f=s[5];g=s[6];h=s[7];
  for (t=0;t<64;t++) { T1=h+SIG1256(e)+CH32(e,f,g)+K256[t]+W[t]; T2=SIG0256(a)+MAJ32(a,b,c);
    h=g;g=f;f=e;e=d+T1;d=c;c=b;b=a;a=T1+T2; }
  s[0]+=a;s[1]+=b;s[2]+=c;s[3]+=d;s[4]+=e;s[5]+=f;s[6]+=g;s[7]+=h;
}

static void sha512_transform(uint64_t s[8], const unsigned char block[128]) {
  uint64_t W[80],a,b,c,d,e,f,g,h,T1,T2; int t;
  for (t=0;t<16;t++) W[t]=(uint64_t)block[t*8]<<56|(uint64_t)block[t*8+1]<<48|(uint64_t)block[t*8+2]<<40
    |(uint64_t)block[t*8+3]<<32|(uint64_t)block[t*8+4]<<24|(uint64_t)block[t*8+5]<<16|(uint64_t)block[t*8+6]<<8|block[t*8+7];
  for (t=16;t<80;t++) W[t]=SIG3512(W[t-2])+W[t-7]+SIG2512(W[t-15])+W[t-16];
  a=s[0];b=s[1];c=s[2];d=s[3];e=s[4];f=s[5];g=s[6];h=s[7];
  for (t=0;t<80;t++) { T1=h+SIG1512(e)+CH64(e,f,g)+K512[t]+W[t]; T2=SIG0512(a)+MAJ64(a,b,c);
    h=g;g=f;f=e;e=d+T1;d=c;c=b;b=a;a=T1+T2; }
  s[0]+=a;s[1]+=b;s[2]+=c;s[3]+=d;s[4]+=e;s[5]+=f;s[6]+=g;s[7]+=h;
}

static void sha2_final256(unsigned char *dg, uint32_t s[8], unsigned char *buf, uint64_t *bl) {
  unsigned i=(*bl>>3)&63; buf[i++]=0x80;
  if (i>56) { while(i<64)buf[i++]=0; sha256_transform(s,buf); i=0; }
  while(i<56)buf[i++]=0;
  buf[56]=(unsigned char)(*bl>>56);buf[57]=(unsigned char)(*bl>>48);buf[58]=(unsigned char)(*bl>>40);
  buf[59]=(unsigned char)(*bl>>32);buf[60]=(unsigned char)(*bl>>24);buf[61]=(unsigned char)(*bl>>16);
  buf[62]=(unsigned char)(*bl>>8);buf[63]=(unsigned char)(*bl);
  sha256_transform(s,buf);
  for(i=0;i<8;i++) dg[i*4]=(unsigned char)(s[i]>>24),dg[i*4+1]=(unsigned char)(s[i]>>16),
    dg[i*4+2]=(unsigned char)(s[i]>>8),dg[i*4+3]=(unsigned char)s[i];
}

static void sha2_final512(unsigned char *dg, uint64_t s[8], unsigned char *buf,
                           uint64_t *bhi, uint64_t *blo) {
  unsigned i=(*blo>>3)&127; buf[i++]=0x80;
  if (i>112) { while(i<128)buf[i++]=0; sha512_transform(s,buf); i=0; }
  while(i<112)buf[i++]=0;
  buf[112]=(unsigned char)(*bhi>>56);buf[113]=(unsigned char)(*bhi>>48);
  buf[114]=(unsigned char)(*bhi>>40);buf[115]=(unsigned char)(*bhi>>32);
  buf[116]=(unsigned char)(*bhi>>24);buf[117]=(unsigned char)(*bhi>>16);
  buf[118]=(unsigned char)(*bhi>>8);buf[119]=(unsigned char)(*bhi);
  buf[120]=(unsigned char)(*blo>>56);buf[121]=(unsigned char)(*blo>>48);
  buf[122]=(unsigned char)(*blo>>40);buf[123]=(unsigned char)(*blo>>32);
  buf[124]=(unsigned char)(*blo>>24);buf[125]=(unsigned char)(*blo>>16);
  buf[126]=(unsigned char)(*blo>>8);buf[127]=(unsigned char)(*blo);
  sha512_transform(s,buf);
  for(i=0;i<8;i++) dg[i*8]=(unsigned char)(s[i]>>56),dg[i*8+1]=(unsigned char)(s[i]>>48),
    dg[i*8+2]=(unsigned char)(s[i]>>40),dg[i*8+3]=(unsigned char)(s[i]>>32),
    dg[i*8+4]=(unsigned char)(s[i]>>24),dg[i*8+5]=(unsigned char)(s[i]>>16),
    dg[i*8+6]=(unsigned char)(s[i]>>8),dg[i*8+7]=(unsigned char)s[i];
}

static const char HEX_DIGITS[]="0123456789abcdef";

static void hexout(const unsigned char *b, int n, char *h) {
  for(int i=0;i<n;i++) h[i*2]=HEX_DIGITS[b[i]>>4],h[i*2+1]=HEX_DIGITS[b[i]&15];
  h[n*2]=0;
}

static void sha256_go(const unsigned char *d, size_t l, char *out, const uint32_t iv[8], int n) {
  uint32_t s[8]; unsigned char buf[64]; uint64_t bl=0; size_t i;
  for(i=0;i<8;i++)s[i]=iv[i];
  for(i=0;i+64<=l;i+=64){sha256_transform(s,d+i);bl+=512;}
  size_t r=l-i; for(size_t j=0;j<r;j++)buf[j]=d[i+j]; bl+=r*8;
  unsigned char dg[32]; sha2_final256(dg,s,buf,&bl); hexout(dg,n,out);
}

static void sha512_go(const unsigned char *d, size_t l, char *out, const uint64_t iv[8], int n) {
  uint64_t s[8]; unsigned char buf[128]; uint64_t bhi=0,blo=0; size_t i;
  for(i=0;i<8;i++)s[i]=iv[i];
  for(i=0;i+128<=l;i+=128){sha512_transform(s,d+i);blo+=1024;if(blo<1024)bhi++;}
  size_t r=l-i; for(size_t j=0;j<r;j++)buf[j]=d[i+j]; blo+=r*8;if(blo<r*8)bhi++;
  unsigned char dg[64]; sha2_final512(dg,s,buf,&bhi,&blo); hexout(dg,n,out);
}

static char *crypt_sha224(const unsigned char *d, size_t l) {
  uint32_t iv[8]={0xc1059ed8,0x367cd507,0x3070dd17,0xf70e5939,0xffc00b31,0x68581511,0x64f98fa7,0xbefa4fa4};
  char *o=(char*)malloc(57); if(!o)return strdup(""); sha256_go(d,l,o,iv,28); return o;
}

static char *crypt_sha256(const unsigned char *d, size_t l) {
  uint32_t iv[8]={0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
  char *o=(char*)malloc(65); if(!o)return strdup(""); sha256_go(d,l,o,iv,32); return o;
}

static char *crypt_sha384(const unsigned char *d, size_t l) {
  uint64_t iv[8]={0xcbbb9d5dc1059ed8ULL,0x629a292a367cd507ULL,0x9159015a3070dd17ULL,
    0x152fecd8f70e5939ULL,0x67332667ffc00b31ULL,0x8eb44a8768581511ULL,0xdb0c2e0d64f98fa7ULL,0x47b5481dbefa4fa4ULL};
  char *o=(char*)malloc(97); if(!o)return strdup(""); sha512_go(d,l,o,iv,48); return o;
}

static char *crypt_sha512(const unsigned char *d, size_t l) {
  uint64_t iv[8]={0x6a09e667f3bcc908ULL,0xbb67ae8584caa73bULL,0x3c6ef372fe94f82bULL,
    0xa54ff53a5f1d36f1ULL,0x510e527fade682d1ULL,0x9b05688c2b3e6c1fULL,0x1f83d9abfb41bd6bULL,0x5be0cd19137e2179ULL};
  char *o=(char*)malloc(129); if(!o)return strdup(""); sha512_go(d,l,o,iv,64); return o;
}

// ── SHA-1 ───────────────────────────────────────────────────────

#define ROTL32(x,n) (((x)<<(n))|((x)>>(32-(n))))

static void sha1_transform(uint32_t s[5], const unsigned char block[64]) {
  uint32_t W[80],a,b,c,d,e,temp; int t;
  for(t=0;t<16;t++) W[t]=(uint32_t)block[t*4]<<24|(uint32_t)block[t*4+1]<<16|(uint32_t)block[t*4+2]<<8|block[t*4+3];
  for(t=16;t<80;t++) W[t]=ROTL32(W[t-3]^W[t-8]^W[t-14]^W[t-16],1);
  a=s[0];b=s[1];c=s[2];d=s[3];e=s[4];
  for(t=0;t<80;t++){
    if(t<20) temp=ROTL32(a,5)+((b&c)|(~b&d))+e+W[t]+0x5a827999;
    else if(t<40) temp=ROTL32(a,5)+(b^c^d)+e+W[t]+0x6ed9eba1;
    else if(t<60) temp=ROTL32(a,5)+((b&c)|(b&d)|(c&d))+e+W[t]+0x8f1bbcdc;
    else temp=ROTL32(a,5)+(b^c^d)+e+W[t]+0xca62c1d6;
    e=d;d=c;c=ROTL32(b,30);b=a;a=temp;
  }
  s[0]+=a;s[1]+=b;s[2]+=c;s[3]+=d;s[4]+=e;
}

static char *crypt_sha1(const unsigned char *d, size_t l) {
  uint32_t s[5]={0x67452301,0xefcdab89,0x98badcfe,0x10325476,0xc3d2e1f0};
  unsigned char buf[64]; uint64_t bl=0; size_t i;
  for(i=0;i+64<=l;i+=64){sha1_transform(s,d+i);bl+=512;}
  size_t r=l-i; for(size_t j=0;j<r;j++)buf[j]=d[i+j]; bl+=r*8;
  unsigned bi=r;buf[bi++]=0x80;
  if(bi>56){while(bi<64)buf[bi++]=0;sha1_transform(s,buf);bi=0;}
  while(bi<56)buf[bi++]=0;
  buf[56]=(unsigned char)(bl>>56);buf[57]=(unsigned char)(bl>>48);
  buf[58]=(unsigned char)(bl>>40);buf[59]=(unsigned char)(bl>>32);
  buf[60]=(unsigned char)(bl>>24);buf[61]=(unsigned char)(bl>>16);
  buf[62]=(unsigned char)(bl>>8);buf[63]=(unsigned char)bl;
  sha1_transform(s,buf);
  char *o=(char*)malloc(41); if(!o)return strdup("");
  for(i=0;i<5;i++) o[i*8]=HEX_DIGITS[(s[i]>>28)&15],o[i*8+1]=HEX_DIGITS[(s[i]>>24)&15],
    o[i*8+2]=HEX_DIGITS[(s[i]>>20)&15],o[i*8+3]=HEX_DIGITS[(s[i]>>16)&15],
    o[i*8+4]=HEX_DIGITS[(s[i]>>12)&15],o[i*8+5]=HEX_DIGITS[(s[i]>>8)&15],
    o[i*8+6]=HEX_DIGITS[(s[i]>>4)&15],o[i*8+7]=HEX_DIGITS[s[i]&15];
  o[40]=0; return o;
}

// ── MD5 ─────────────────────────────────────────────────────────

#define F(x,y,z) (((x)&(y))|(~(x)&(z)))
#define G(x,y,z) (((x)&(z))|((y)&~(z)))
#define H(x,y,z) ((x)^(y)^(z))
#define I(x,y,z) ((y)^((x)|~(z)))
#define FF(a,b,c,d,x,s,ac) a=ROTL32(a+F(b,c,d)+x+ac,s)+b
#define GG(a,b,c,d,x,s,ac) a=ROTL32(a+G(b,c,d)+x+ac,s)+b
#define HH(a,b,c,d,x,s,ac) a=ROTL32(a+H(b,c,d)+x+ac,s)+b
#define II(a,b,c,d,x,s,ac) a=ROTL32(a+I(b,c,d)+x+ac,s)+b

static void md5_transform(uint32_t s[4], const unsigned char b[64]) {
  uint32_t a=s[0],b0=s[1],c=s[2],d=s[3],X[16];
  for(int i=0;i<16;i++) X[i]=(uint32_t)b[i*4]|(uint32_t)b[i*4+1]<<8|(uint32_t)b[i*4+2]<<16|(uint32_t)b[i*4+3]<<24;
  FF(a,b0,c,d,X[0],7,0xd76aa478);FF(d,a,b0,c,X[1],12,0xe8c7b756);FF(c,d,a,b0,X[2],17,0x242070db);FF(b0,c,d,a,X[3],22,0xc1bdceee);
  FF(a,b0,c,d,X[4],7,0xf57c0faf);FF(d,a,b0,c,X[5],12,0x4787c62a);FF(c,d,a,b0,X[6],17,0xa8304613);FF(b0,c,d,a,X[7],22,0xfd469501);
  FF(a,b0,c,d,X[8],7,0x698098d8);FF(d,a,b0,c,X[9],12,0x8b44f7af);FF(c,d,a,b0,X[10],17,0xffff5bb1);FF(b0,c,d,a,X[11],22,0x895cd7be);
  FF(a,b0,c,d,X[12],7,0x6b901122);FF(d,a,b0,c,X[13],12,0xfd987193);FF(c,d,a,b0,X[14],17,0xa679438e);FF(b0,c,d,a,X[15],22,0x49b40821);
  GG(a,b0,c,d,X[1],5,0xf61e2562);GG(d,a,b0,c,X[6],9,0xc040b340);GG(c,d,a,b0,X[11],14,0x265e5a51);GG(b0,c,d,a,X[0],20,0xe9b6c7aa);
  GG(a,b0,c,d,X[5],5,0xd62f105d);GG(d,a,b0,c,X[10],9,0x02441453);GG(c,d,a,b0,X[15],14,0xd8a1e681);GG(b0,c,d,a,X[4],20,0xe7d3fbc8);
  GG(a,b0,c,d,X[9],5,0x21e1cde6);GG(d,a,b0,c,X[14],9,0xc33707d6);GG(c,d,a,b0,X[3],14,0xf4d50d87);GG(b0,c,d,a,X[8],20,0x455a14ed);
  GG(a,b0,c,d,X[13],5,0xa9e3e905);GG(d,a,b0,c,X[2],9,0xfcefa3f8);GG(c,d,a,b0,X[7],14,0x676f02d9);GG(b0,c,d,a,X[12],20,0x8d2a4c8a);
  HH(a,b0,c,d,X[5],4,0xfffa3942);HH(d,a,b0,c,X[8],11,0x8771f681);HH(c,d,a,b0,X[11],16,0x6d9d6122);HH(b0,c,d,a,X[14],23,0xfde5380c);
  HH(a,b0,c,d,X[1],4,0xa4beea44);HH(d,a,b0,c,X[4],11,0x4bdecfa9);HH(c,d,a,b0,X[7],16,0xf6bb4b60);HH(b0,c,d,a,X[10],23,0xbebfbc70);
  HH(a,b0,c,d,X[13],4,0x289b7ec6);HH(d,a,b0,c,X[0],11,0xeaa127fa);HH(c,d,a,b0,X[3],16,0xd4ef3085);HH(b0,c,d,a,X[6],23,0x04881d05);
  HH(a,b0,c,d,X[9],4,0xd9d4d039);HH(d,a,b0,c,X[12],11,0xe6db99e5);HH(c,d,a,b0,X[15],16,0x1fa27cf8);HH(b0,c,d,a,X[2],23,0xc4ac5665);
  II(a,b0,c,d,X[0],6,0xf4292244);II(d,a,b0,c,X[7],10,0x432aff97);II(c,d,a,b0,X[14],15,0xab9423a7);II(b0,c,d,a,X[5],21,0xfc93a039);
  II(a,b0,c,d,X[12],6,0x655b59c3);II(d,a,b0,c,X[3],10,0x8f0ccc92);II(c,d,a,b0,X[10],15,0xffeff47d);II(b0,c,d,a,X[1],21,0x85845dd1);
  II(a,b0,c,d,X[8],6,0x6fa87e4f);II(d,a,b0,c,X[15],10,0xfe2ce6e0);II(c,d,a,b0,X[6],15,0xa3014314);II(b0,c,d,a,X[13],21,0x4e0811a1);
  II(a,b0,c,d,X[4],6,0xf7537e82);II(d,a,b0,c,X[11],10,0xbd3af235);II(c,d,a,b0,X[2],15,0x2ad7d2bb);II(b0,c,d,a,X[9],21,0xeb86d391);
  s[0]+=a;s[1]+=b0;s[2]+=c;s[3]+=d;
}

static char *crypt_md5(const unsigned char *d, size_t l) {
  uint32_t s[4]={0x67452301,0xefcdab89,0x98badcfe,0x10325476};
  unsigned char buf[64]; uint64_t bl=0; size_t i;
  for(i=0;i+64<=l;i+=64){md5_transform(s,d+i);bl+=512;}
  size_t r=l-i; for(size_t j=0;j<r;j++)buf[j]=d[i+j]; bl+=r*8;
  unsigned bi=r;buf[bi++]=0x80;
  if(bi>56){while(bi<64)buf[bi++]=0;md5_transform(s,buf);bi=0;}
  while(bi<56)buf[bi++]=0;
  buf[56]=(unsigned char)bl;buf[57]=(unsigned char)(bl>>8);buf[58]=(unsigned char)(bl>>16);buf[59]=(unsigned char)(bl>>24);
  buf[60]=(unsigned char)(bl>>32);buf[61]=(unsigned char)(bl>>40);buf[62]=(unsigned char)(bl>>48);buf[63]=(unsigned char)(bl>>56);
  md5_transform(s,buf);
  char *o=(char*)malloc(33); if(!o)return strdup("");
  for(i=0;i<4;i++) o[i*8]=HEX_DIGITS[(s[i]>>4)&15],o[i*8+1]=HEX_DIGITS[s[i]&15],
    o[i*8+2]=HEX_DIGITS[(s[i]>>12)&15],o[i*8+3]=HEX_DIGITS[(s[i]>>8)&15],
    o[i*8+4]=HEX_DIGITS[(s[i]>>20)&15],o[i*8+5]=HEX_DIGITS[(s[i]>>16)&15],
    o[i*8+6]=HEX_DIGITS[(s[i]>>28)&15],o[i*8+7]=HEX_DIGITS[(s[i]>>24)&15];
  o[32]=0; return o;
}

// ── Blake2b (used by Argon2) ────────────────────────────────────

#undef G
#undef ROTL32

static const uint64_t B2IV[8] = {
  0x6a09e667f3bcc908ULL,0xbb67ae8584caa73bULL,0x3c6ef372fe94f82bULL,
  0xa54ff53a5f1d36f1ULL,0x510e527fade682d1ULL,0x9b05688c2b3e6c1fULL,
  0x1f83d9abfb41bd6bULL,0x5be0cd19137e2179ULL
};

static const uint8_t SIGMA[12][16] = {
  {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15},{14,10,4,8,9,15,13,6,1,12,0,2,11,7,5,3},
  {11,8,12,0,5,2,15,13,10,14,3,6,7,1,9,4},{7,9,3,1,13,12,11,14,2,6,5,10,4,0,15,8},
  {9,0,5,7,2,4,10,15,14,1,11,12,6,8,3,13},{2,12,6,10,0,11,8,3,4,13,7,5,15,14,1,9},
  {12,5,1,15,14,13,4,10,0,7,6,3,9,2,8,11},{13,11,7,14,12,1,3,9,5,0,15,4,8,6,2,10},
  {6,15,14,9,11,3,0,8,12,2,13,7,1,4,10,5},{10,2,8,4,7,6,1,5,15,11,9,14,3,12,13,0},
  {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15},{14,10,4,8,9,15,13,6,1,12,0,2,11,7,5,3}
};

#define B2G(a,b,c,d,r,i) do { \
  a+=b+m[SIGMA[r][2*i]]; d=ROTR64(d^a,32); c+=d; b=ROTR64(b^c,24); \
  a+=b+m[SIGMA[r][2*i+1]]; d=ROTR64(d^a,16); c+=d; b=ROTR64(b^c,63); } while(0)

typedef struct { uint64_t h[8],t[2]; size_t c,outlen; unsigned char buf[128]; } blake2b_ctx;

static void blake2b_compress(blake2b_ctx *ctx, const unsigned char block[128]) {
  uint64_t m[16],v[16];
  for(int i=0;i<16;i++) m[i]=(uint64_t)block[i*8]|(uint64_t)block[i*8+1]<<8|(uint64_t)block[i*8+2]<<16
    |(uint64_t)block[i*8+3]<<24|(uint64_t)block[i*8+4]<<32|(uint64_t)block[i*8+5]<<40|(uint64_t)block[i*8+6]<<48|(uint64_t)block[i*8+7]<<56;
  for(int i=0;i<8;i++)v[i]=ctx->h[i];
  for(int i=0;i<8;i++)v[i+8]=B2IV[i];
  v[12]^=ctx->t[0];v[13]^=ctx->t[1];
  for(int r=0;r<12;r++){B2G(v[0],v[4],v[8],v[12],r,0);B2G(v[1],v[5],v[9],v[13],r,1);
    B2G(v[2],v[6],v[10],v[14],r,2);B2G(v[3],v[7],v[11],v[15],r,3);
    B2G(v[0],v[5],v[10],v[15],r,4);B2G(v[1],v[6],v[11],v[12],r,5);
    B2G(v[2],v[7],v[8],v[13],r,6);B2G(v[3],v[4],v[9],v[14],r,7);}
  for(int i=0;i<8;i++)ctx->h[i]^=v[i]^v[i+8];
}

static int blake2b_init(blake2b_ctx *ctx, size_t outlen) {
  if(!ctx||outlen<1||outlen>64)return -1;
  memset(ctx,0,sizeof(*ctx));
  for(int i=0;i<8;i++)ctx->h[i]=B2IV[i];
  ctx->h[0]^=0x01010000^(outlen<<8);
  ctx->outlen=outlen;ctx->c=0;ctx->t[0]=0;ctx->t[1]=0;
  return 0;
}

static int blake2b_update(blake2b_ctx *ctx, const unsigned char *data, size_t len) {
  if(!ctx||!data)return -1;
  size_t left=ctx->c,fill=128-left;
  ctx->t[0]+=len;if(ctx->t[0]<len)ctx->t[1]++;
  if(left&&len>=fill){memcpy(ctx->buf+left,data,fill);blake2b_compress(ctx,ctx->buf);data+=fill;len-=fill;left=0;}
  while(len>=128){blake2b_compress(ctx,data);data+=128;len-=128;}
  if(len>0)memcpy(ctx->buf+left,data,len);
  ctx->c=left+len;
  return 0;
}

static int blake2b_final(blake2b_ctx *ctx, unsigned char *out) {
  if(!ctx||!out)return -1;
  ctx->t[0]+=ctx->c;if(ctx->t[0]<ctx->c)ctx->t[1]++;
  memset(ctx->buf+ctx->c,0,128-ctx->c);ctx->buf[ctx->c]=0x80;
  blake2b_compress(ctx,ctx->buf);
  for(size_t i=0;i<ctx->outlen;i++)out[i]=(unsigned char)(ctx->h[i/8]>>(8*(i%8)));
  return 0;
}

// ── Argon2i ─────────────────────────────────────────────────────

#define ARGON2_SALT_LEN 16
#define ARGON2_HASH_LEN 32
#define ARGON2_TIME_COST 3
#define ARGON2_MEM_COST 12
#define ARGON2_LANES 1

static void xorable(unsigned char *a, const unsigned char *b, size_t len) {
  for(size_t i=0;i<len;i++)a[i]^=b[i];
}

static void blake2b_long(unsigned char *out, size_t outlen, const unsigned char *in, size_t inlen) {
  blake2b_ctx ctx;
  unsigned char tmp[64];
  blake2b_init(&ctx,64);blake2b_update(&ctx,in,inlen);blake2b_final(&ctx,tmp);
  if(outlen<=64){memcpy(out,tmp,outlen);return;}
  memcpy(out,tmp,64);unsigned char key[64];memcpy(key,tmp,64);
  size_t produced=64;
  while(produced<outlen){
    blake2b_init(&ctx,64);blake2b_update(&ctx,key,64);blake2b_final(&ctx,tmp);
    size_t todo=outlen-produced;if(todo>64)todo=64;
    memcpy(out+produced,tmp,todo);memcpy(key,tmp,64);produced+=todo;
  }
}

static void fill_block(const unsigned char *prev, const unsigned char *ref, unsigned char *next) {
  unsigned char tmp[2048]; memcpy(tmp,prev,1024); memcpy(tmp+1024,ref,1024);
  blake2b_long(next,1024,tmp,2048);
  for(int i=0;i<1024;i++)next[i]^=prev[i]^ref[i];
}

static void to_b64(const unsigned char *in, size_t inlen, char *out) {
  static const char b64[]="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  size_t len=(inlen+2)/3*4;
  for(size_t i=0;i<len/4;i++){
    unsigned n=i*3<inlen?(unsigned)in[i*3]<<16:0;
    if(i*3+1<inlen)n|=(unsigned)in[i*3+1]<<8;
    if(i*3+2<inlen)n|=in[i*3+2];
    out[i*4]=b64[(n>>18)&63];
    out[i*4+1]=b64[(n>>12)&63];
    out[i*4+2]=i*3+1<inlen?b64[(n>>6)&63]:'=';
    out[i*4+3]=i*3+2<inlen?b64[n&63]:'=';
  }
  out[len]=0;
}

static int from_b64_char(int c) {
  if(c>='A'&&c<='Z')return c-'A';
  if(c>='a'&&c<='z')return c-'a'+26;
  if(c>='0'&&c<='9')return c-'0'+52;
  if(c=='+')return 62; if(c=='/')return 63; return -1;
}

static void from_b64(const char *in, size_t inlen, unsigned char *out, size_t *outlen) {
  size_t j=0;
  for(size_t i=0;i+3<inlen;i+=4){
    int a=from_b64_char(in[i]),b=from_b64_char(in[i+1]),c=from_b64_char(in[i+2]),d=from_b64_char(in[i+3]);
    if(a<0||b<0)break;
    out[j++]=(unsigned char)((a<<2)|(b>>4));
    if(c>=0){out[j++]=(unsigned char)((b<<4)|(c>>2));
      if(d>=0)out[j++]=(unsigned char)((c<<6)|d);}
  }
  *outlen=j;
}

static int argon2_compute(const unsigned char *pw, size_t pwl, const unsigned char *salt,
                           size_t sl, unsigned t, unsigned m, unsigned lanes,
                           unsigned char *hash_out, size_t hlen) {
  unsigned seg_blocks=m/(lanes*4),mem_blocks=seg_blocks*(lanes*4);

  unsigned char *memory=(unsigned char*)calloc(mem_blocks,1024);
  if(!memory)return -1;

  unsigned char init[1024]={0};
  unsigned lane_c=lanes,ver=0x13;
  memcpy(init,&lane_c,4);memcpy(init+4,&hlen,4);memcpy(init+8,&mem_blocks,4);
  memcpy(init+12,&t,4);memcpy(init+16,&ver,4);memcpy(init+20,&pwl,4);
  memcpy(init+24,pw,pwl);memcpy(init+24+pwl,&sl,4);
  memcpy(init+28+pwl,salt,sl);

  unsigned char h0[64]; blake2b_ctx ctx;
  blake2b_init(&ctx,64);blake2b_update(&ctx,init,28+pwl+sl);blake2b_final(&ctx,h0);

  for(unsigned lane=0;lane<lanes;lane++){
    unsigned char ls[68]; memcpy(ls,h0,64);memcpy(ls+64,&lane,4);
    blake2b_long(memory+lane*seg_blocks*1024,1024,ls,68);
  }

  for(unsigned pass=0;pass<t;pass++){
    for(unsigned slice=0;slice<4;slice++){
      for(unsigned lane=0;lane<lanes;lane++){
        unsigned start=(slice==0&&pass==0)?1:0;
        for(unsigned seg=start;seg<seg_blocks;seg++){
          unsigned idx=lane*seg_blocks*4+slice*seg_blocks+seg;
          unsigned char *prev=memory+(idx?idx-1:mem_blocks-1)*1024;
          unsigned char *ref_block;
          if(pass==0&&slice==0){
            unsigned ref_col=((unsigned)prev[0]|(unsigned)prev[1]<<8|(unsigned)prev[2]<<16|(unsigned)prev[3]<<24)%(seg>0?seg:1);
            ref_block=memory+(lane*seg_blocks*4+ref_col)*1024;
          } else {
            unsigned ref_lane=((unsigned)prev[0]|(unsigned)prev[1]<<8|(unsigned)prev[2]<<16|(unsigned)prev[3]<<24)%lanes;
            unsigned ref_col=seg>0?(((unsigned)prev[4]|(unsigned)prev[5]<<8|(unsigned)prev[6]<<16|(unsigned)prev[7]<<24)%seg):0;
            ref_block=memory+(ref_lane*seg_blocks*4+ref_col)*1024;
          }
          fill_block(prev,ref_block,memory+idx*1024);
        }
      }
    }
  }

  unsigned char final_hash[64]; memset(final_hash,0,64);
  for(unsigned lane=0;lane<lanes;lane++) xorable(final_hash,memory+((lane+1)*seg_blocks*4-1)*1024,64);
  free(memory);

  blake2b_init(&ctx,hlen);blake2b_update(&ctx,final_hash,64);blake2b_final(&ctx,hash_out);
  return 0;
}

static char *crypt_argon2_hash(const unsigned char *password, size_t pwdlen) {
  unsigned t=ARGON2_TIME_COST,m=1u<<ARGON2_MEM_COST,lanes=ARGON2_LANES;
  unsigned char salt[ARGON2_SALT_LEN];
  FILE *urand=fopen("/dev/urandom","rb");
  if(!urand)return NULL;
  if(fread(salt,1,ARGON2_SALT_LEN,urand)!=ARGON2_SALT_LEN){fclose(urand);return NULL;}
  fclose(urand);

  unsigned char hash[ARGON2_HASH_LEN];
  if(argon2_compute(password,pwdlen,salt,ARGON2_SALT_LEN,t,m,lanes,hash,ARGON2_HASH_LEN))return NULL;

  size_t sbl=((ARGON2_SALT_LEN+2)/3)*4,hbl=((ARGON2_HASH_LEN+2)/3)*4;
  char *sb=malloc(sbl+1),*hb=malloc(hbl+1);
  if(!sb||!hb){free(sb);free(hb);return NULL;}
  to_b64(salt,ARGON2_SALT_LEN,sb);to_b64(hash,ARGON2_HASH_LEN,hb);

  size_t rl=snprintf(NULL,0,"$argon2i$v=19$m=%u,t=%u,p=%u$%s$%s",m,t,lanes,sb,hb)+1;
  char *r=malloc(rl);
  if(!r){free(sb);free(hb);return NULL;}
  snprintf(r,rl,"$argon2i$v=19$m=%u,t=%u,p=%u$%s$%s",m,t,lanes,sb,hb);
  free(sb);free(hb);
  return r;
}

static int crypt_argon2_verify(const unsigned char *pw, size_t pwl, const char *enc) {
  unsigned t=ARGON2_TIME_COST,m=1u<<ARGON2_MEM_COST,lanes=ARGON2_LANES;
  if(sscanf(enc,"$argon2i$v=19$m=%u,t=%u,p=%u$",&m,&t,&lanes)!=3)return 0;
  const char *p=enc;
  int field=0;
  while(*p){if(*p=='$')field++;p++;if(field==4)break;}
  if(field!=4)return 0;
  const char *b64salt=p; while(*p&&*p!='$')p++; if(*p!='$')return 0;
  size_t slen=(size_t)(p-b64salt); const char *b64hash=p+1;
  size_t hlen=strlen(b64hash);
  if(slen<4||hlen<4)return 0;

  unsigned char salt[32],stored_hash[32],computed_hash[32];
  size_t sdec,hdec;
  from_b64(b64salt,slen,salt,&sdec);
  from_b64(b64hash,hlen,stored_hash,&hdec);
  if(sdec<1||hdec<1)return 0;

  if(argon2_compute(pw,pwl,salt,sdec,t,m,lanes,computed_hash,hdec))return 0;
  return memcmp(stored_hash,computed_hash,hdec)==0?1:0;
}

// ── Donna FFI wrappers ──────────────────────────────────────────

char *donna_crypt_salt(int n) {
  if(n<1)n=16;
  unsigned char *buf=(unsigned char*)malloc((size_t)n);
  if(!buf)return strdup("");
  FILE *f=fopen("/dev/urandom","rb");
  if(!f){free(buf);return strdup("");}
  size_t g=fread(buf,1,(size_t)n,f);fclose(f);
  if((int)g!=n){free(buf);return strdup("");}
  char *o=(char*)malloc((size_t)(n*2+1));
  if(!o){free(buf);return strdup("");}
  for(int i=0;i<n;i++)o[i*2]=HEX_DIGITS[buf[i]>>4],o[i*2+1]=HEX_DIGITS[buf[i]&15];
  o[n*2]=0;free(buf);return o;
}

char *donna_crypt_sha224(const char *in){return crypt_sha224((const unsigned char*)in,strlen(in));}
char *donna_crypt_sha256(const char *in){return crypt_sha256((const unsigned char*)in,strlen(in));}
char *donna_crypt_sha384(const char *in){return crypt_sha384((const unsigned char*)in,strlen(in));}
char *donna_crypt_sha512(const char *in){return crypt_sha512((const unsigned char*)in,strlen(in));}
char *donna_crypt_sha1(const char *in){return crypt_sha1((const unsigned char*)in,strlen(in));}
char *donna_crypt_md5(const char *in){return crypt_md5((const unsigned char*)in,strlen(in));}

char *donna_crypt_argon2_hash(const char *pw) {
  return crypt_argon2_hash((const unsigned char*)pw,strlen(pw));
}

int donna_crypt_argon2_verify(const char *pw, const char *enc) {
  return crypt_argon2_verify((const unsigned char*)pw,strlen(pw),enc);
}
