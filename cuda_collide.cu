// cuda_collide.cu -- production-style streaming candidate engine.
// per thread: pad -> yasmar(32B) -> sha256d -> BIP39(24w) -> PBKDF2(2048)
//             -> BIP32 m/84'/0'/{acct}'/0/0 (btc) + m/44'/60'/{acct}'/0/0 (eth)
//             -> 20B fingerprints -> bloom probe -> atomic hit slot.
// Hit slot is 15 u32: idx_lo, idx_hi, fp_btc[5], fp_eth[5], flags, btc_acct, eth_acct.
// All primitives previously verified by test_*.cu golden runs.
// ASCII ONLY in this file.
//
// Candidate enumeration is the 4D boot-state space (see poc/coldcard_rng_poc.py):
//   idx = ((uid * sys_hi + sys) * tr_hi + tr) * ssr_hi + ssr
// with PoC defaults uid 16 bits / sys 4 bits / tr 9 bits / ssr 11 bits = 40 bits.
//
// Runtime options are read from collide.conf (same dir as exe):
//   accounts=N   number of BIP32 accounts scanned per pad (accounts 0..N-1)
//   btc=0/1      1 = scan BTC chain, 0 = skip
//   eth=0/1      1 = scan ETH chain, 0 = skip
//   uid_hi=N     uid range (exclusive upper bound), default 65536
//   sys_hi=N     systick range, default 16
//   tr_hi=N      rtc_tr range, default 512
//   ssr_hi=N     rtc_ssr range, default 2048
// If the file is missing, defaults are used (accounts=21, btc=1, eth=1).

#include <cuda_runtime.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#ifdef _WIN32
#include <windows.h>
#endif

typedef unsigned long long u64;
typedef unsigned int u32;
typedef unsigned char u8;

#define C_FOLD 0x1000003D1ULL
#define P0 0xFFFFFFFEFFFFFC2FULL
#define P1 0xFFFFFFFFFFFFFFFFULL
#define P2 0xFFFFFFFFFFFFFFFFULL
#define P3 0xFFFFFFFFFFFFFFFFULL

#define GX0 0x59F2815B16F81798ULL
#define GY0 0x9C47D08FFB10D4B8ULL
#define GX1 0x029BFCDB2DCE28D9ULL
#define GX2 0x55A06295CE870B07ULL
#define GX3 0x79BE667EF9DCBBACULL
#define GY1 0xFD17B448A6855419ULL
#define GY2 0x5DA4FBFC0E1108A8ULL
#define GY3 0x483ADA7726A3C465ULL

#define N0 0xBFD25E8CD0364141ULL
#define N1 0xBAAEDCE6AF48A03BULL
#define N2 0xFFFFFFFFFFFFFFFEULL
#define N3 0xFFFFFFFFFFFFFFFFULL

#define MAXHITS 65536
#define MAXBITS 64 // words per hit record

// ---------------------------------------------------------------- u256 field ops (verified in test_mul.cu)
__device__ __forceinline__ void addlimb(u64* t, int base, u64 v, int size) {
    u64 s = t[base] + v; t[base] = s;
    u64 c = (s < v) ? 1 : 0;
    int k = base + 1;
    while (c && k < size) { s = t[k] + 1; t[k] = s; c = (s == 0) ? 1 : 0; k++; }
}
__device__ __forceinline__ u64 paddd(u64* r, const u64* a, const u64* b, int n) {
    u64 carry = 0;
    for (int i=0;i<n;i++) {
        u64 s1 = a[i] + b[i]; u64 c1 = (s1 < a[i]) ? 1 : 0;
        u64 s2 = s1 + carry;  u64 c2 = (s2 < s1) ? 1 : 0;
        r[i] = s2; carry = c1 | c2;
    }
    return carry;
}
__device__ __forceinline__ u64 subfull(u64* r, const u64* a, const u64* b, int n) {
    u64 borrow = 0;
    for (int i=0;i<n;i++) {
        u64 t = b[i] + borrow; u64 br1 = (t < borrow) ? 1 : 0;
        u64 d = a[i] - t;      u64 br2 = (a[i] < t) ? 1 : 0;
        r[i] = d; borrow = br1 | br2;
    }
    return borrow;
}
__device__ __forceinline__ void mulsc(u64* out, const u64* a, int na, u64 s) {
    u64 carry = 0;
    for (int i=0;i<na;i++) {
        u64 lo = a[i]*s; u64 hi = __umul64hi(a[i], s);
        u64 t = lo + carry; out[i] = t;
        carry = hi + ((t < carry) ? 1 : 0);
    }
    out[na] = carry;
}
__device__ __forceinline__ void mulfull4(const u64 a[4], const u64 b[4], u64 out[8]) {
    u64 t[8] = {0,0,0,0,0,0,0,0};
    for (int i=0;i<4;i++) for (int j=0;j<4;j++) {
        u64 lo = a[i]*b[j]; u64 hi = __umul64hi(a[i], b[j]);
        addlimb(t, i+j, lo, 8); addlimb(t, i+j+1, hi, 8);
    }
    for (int i=0;i<8;i++) out[i]=t[i];
}
__device__ __forceinline__ int bi_lt4(const u64* a, const u64* b) {
    for (int i=3;i>=0;i--) if (a[i]!=b[i]) return a[i]<b[i];
    return 0;
}
__device__ __forceinline__ void mulmodp(u64 r[4], const u64 a[4], const u64 b[4]) {
    const u64 PL[4] = {P0,P1,P2,P3};
    u64 t[8]; mulfull4(a, b, t);
    u64 hi[4] = {t[4],t[5],t[6],t[7]};
    u64 hiC[5]; mulsc(hiC, hi, 4, C_FOLD);
    u64 acc[6] = {t[0],t[1],t[2],t[3],0,0};
    u64 c5 = paddd(acc, acc, hiC, 5);
    if (c5) acc[5] += 1;
    u64 h2[2]={acc[4],acc[5]};
    u64 h2C[3]; mulsc(h2C, h2, 2, C_FOLD);
    u64 c4 = paddd(acc, acc, h2C, 3);
    if (c4) acc[3] += 1;
    u64 v[4] = {acc[0],acc[1],acc[2],acc[3]};
    while (!bi_lt4(v, PL)) subfull(v, v, PL, 4);
    for (int i=0;i<4;i++) r[i]=v[i];
}
__device__ __forceinline__ void addmodp(u64 r[4], const u64 a[4], const u64 b[4]) {
    const u64 PL[4] = {P0,P1,P2,P3};
    u64 s[4]; u64 c = paddd(s, a, b, 4);
    if (c) subfull(s, s, PL, 4);
    while (!bi_lt4(s, PL)) subfull(s, s, PL, 4);
    for (int i=0;i<4;i++) r[i]=s[i];
}
__device__ __forceinline__ void submodp(u64 r[4], const u64 a[4], const u64 b[4]) {
    const u64 PL[4] = {P0,P1,P2,P3};
    u64 d[4]; u64 br = subfull(d, a, b, 4);
    if (br) paddd(d, d, PL, 4);
    while (!bi_lt4(d, PL)) subfull(d, d, PL, 4);
    for (int i=0;i<4;i++) r[i]=d[i];
}
__device__ __forceinline__ void addmodn(u64 r[4], const u64 a[4], const u64 b[4]) {
    const u64 NL[4] = {N0,N1,N2,N3};
    u64 s[4]; u64 c = paddd(s, a, b, 4);
    if (c) subfull(s, s, NL, 4);
    while (!bi_lt4(s, NL)) subfull(s, s, NL, 4);
    for (int i=0;i<4;i++) r[i]=s[i];
}
// ---------------------------------------------------------------- jacobian secp256k1 (verified)
__device__ __forceinline__ void jc_dbl(u64 x3[4], u64 y3[4], u64 z3[4],
                                       const u64 x[4], const u64 y[4], const u64 z[4]) {
    u64 a[4],b[4],c[4],d[4],e[4],f[4],t[4],tt[4];
    u64 ztmp[4];
    { u64 tz[4]; mulmodp(tz, y, z); addmodp(ztmp, tz, tz); }
    mulmodp(a,x,x); mulmodp(b,y,y); mulmodp(c,b,b);
    addmodp(t,x,b); mulmodp(t,t,t); submodp(t,t,a); submodp(t,t,c);
    addmodp(d,t,t); addmodp(e,a,a); addmodp(e,e,a); mulmodp(f,e,e);
    addmodp(tt,d,d); submodp(x3,f,tt);
    submodp(tt,d,x3); mulmodp(tt,e,tt);
    addmodp(t,c,c); addmodp(t,t,t); addmodp(t,t,t);
    submodp(y3,tt,t);
    for (int i=0;i<4;i++) z3[i]=ztmp[i];
}
__device__ __forceinline__ void jc_add(u64 x3[4], u64 y3[4], u64 z3[4],
        const u64 x1[4], const u64 y1[4], const u64 z1[4],
        const u64 x2[4], const u64 y2[4], const u64 z2[4]) {
    int z1i = (z1[0]|z1[1]|z1[2]|z1[3])==0;
    int z2i = (z2[0]|z2[1]|z2[2]|z2[3])==0;
    if (z1i) { for(int i=0;i<4;i++){x3[i]=x2[i];y3[i]=y2[i];z3[i]=z2[i];} return; }
    if (z2i) { for(int i=0;i<4;i++){x3[i]=x1[i];y3[i]=y1[i];z3[i]=z1[i];} return; }
    u64 z1z1[4],z2z2[4],u1[4],u2[4],s1[4],s2[4],h[4],r[4],hh[4],hhh[4],v[4],tt[4],t[4];
    mulmodp(z1z1,z1,z1); mulmodp(z2z2,z2,z2);
    mulmodp(u1,x1,z2z2); mulmodp(u2,x2,z1z1);
    mulmodp(t,y1,z2); mulmodp(s1,t,z2z2);
    mulmodp(t,y2,z1); mulmodp(s2,t,z1z1);
    int ueq=(u1[0]==u2[0]&&u1[1]==u2[1]&&u1[2]==u2[2]&&u1[3]==u2[3]);
    if (ueq) {
        int seq=(s1[0]==s2[0]&&s1[1]==s2[1]&&s1[2]==s2[2]&&s1[3]==s2[3]);
        if (seq) { jc_dbl(x3,y3,z3,x1,y1,z1); return; }
        for(int i=0;i<4;i++){x3[i]=0;y3[i]=0;z3[i]=0;}
        return;
    }
    submodp(h,u2,u1); submodp(r,s2,s1);
    mulmodp(hh,h,h); mulmodp(hhh,hh,h); mulmodp(v,u1,hh);
    mulmodp(t,r,r); submodp(t,t,hhh);
    addmodp(tt,v,v); submodp(x3,t,tt);
    submodp(t,v,x3); mulmodp(t,r,t); mulmodp(hhh,s1,hhh);
    submodp(y3,t,hhh);
    mulmodp(t,h,z1); mulmodp(z3,t,z2);
}
__device__ __forceinline__ void point_mul(u64 rex[4], u64 rey[4], u64 rez[4], const u64 k[4]) {
    u64 ax[4]={0,0,0,0}, ay[4]={0,0,0,0}, az[4]={0,0,0,0};
    u64 dx[4]={GX0,GX1,GX2,GX3};
    u64 dy[4]={GY0,GY1,GY2,GY3};
    u64 dz[4]={1,0,0,0};
    for (int wi=0; wi<4; wi++) {
        unsigned long long w = k[wi];
        int b = 0;
        while (b < 64) {
            if (w & 1) jc_add(ax,ay,az, ax,ay,az, dx,dy,dz);
            jc_dbl(dx,dy,dz, dx,dy,dz);
            w >>= 1; b++;
        }
    }
    for (int i=0;i<4;i++){rex[i]=ax[i];rey[i]=ay[i];rez[i]=az[i];}
}
__device__ __forceinline__ void mod_inv(u64 r[4], const u64 a[4]) {
    const u64 PM2[4] = {0xFFFFFFFEFFFFFC2DULL, 0xFFFFFFFFFFFFFFFFULL,
                         0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFFFFFFFFFFULL};
    u64 res[4]={1,0,0,0};
    u64 base[4]={a[0],a[1],a[2],a[3]};
    for (int i=3; i>=0; i--) {
        unsigned long long w = PM2[i];
        for (int b=63; b>=0; b--) {
            mulmodp(res, res, res);
            if ((w>>b)&1) mulmodp(res, res, base);
        }
    }
    for (int i=0;i<4;i++) r[i]=res[i];
}
__device__ __forceinline__ int jac_to_affine(u64 afx[4], u64 afy[4],
        const u64 jx[4], const u64 jy[4], const u64 jz[4]) {
    int zzero = (jz[0]|jz[1]|jz[2]|jz[3])==0;
    if (zzero || (jy[0]|jy[1]|jy[2]|jy[3])==0) return 1;
    u64 zi[4]; mod_inv(zi, jz);
    u64 z2[4], z3[4];
    mulmodp(z2, zi, zi);
    mulmodp(z3, z2, zi);
    mulmodp(afx, jx, z2);
    mulmodp(afy, jy, z3);
    return 0;
}
// big-endian 32B -> 4 limbs little-endian
__device__ __forceinline__ void be32_to_u64(u64 out[4], const unsigned char in[32]) {
    for (int i=0;i<4;i++) {
        u64 v=0;
        for (int j=0;j<8;j++) v=(v<<8)|in[i*8+j];
        out[3-i]=v;
    }
}
__device__ __forceinline__ void priv_to_pub33(unsigned char pub[33], const unsigned char priv32[32]) {
    u64 k[4]; be32_to_u64(k, priv32);
    u64 X[4],Y[4],Z[4], ax[4], ay[4];
    point_mul(X,Y,Z, k);
    if (jac_to_affine(ax, ay, X, Y, Z)) return;
    pub[0] = (ay[0]&1) ? 0x03 : 0x02;
    for (int i=0;i<32;i++) pub[1+i] = (unsigned char)(ax[3-i/8] >> (8*(7-(i%8))));
}
// ---------------------------------------------------------------- SHA-256 (verified)
__constant__ u32 K256[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};
__device__ __forceinline__ u32 ror256(u32 x, int n){ return (x>>n)|(x<<(32-n)); }
__device__ __forceinline__ void schedule256(u32 w[64]) {
    for (int t=16;t<64;t++) {
        u32 s0 = ror256(w[t-15],7)^ror256(w[t-15],18)^(w[t-15]>>3);
        u32 s1 = ror256(w[t-2],17)^ror256(w[t-2],19)^(w[t-2]>>10);
        w[t] = w[t-16] + w[t-7] + s0 + s1;
    }
}
__device__ __forceinline__ void compress256(u32 h[8], const u32 w[64]) {
    u32 a=h[0],b=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],hh=h[7];
    for (int t=0;t<64;t++) {
        u32 S1 = ror256(e,6)^ror256(e,11)^ror256(e,25);
        u32 ch = (e&f)^(~e&g);
        u32 T1 = hh + S1 + ch + K256[t] + w[t];
        u32 S0 = ror256(a,2)^ror256(a,13)^ror256(a,22);
        u32 maj = (a&b)^(a&c)^(b&c);
        u32 T2 = S0 + maj;
        hh=g; g=f; f=e; e=d+T1; d=c; c=b; b=a; a=T1+T2;
    }
    h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d; h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=hh;
}
__device__ __forceinline__ void load256(u32 w[64], const unsigned char* p) {
    for (int i=0;i<16;i++)
        w[i] = ((u32)p[i*4]<<24)|((u32)p[i*4+1]<<16)|((u32)p[i*4+2]<<8)|((u32)p[i*4+3]);
    schedule256(w);
}
__device__ void sha256_digest(unsigned char out[32], const unsigned char* in, u64 len) {
    u32 h[8] = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
    u64 off = 0;
    while (len-off >= 64) { u32 w[64]; load256(w, in+off); compress256(h,w); off += 64; }
    u64 rem = len - off;
    u64 bits = len * 8;
    unsigned char blk[64];
    for (u64 i=0;i<rem;i++) blk[i] = in[off+i];
    blk[rem] = 0x80;
    u64 pad_start = rem + 1;
    if (pad_start <= 56) {
        for (u64 i=pad_start;i<56;i++) blk[i]=0;
        for (int i=0;i<8;i++) blk[56+i] = (unsigned char)(bits>>(56-8*i));
        u32 w[64]; load256(w, blk); compress256(h,w);
    } else {
        for (u64 i=pad_start;i<64;i++) blk[i]=0;
        u32 wm[64]; load256(wm, blk); compress256(h,wm);
        unsigned char lb[64] = {0};
        for (int i=0;i<8;i++) lb[56+i] = (unsigned char)(bits>>(56-8*i));
        u32 wl[64]; load256(wl, lb); compress256(h,wl);
    }
    for (int i=0;i<8;i++) {
        u32 x = h[i];
        out[i*4+0]=(unsigned char)(x>>24); out[i*4+1]=(unsigned char)(x>>16);
        out[i*4+2]=(unsigned char)(x>>8);  out[i*4+3]=(unsigned char)(x);
    }
}
// ---------------------------------------------------------------- SHA-512 / HMAC / PBKDF2 (verified)
__constant__ u64 K512[80] = {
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
__device__ __forceinline__ u64 ror512(u64 x, int n){ return (x>>n)|(x<<(64-n)); }
__device__ __forceinline__ void schedule512(u64 w[80]) {
    for (int t=16;t<80;t++){
        u64 s0 = ror512(w[t-15],1)^ror512(w[t-15],8)^(w[t-15]>>7);
        u64 s1 = ror512(w[t-2],19)^ror512(w[t-2],61)^(w[t-2]>>6);
        w[t] = w[t-16]+w[t-7]+s0+s1;
    }
}
__device__ __forceinline__ void compress512(u64 h[8], const u64 w[80]) {
    u64 a=h[0],b=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],hh=h[7];
    for (int t=0;t<80;t++){
        u64 S1 = ror512(e,14)^ror512(e,18)^ror512(e,41);
        u64 ch = (e&f)^(~e&g);
        u64 T1 = hh + S1 + ch + K512[t] + w[t];
        u64 S0 = ror512(a,28)^ror512(a,34)^ror512(a,39);
        u64 maj = (a&b)^(a&c)^(b&c);
        u64 T2 = S0 + maj;
        hh=g; g=f; f=e; e=d+T1; d=c; c=b; b=a; a=T1+T2;
    }
    h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d; h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=hh;
}
__device__ __forceinline__ void load512(u64 w[80], const unsigned char* p) {
    for (int i=0;i<16;i++) {
        u64 v=0;
        for (int j=0;j<8;j++) v = (v<<8)|p[i*8+j];
        w[i]=v;
    }
    schedule512(w);
}
__device__ void sha512_digest(unsigned char out[64], const unsigned char* in, u64 len) {
    u64 h[8] = {0x6a09e667f3bcc908ULL,0xbb67ae8584caa73bULL,0x3c6ef372fe94f82bULL,0xa54ff53a5f1d36f1ULL,
                0x510e527fade682d1ULL,0x9b05688c2b3e6c1fULL,0x1f83d9abfb41bd6bULL,0x5be0cd19137e2179ULL};
    u64 off = 0;
    while (len-off >= 128) { u64 w[80]; load512(w, in+off); compress512(h,w); off += 128; }
    u64 rem = len - off;
    u64 bits = len*8;
    unsigned char blk[128] = {0};
    for (u64 i=0;i<rem;i++) blk[i]=in[off+i];
    blk[rem]=0x80;
    u64 pad_start = rem+1;
    if (pad_start <= 112) {
        for (u64 i=pad_start;i<112;i++) blk[i]=0;
        for (int i=0;i<8;i++) blk[120+i] = (unsigned char)(bits>>(56-8*i));
        u64 w[80]; load512(w, blk); compress512(h,w);
    } else {
        for (u64 i=pad_start;i<128;i++) blk[i]=0;
        u64 wm[80]; load512(wm, blk); compress512(h,wm);
        unsigned char lb[128] = {0};
        for (int i=0;i<8;i++) lb[120+i] = (unsigned char)(bits>>(56-8*i));
        u64 wl[80]; load512(wl, lb); compress512(h,wl);
    }
    for (int i=0;i<8;i++) {
        u64 x = h[i];
        for (int j=0;j<8;j++) out[i*8+j]=(unsigned char)(x>>(56-8*j));
    }
}
__device__ void hmac512(unsigned char out[64], const unsigned char* key, int keylen,
                        const unsigned char* msg, int msglen) {
    unsigned char kblock[128];
    if (keylen <= 128) {
        for (int i=0;i<128;i++) kblock[i]=0;
        for (int i=0;i<keylen;i++) kblock[i]=key[i];
    } else {
        sha512_digest(kblock, key, (u64)keylen);
        for (int i=64;i<128;i++) kblock[i]=0;
    }
    unsigned char ipad[128], opad[128];
    for (int i=0;i<128;i++){ ipad[i]=kblock[i]^0x36; opad[i]=kblock[i]^0x5c; }
    unsigned char inbuf[640];
    for (int i=0;i<128;i++) inbuf[i]=ipad[i];
    for (int i=0;i<msglen;i++) inbuf[128+i]=msg[i];
    unsigned char inner[64];
    sha512_digest(inner, inbuf, 128u+(u64)msglen);
    unsigned char oubuf[192];
    for (int i=0;i<128;i++) oubuf[i]=opad[i];
    for (int i=0;i<64;i++) oubuf[128+i]=inner[i];
    sha512_digest(out, oubuf, 192u);
}
__device__ void pbkdf2_2048(unsigned char out[64], const unsigned char* pw, int pwlen,
                            const unsigned char* salt, int saltlen) {
    unsigned char ubuf[64];
    unsigned char s1[384+4];
    for (int i=0;i<saltlen;i++) s1[i]=salt[i];
    s1[saltlen]=0; s1[saltlen+1]=0; s1[saltlen+2]=0; s1[saltlen+3]=1;
    hmac512(ubuf, pw, pwlen, s1, saltlen+4);
    for (int i=0;i<64;i++) out[i]=ubuf[i];
    for (int it=2; it<=2048; it++) {
        hmac512(ubuf, pw, pwlen, ubuf, 64);
        for (int i=0;i<64;i++) out[i]^=ubuf[i];
    }
}
// ---------------------------------------------------------------- RIPEMD-160 (verified, tables from grip_tbl.h)
#include "grip_tbl.h"
__device__ __forceinline__ u32 ror32(u32 x, int n){ return (x>>n)|(x<<(32-n)); }
__device__ __forceinline__ u32 fRMD(int r, u32 x, u32 y, u32 z) {
    switch (r/16) {
        case 0: return x^y^z;
        case 1: return (x&y)|(~x&z);
        case 2: return (x|~y)^z;
        case 3: return (x&z)|(y&~z);
    }
    return x^(y|~z);
}
__device__ __forceinline__ u32 fRMD_R(int r, u32 x, u32 y, u32 z) {
    switch (r/16) {
        case 0: return x^(y|~z);
        case 1: return (x&z)|(y&~z);
        case 2: return (x|~y)^z;
        case 3: return (x&y)|(~x&z);
    }
    return x^y^z;
}
__device__ __forceinline__ void rmd_comp(u32 h[5], const unsigned char* blk) {
    u32 x[16];
    for (int i=0;i<16;i++) {
        u32 v = (u32)blk[i*4] | ((u32)blk[i*4+1]<<8) | ((u32)blk[i*4+2]<<16) | ((u32)blk[i*4+3]<<24);
        x[i]=v;
    }
    u32 al=h[0],bl=h[1],cl=h[2],dl=h[3],el=h[4];
    u32 ar=h[0],br=h[1],cr=h[2],dr=h[3],er=h[4];
    for (int j=0;j<80;j++) {
        u32 sL = al + fRMD(j,bl,cl,dl) + x[rl_r[j]] + KL_r[j];
        u32 tL = ror32(sL, 32-sl_r[j]) + el;
        u32 nD = ror32(cl, 22);
        al=el; el=dl; dl=nD; cl=bl; bl=tL;
        u32 sR = ar + fRMD_R(j,br,cr,dr) + x[rr_r[j]] + KR_r[j];
        u32 tR = ror32(sR, 32-sr_r[j]) + er;
        nD = ror32(cr, 22);
        ar=er; er=dr; dr=nD; cr=br; br=tR;
    }
    u32 t = h[1] + cl + dr;
    h[1] = h[2] + dl + er;
    h[2] = h[3] + el + ar;
    h[3] = h[4] + al + br;
    h[4] = h[0] + bl + cr;
    h[0] = t;
}
__device__ void ripemd160(unsigned char out[20], const unsigned char* in, u64 len) {
    u32 h[5] = {0x67452301,0xEFCDAB89,0x98BADCFE,0x10325476,0xC3D2E1F0};
    u64 off = 0;
    while (len-off >= 64) { rmd_comp(h, in+off); off += 64; }
    u64 rem = len - off;
    u64 bits = len*8;
    unsigned char blk[64] = {0};
    for (u64 i=0;i<rem;i++) blk[i]=in[off+i];
    blk[rem]=0x80;
    if (rem+1 <= 56) {
        for (int i=0;i<8;i++) blk[56+i]=(unsigned char)(bits>>(8*i));
        rmd_comp(h, blk);
    } else {
        rmd_comp(h, blk);
        unsigned char lb[64] = {0};
        for (int i=0;i<8;i++) lb[56+i]=(unsigned char)(bits>>(8*i));
        rmd_comp(h, lb);
    }
    for (int i=0;i<5;i++) {
        u32 v = h[i];
        out[i*4]  =(unsigned char)v;
        out[i*4+1]=(unsigned char)(v>>8);
        out[i*4+2]=(unsigned char)(v>>16);
        out[i*4+3]=(unsigned char)(v>>24);
    }
}
// ---------------------------------------------------------------- Keccak-256 (verified)
__constant__ int KROT[25] = {
     0, 1,62,28,27, 36,44, 6,55,20,  3,10,43,25,39, 41,45,15,21, 8, 18, 2,61,56,14
};
__constant__ u64 KRC[24] = {
0x0000000000000001ULL,0x0000000000008082ULL,0x800000000000808AULL,0x8000000080008000ULL,
0x000000000000808BULL,0x0000000080000001ULL,0x8000000080008081ULL,0x8000000000008009ULL,
0x000000000000008AULL,0x0000000000000088ULL,0x0000000080008009ULL,0x000000008000000AULL,
0x000000008000808BULL,0x800000000000008BULL,0x8000000000008089ULL,0x8000000000008003ULL,
0x8000000000008002ULL,0x8000000000000080ULL,0x000000000000800AULL,0x800000008000000AULL,
0x8000000080008081ULL,0x8000000000008080ULL,0x0000000080000001ULL,0x8000000080008008ULL
};
__device__ __forceinline__ u64 rol64(u64 x, int n){ return (x<<n)|(x>>(64-n)); }
__device__ __forceinline__ void keccak_f1600(u64 a[25]) {
    u64 bc[5];
    for (int rnd=0; rnd<24; rnd++) {
        for (int x=0;x<5;x++)
            bc[x] = a[x] ^ a[x+5] ^ a[x+10] ^ a[x+15] ^ a[x+20];
        for (int x=0;x<5;x++) {
            u64 d = bc[(x+4)%5] ^ rol64(bc[(x+1)%5], 1);
            for (int y=0;y<5;y++) a[x+5*y] ^= d;
        }
        u64 t[25];
        for (int y=0;y<5;y++)
            for (int x=0;x<5;x++) {
                int sy = x;
                int sx = (3*y + x) % 5;
                t[x+5*y] = rol64(a[sx+5*sy], KROT[sx+5*sy]);
            }
        for (int y=0;y<5;y++)
            for (int x=0;x<5;x++)
                a[x+5*y] = t[x+5*y] ^ ((~t[(x+1)%5+5*y]) & t[(x+2)%5+5*y]);
        a[0] ^= KRC[rnd];
    }
}
// keccak256 over 65-byte uncompressed pubkey -> 32B digest
__device__ void keccak256_pub(unsigned char out[32], const unsigned char* pub65) {
    u64 a[25] = {0};
    unsigned char blk[136] = {0};
    for (int i=0;i<65;i++) blk[i]=pub65[i];
    blk[65]=0x01;
    blk[135]=0x80;
    for (int i=0;i<17;i++) {
        u64 v = 0;
        for (int j=0;j<8;j++) v |= ((u64)blk[i*8+j]) << (8*j);
        a[i] ^= v;
    }
    keccak_f1600(a);
    for (int i=0;i<4;i++)
        for (int j=0;j<8;j++)
            out[i*8+j] = (unsigned char)(a[i] >> (8*j));
}
// ---------------------------------------------------------------- yasmar (mirror yasmar.py)
// single 32-bit step for one yasmarang instance (MP or NG)
__device__ __forceinline__ u32 yasmar_next32(u32* pad, u32* n, u32* d, u8* dat) {
    u32 a = (*pad + *dat + (*d) * (*n)) & 0xFFFFFFFFu;
    a = ((a << 3) & 0xFFFFFFFFu) + (a >> 29);
    a &= 0xFFFFFFFFu;
    *n = a | 2;
    *d ^= ((a << 31) + (a >> 1)) & 0xFFFFFFFFu;
    *d &= 0xFFFFFFFFu;
    *dat = (*dat ^ (a & 0xFF) ^ ((*d >> 8) & 0xFF) ^ 1) & 0xFFu;
    *pad = a;
    return (*pad ^ (*d << 5) ^ (*pad >> 18) ^ (*dat << 1)) & 0xFFFFFFFFu;
}
__device__ void yasmar_bytes(unsigned char out[32], u32 uid, u32 sys, u32 tr, u32 ssr, u32 rng_offset) {
    u32 mp_pad = (uid ^ sys) & 0xFFFFFFFFu, mp_n = tr, mp_d = ssr; u8 mp_dat = 0;
    u32 ng_pad = 0x0A8CE26F, ng_n = 69, ng_d = 233; u8 ng_dat = 0;
    // skip rng_offset 32-bit words (call-history offset:
    // rng_get() calls consumed by other modules before seed generation)
    for (u32 skip=0; skip<rng_offset; skip++) {
        yasmar_next32(&mp_pad, &mp_n, &mp_d, &mp_dat);
        yasmar_next32(&ng_pad, &ng_n, &ng_d, &ng_dat);
    }
    for (int blk=0; blk<8; blk++) {
        u32 chip = yasmar_next32(&mp_pad, &mp_n, &mp_d, &mp_dat);
        u32 outw = chip ^ yasmar_next32(&ng_pad, &ng_n, &ng_d, &ng_dat);
        for (int j=0;j<4;j++) out[blk*4+j] = (unsigned char)(outw >> (8*j));
    }
}
// ---------------------------------------------------------------- BIP39 mnemonic
#include "bip39_tbl.h"
// ---------------------------------------------------------------- single ckd step (updates k/cc in place)
__device__ __forceinline__ void ckd_step(unsigned char k[32], unsigned char cc[32],
                                         unsigned int idx, unsigned char pub33[33]) {
    unsigned char data[37];
    int dlen;
    if (idx >= 0x80000000u) { data[0]=0; memcpy(data+1, k, 32); dlen=33; }
    else { priv_to_pub33(pub33, k); memcpy(data, pub33, 33); dlen=33; }
    data[dlen]  = (unsigned char)(idx>>24);
    data[dlen+1]= (unsigned char)(idx>>16);
    data[dlen+2]= (unsigned char)(idx>>8);
    data[dlen+3]= (unsigned char)(idx);
    unsigned char hout[64];
    hmac512(hout, cc, 32, data, dlen+4);
    for (int i=0;i<32;i++) cc[i]=hout[32+i];   // chaincode always advances
    u64 a[4], b[4], c[4];
    be32_to_u64(a, hout);
    be32_to_u64(b, k);
    addmodn(c, a, b);
    for (int i=0;i<32;i++) k[i]=(unsigned char)(c[3-i/8] >> (8*(7-(i%8))));
}
// rng_offset map (8 values: 0,1,8,9,16,17,24,25)
// firmware source paths: 0=brand-new, 1=rngk random keypad, 8=USB crypto handshake,
// 9=keypad+USB, 16=USB reconnect, 17=keypad+USB reconnect, 24=USB 3rd, 25=keypad+USB 3rd
const __device__ unsigned int RNG_MAP[8] = {0,1,8,9,16,17,24,25};
#define COMBO_MUL 24ULL  // 6D: path(3) x nwords(1: 24 only for v4.0-v4.1) x off(8)

// ---------------------------------------------------------------- kernel
// 6D index encoding (from LSB):
//   combo = path_idx*8 + off_idx  range 0..23
//     path_idx:  0=BIP84, 1=BIP44, 2=BIP49
//     off_idx:    0..7 -> RNG_MAP
//   upper = uid*sys_hi*tr_hi*ssr_hi (uid direct when sys_hi=tr_hi=ssr_hi=1)
__global__ void collide_kernel(
    const unsigned long long* bloom_bits, unsigned long long bloom_words,
    unsigned long long idx_lo, unsigned long long count,
    unsigned long long uid_hi, unsigned long long sys_hi,
    unsigned long long tr_hi, unsigned long long ssr_hi,
    unsigned int* hits, unsigned int* hit_count, unsigned long long* stats,
    unsigned int n_accounts, int scan_btc, int scan_eth,
    unsigned long long* dprogress)
{
    unsigned long long tid = (unsigned long long)blockIdx.x * blockDim.x + threadIdx.x;
    if (tid >= count) return;
    unsigned long long idx = idx_lo + tid;
    unsigned long long u = idx;
    // low bits: combined dimension (24 combos: path*3, off*8)
    unsigned int combo = (unsigned int)(u % 24u);
    u /= 24u;
    unsigned int path_idx   = combo % 3u;   // 0=BIP84, 1=BIP44, 2=BIP49
    unsigned int rng_off    = RNG_MAP[(combo / 3u)];  // combo/3 = off_idx(0..7)
    // upper: 4D boot state
    unsigned long long ssr = u % ssr_hi; u /= ssr_hi;
    unsigned long long tr  = u % tr_hi;  u /= tr_hi;
    unsigned long long sys = u % sys_hi; u /= sys_hi;
    unsigned long long uid = u; // < uid_hi

    unsigned char raw[32];
    yasmar_bytes(raw, (u32)uid, (u32)sys, (u32)tr, (u32)ssr, rng_off);

    // sha256(32B raw yasmar) -> entropy (v4.0.0 uses sha256s, NOT sha256d)
    unsigned char ent[32];
    sha256_digest(ent, raw, 32);

    // mnemonic string (24 words, v4.0-v4.1 always 24-word)
    unsigned char cs0[32];
    sha256_digest(cs0, ent, 32);
    unsigned char bits[33];
    for (int i=0;i<32;i++) bits[i]=ent[i];
    bits[32]=cs0[0];
    unsigned char mnem[256];
    int mp = 0;
    for (int w=0;w<24;w++) {
        int widx = 0;
        int pos = w*11;
        for (int b=0;b<11;b++) {
            int p = pos + b;
            widx = (widx<<1) | ((bits[p>>3] >> (7-(p&7))) & 1);
        }
        const unsigned char* wd = W[widx];
        for (int i=0;i<16;i++) {
            if (wd[i]==0) break;
            mnem[mp++] = wd[i];
        }
        if (w < 23) mnem[mp++] = ' ';
    }

    // BIP39 seed = PBKDF2-HMAC-SHA512(pw=mnemonic, salt="mnemonic", 2048, 64)
    unsigned char seed[64];
    static const unsigned char salt[8] = {'m','n','e','m','o','n','i','c'};
    pbkdf2_2048(seed, mnem, mp, salt, 8);

    // master key: HMAC-SHA512(key="Bitcoin seed", msg=seed)
    static const unsigned char bseed[12] = {'B','i','t','c','o','i','n',' ','s','e','e','d'};
    unsigned char I[64];
    hmac512(I, bseed, 12, seed, 64);
    unsigned char k[32], cc[32];
    for (int i=0;i<32;i++){ k[i]=I[i]; cc[i]=I[32+i]; }

    // --- BTC root m/{purpose}'/0' (shared by all accounts, purpose depends on path_idx) ---
    unsigned char btk[32], btcc[32], pub33[33];
    for (int i=0;i<32;i++){ btk[i]=k[i]; btcc[i]=cc[i]; }
    unsigned int btc_purpose = (path_idx==0) ? 84u : ((path_idx==1) ? 44u : 49u);
    ckd_step(btk, btcc, btc_purpose + 0x80000000u, pub33);
    ckd_step(btk, btcc, 0x80000000u, pub33);
    int bip49_mode = (path_idx == 2);
    // --- ETH root m/44'/60' (shared by all accounts) ---
    unsigned char etk[32], etcc[32];
    for (int i=0;i<32;i++){ etk[i]=k[i]; etcc[i]=cc[i]; }
    ckd_step(etk, etcc, 44u+0x80000000u, pub33);
    ckd_step(etk, etcc, 60u+0x80000000u, pub33);

    // per-account scan: m/84'/0'/{acct}'/0/0 and m/44'/60'/{acct}'/0/0
    int hit_btc = 0, hit_eth = 0;
    unsigned int btc_acct = 0, eth_acct = 0;
    unsigned char fp_btc[20], fp_eth[20];
    for (int i=0;i<20;i++){ fp_btc[i]=0; fp_eth[i]=0; }
    for (unsigned int acct = 0; acct < n_accounts; acct++) {
        if (scan_btc && !hit_btc) {
            unsigned char ak[32], acc[32], puba[33];
            for (int i=0;i<32;i++){ ak[i]=btk[i]; acc[i]=btcc[i]; }
            ckd_step(ak, acc, acct + 0x80000000u, puba);   // {acct}'
            ckd_step(ak, acc, 0u, puba);                    // /0
            ckd_step(ak, acc, 0u, puba);                    // /0
            priv_to_pub33(puba, ak);
            unsigned char h1[32];
            sha256_digest(h1, puba, 33);
            unsigned char fpb[20];
            ripemd160(fpb, h1, 32);
            if (bip49_mode) {
                unsigned char script[22];
                script[0]=0x00; script[1]=0x14;
                for (int i=0;i<20;i++) script[2+i]=fpb[i];
                unsigned char hscr[32];
                sha256_digest(hscr, script, 22);
                ripemd160(fpb, hscr, 32);
            }
            unsigned char d[32];
            sha256_digest(d, fpb, 20);
            int ok = 1;
            for (int i=0;i<8;i++) {
                u32 hv = ((u32)d[i*4]<<24)|((u32)d[i*4+1]<<16)|((u32)d[i*4+2]<<8)|((u32)d[i*4+3]);
                unsigned long long bit = (unsigned long long)hv % (bloom_words * 64ULL);
                if (!((bloom_bits[bit/64] >> (bit%64)) & 1ULL)) { ok = 0; break; }
            }
            if (ok) {
                hit_btc = 1; btc_acct = acct;
                for (int i=0;i<20;i++) fp_btc[i]=fpb[i];
            }
        }
        if (scan_eth && !hit_eth) {
            unsigned char ak[32], acc[32], puba[33];
            for (int i=0;i<32;i++){ ak[i]=etk[i]; acc[i]=etcc[i]; }
            ckd_step(ak, acc, acct + 0x80000000u, puba);   // {acct}'
            ckd_step(ak, acc, 0u, puba);                    // /0
            ckd_step(ak, acc, 0u, puba);                    // /0
            priv_to_pub33(puba, ak);
            u64 kv[4]; be32_to_u64(kv, ak);
            u64 X[4],Y[4],Z[4], ax[4], ay[4];
            point_mul(X,Y,Z, kv);
            unsigned char pub65[65];
            pub65[0]=0x04;
            if (jac_to_affine(ax, ay, X, Y, Z)) return;
            for (int i=0;i<32;i++) pub65[1+i] = (unsigned char)(ax[3-i/8] >> (8*(7-(i%8))));
            for (int i=0;i<32;i++) pub65[33+i] = (unsigned char)(ay[3-i/8] >> (8*(7-(i%8))));
            unsigned char ke[32];
            keccak256_pub(ke, pub65);
            unsigned char fpe[20];
            for (int i=0;i<20;i++) fpe[i]=ke[12+i];
            unsigned char d[32];
            sha256_digest(d, fpe, 20);
            int ok = 1;
            for (int i=0;i<8;i++) {
                u32 hv = ((u32)d[i*4]<<24)|((u32)d[i*4+1]<<16)|((u32)d[i*4+2]<<8)|((u32)d[i*4+3]);
                unsigned long long bit = (unsigned long long)hv % (bloom_words * 64ULL);
                if (!((bloom_bits[bit/64] >> (bit%64)) & 1ULL)) { ok = 0; break; }
            }
            if (ok) {
                hit_eth = 1; eth_acct = acct;
                for (int i=0;i<20;i++) fp_eth[i]=fpe[i];
            }
        }
        if ((!scan_btc || hit_btc) && (!scan_eth || hit_eth)) break;
    }
    if (!hit_btc && !hit_eth) {
        atomicAdd(&stats[1], 1ULL); // dropped
        atomicAdd(dprogress, 1ULL);
        return;
    }
    unsigned int slot = atomicAdd(hit_count, 1u);
    if (slot < MAXHITS) {
        unsigned int* base = hits + slot*15;
        base[0] = (unsigned int)(idx & 0xFFFFFFFFu);
        base[1] = (unsigned int)(idx >> 32);
        for (int i=0;i<5;i++){ base[2+i] = ((u32)fp_btc[i*4])|((u32)fp_btc[i*4+1]<<8)|((u32)fp_btc[i*4+2]<<16)|((u32)fp_btc[i*4+3]<<24); }
        for (int i=0;i<5;i++){ base[7+i] = ((u32)fp_eth[i*4])|((u32)fp_eth[i*4+1]<<8)|((u32)fp_eth[i*4+2]<<16)|((u32)fp_eth[i*4+3]<<24); }
        base[12]=0; // flags
        if (hit_btc) base[12]|=1;
        if (hit_eth) base[12]|=2;
        base[13]=btc_acct;
        base[14]=eth_acct;
    }
    atomicAdd(&stats[0], 1ULL); // hit-possible count
    atomicAdd(dprogress, 1ULL);
}

// read key=value options from a simple text config file (ASCII only)
// returns number of valid keys parsed; missing file -> 0
static int load_conf(const char* path, unsigned int* n_accounts, int* scan_btc, int* scan_eth,
                     unsigned long long* uid_hi, unsigned long long* sys_hi,
                     unsigned long long* tr_hi, unsigned long long* ssr_hi) {
    FILE* f = fopen(path, "r");
    if (!f) return 0;
    char line[128];
    int got = 0;
    while (fgets(line, sizeof(line), f)) {
        char* p = line;
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '#' || *p == '\n' || *p == '\r' || *p == 0) continue;
        char* eq = strchr(p, '=');
        if (!eq) continue;
        *eq = 0;
        char* key = p;
        char* val = eq + 1;
        while (*key == ' ' || *key == '\t') key++;
        char* ke = key + strlen(key);
        while (ke > key && (ke[-1] == ' ' || ke[-1] == '\t' || ke[-1] == '\r' || ke[-1] == '\n')) { ke--; *ke = 0; }
        while (*val == ' ' || *val == '\t') val++;
        char* ve = val + strlen(val);
        while (ve > val && (ve[-1] == ' ' || ve[-1] == '\t' || ve[-1] == '\r' || ve[-1] == '\n')) { ve--; *ve = 0; }
        if (strcmp(key, "accounts") == 0) { *n_accounts = (unsigned int)atoi(val); got++; }
        else if (strcmp(key, "btc") == 0) { *scan_btc = atoi(val) ? 1 : 0; got++; }
        else if (strcmp(key, "eth") == 0) { *scan_eth = atoi(val) ? 1 : 0; got++; }
        else if (strcmp(key, "uid_hi") == 0) { *uid_hi = strtoull(val, 0, 0); got++; }
        else if (strcmp(key, "sys_hi") == 0) { *sys_hi = strtoull(val, 0, 0); got++; }
        else if (strcmp(key, "tr_hi") == 0) { *tr_hi = strtoull(val, 0, 0); got++; }
        else if (strcmp(key, "ssr_hi") == 0) { *ssr_hi = strtoull(val, 0, 0); got++; }
    }
    fclose(f);
    return got;
}

static const unsigned int RNG_MAP_HOST[8] = {0,1,8,9,16,17,24,25};

// host-side copy of the kernel's 6D decode (for printing HIT lines)
static void decode_idx(unsigned long long idx,
                       unsigned long long uid_hi, unsigned long long sys_hi,
                       unsigned long long tr_hi, unsigned long long ssr_hi,
                       unsigned long long* uid, unsigned long long* sys,
                       unsigned long long* tr, unsigned long long* ssr,
                       unsigned int* rng_off, unsigned int* path_idx) {
    unsigned long long u = idx;
    unsigned int combo = (unsigned int)(u % 24u);
    u /= 24u;
    *path_idx   = combo % 3u;
    *rng_off    = RNG_MAP_HOST[combo / 3u];
    *ssr = u % ssr_hi; u /= ssr_hi;
    *tr  = u % tr_hi;  u /= tr_hi;
    *sys = u % sys_hi; u /= sys_hi;
    *uid = u;
}

int main(int argc, char** argv) {
    // kernel stack ~1.5KB (hmac512/pbkdf2 large locals), default 1KB causes derivation errors
    cudaDeviceSetLimit(cudaLimitStackSize, 16384);
    setvbuf(stdout, NULL, _IONBF, 0);   // unbuffered stdout (piped in scripts)
    // argv: exe idx_lo idx_count bloom_words bloom.bin
    if (argc < 5) { printf("usage: cuda_collide idx_lo idx_count bloom_words bloom.bin\n"); return 2; }
    unsigned long long idx_lo = strtoull(argv[1], 0, 0);
    unsigned long long count = strtoull(argv[2], 0, 0);
    unsigned long long bloom_words = strtoull(argv[3], 0, 0);
    const char* bfname = argv[4];

    unsigned int n_accounts = 21;
    int scan_btc = 1, scan_eth = 1;
    unsigned long long uid_hi = 65536ULL, sys_hi = 16ULL, tr_hi = 512ULL, ssr_hi = 2048ULL;
    if (load_conf("collide.conf", &n_accounts, &scan_btc, &scan_eth,
                  &uid_hi, &sys_hi, &tr_hi, &ssr_hi) > 0) {
        printf("conf collide.conf: accounts=%u btc=%d eth=%d dims=(%llu,%llu,%llu,%llu)\n",
               n_accounts, scan_btc, scan_eth, uid_hi, sys_hi, tr_hi, ssr_hi);
    } else {
        printf("conf: defaults accounts=21 btc=1 eth=1 dims=(65536,16,512,2048)\n");
    }
    if (n_accounts == 0) n_accounts = 1;
    if (!scan_btc && !scan_eth) { printf("conf error: both btc=0 and eth=0, nothing to scan\n"); return 2; }
    if (uid_hi == 0) uid_hi = 1;
    if (sys_hi == 0) sys_hi = 1;
    if (tr_hi == 0) tr_hi = 1;
    if (ssr_hi == 0) ssr_hi = 1;

    // auto-compute total search space (4D x 48 combos)
    unsigned long long total_space = uid_hi * sys_hi * tr_hi * ssr_hi * COMBO_MUL;
    if (count == 0 && idx_lo < total_space) {
        count = total_space - idx_lo;
    }
    if (count > total_space - idx_lo) count = total_space - idx_lo;
    printf("search: idx_lo=0x%llx count=%llu total=%llu (%.1f GHz)\n",
           idx_lo, count, total_space, (double)total_space / 1e9);

    unsigned long long* bloom;
    cudaMalloc(&bloom, bloom_words*8);
    unsigned long long* hbloom = (unsigned long long*)malloc(bloom_words*8);
    FILE* f = fopen(bfname, "rb");
    if (!f) { printf("cannot open %s\n", bfname); return 2; }
    size_t got = fread(hbloom, 1, bloom_words*8, f);
    fclose(f);
    if (got != bloom_words*8) { printf("bloom size mismatch %zu\n", got); return 2; }
    cudaMemcpy(bloom, hbloom, bloom_words*8, cudaMemcpyHostToDevice);

    unsigned int* dhits; unsigned int* dcount; unsigned long long* dstats;
    unsigned long long* dprogress;
    cudaMalloc(&dhits, MAXHITS*15*4);
    cudaMalloc(&dcount, 4);
    cudaMalloc(&dstats, 16);
    cudaMalloc(&dprogress, 8);

    unsigned int b = 256;
    cudaEvent_t t0, t1;
    cudaEventCreate(&t0); cudaEventCreate(&t1);
    cudaStream_t s1, s2;
    cudaStreamCreate(&s1); cudaStreamCreate(&s2);
    unsigned long long* hprog = 0;
    cudaHostAlloc(&hprog, 8, cudaHostAllocDefault);

    // batch loop: each batch ~2^25 candidates -> incremental HITs + resume-friendly
    unsigned long long BATCH = 33554432ULL;  // 2^25, ~20 min per batch
    unsigned long long done = 0;
    unsigned long long total_hits = 0, total_dropped = 0, total_batches = 0;
    double total_ms = 0.0;

    while (done < count) {
        unsigned long long batch_count = count - done;
        if (batch_count > BATCH) batch_count = BATCH;
        unsigned long long blocks = (batch_count + b - 1) / b;
        if (blocks == 0) blocks = 1;

        cudaMemset(dcount, 0, 4);
        cudaMemset(dstats, 0, 16);
        cudaMemset(dprogress, 0, 8);

        cudaEventRecord(t0, s1);
        collide_kernel<<< (unsigned int)blocks, b, 0, s1>>>(bloom, bloom_words, idx_lo + done, batch_count,
                                      uid_hi, sys_hi, tr_hi, ssr_hi,
                                      dhits, dcount, dstats,
                                      n_accounts, scan_btc, scan_eth, dprogress);
        cudaEventRecord(t1, s1);

        // live progress polling
        unsigned long long prog = 0, last_prog = 0;
        double last_ms = (double)clock();
        for (;;) {
            Sleep(5000);
            cudaMemcpyAsync(hprog, dprogress, 8, cudaMemcpyDeviceToHost, s2);
            cudaStreamSynchronize(s2);
            prog = *hprog;
            double now_ms = (double)clock();
            double rate = 0.0;
            if (now_ms > last_ms && prog > last_prog)
                rate = (double)(prog - last_prog) / (now_ms - last_ms) * 1000.0;
            if (rate < 0.0) rate = 0.0;
            unsigned long long dd = (prog > batch_count) ? batch_count : prog;
            double remain = (double)(batch_count - dd);
            double eta_s = (rate > 0.0) ? remain / rate : 0.0;
            fprintf(stderr, "\r[%02d:%02d:%02d] 0x%016llx: %llu/%llu cands (%.1f%%)  %.0f cands/s  ETA %02d:%02d:%02d",
                (int)(now_ms/1000.0)/3600, (int)(now_ms/1000.0)%3600/60, (int)(now_ms/1000.0)%60,
                idx_lo + done, dd, batch_count,
                (batch_count > 0) ? 100.0*(double)dd/(double)batch_count : 100.0,
                rate, (int)eta_s/3600, (int)eta_s%3600/60, (int)eta_s%60);
            fflush(stderr);
            if (prog >= batch_count) break;
            if (cudaEventQuery(t1) == cudaSuccess) break;
            last_prog = prog; last_ms = now_ms;
        }
        fprintf(stderr, "\n");

        cudaEventSynchronize(t1);
        float ms = 0; cudaEventElapsedTime(&ms, t0, t1);
        total_ms += ms;

        unsigned int hcount = 0;
        cudaMemcpy(&hcount, dcount, 4, cudaMemcpyDeviceToHost);
        unsigned long long hstats[2];
        cudaMemcpy(hstats, dstats, 16, cudaMemcpyDeviceToHost);
        total_hits += hstats[0]; total_dropped += hstats[1]; total_batches++;

        printf("batch 0x%016llx: scan %llu in %.1fs (%.0f/s)  hit-possible=%llu dropped=%llu slots=%u\n",
               idx_lo + done, batch_count, ms/1000.0, (double)batch_count/(ms/1000.0),
               hstats[0], hstats[1], hcount);

        if (hcount > 0) {
            unsigned int* hits = (unsigned int*)malloc(MAXHITS*15*4);
            cudaMemcpy(hits, dhits, MAXHITS*15*4, cudaMemcpyDeviceToHost);
            unsigned int show = (hcount < MAXHITS) ? hcount : MAXHITS;
            for (unsigned int i = 0; i < show; i++) {
                unsigned int* h = hits + i*15;
                unsigned long long idx = ((unsigned long long)h[1] << 32) | h[0];
                unsigned long long uid, sys, tr, ssr;
        unsigned int rng_off, path_idx;
        decode_idx(idx, uid_hi, sys_hi, tr_hi, ssr_hi, &uid, &sys, &tr, &ssr, &rng_off, &path_idx);
        const char* path_names[3] = {"BIP84","BIP44","BIP49"};
         printf("HIT idx=0x%016llx uid=0x%04llx sys=%llu tr=%llu ssr=%llu off=%u path=%s flags=%u btc_acct=%u eth_acct=%u btc=",
                idx, uid, sys, tr, ssr, rng_off, path_names[path_idx], h[12], h[13], h[14]);
                for (int q=0;q<5;q++) printf("%08x", h[2+q]);
                printf(" eth=");
                for (int q=0;q<5;q++) printf("%08x", h[7+q]);
                printf("\n");
            }
            if (hcount > MAXHITS) printf("WARN: hit slots overflowed (%u)\n", hcount);
            free(hits);
        }
        fflush(stdout);
        done += batch_count;
    }

    printf("DONE: %llu batches, %llu cands in %.1fs  hit-possible=%llu dropped=%llu\n",
           total_batches, count, total_ms/1000.0, total_hits, total_dropped);
    return 0;
}
