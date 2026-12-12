/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

#define NEW_SIMD_CODE

#ifdef KERNEL_STATIC
#include M2S(INCLUDE_PATH/inc_vendor.h)
#include M2S(INCLUDE_PATH/inc_types.h)
#include M2S(INCLUDE_PATH/inc_platform.cl)
#include M2S(INCLUDE_PATH/inc_common.cl)
#include M2S(INCLUDE_PATH/inc_rp.h)
#include M2S(INCLUDE_PATH/inc_rp.cl)
#include M2S(INCLUDE_PATH/inc_simd.cl)
#include M2S(INCLUDE_PATH/inc_hash_sha512.cl)
#endif

#define COMPARE_S M2S(INCLUDE_PATH/inc_comp_single.cl)
#define COMPARE_M M2S(INCLUDE_PATH/inc_comp_multi.cl)

typedef struct sha512_symfony_tmp
{
  u32 digest_buf[16];

} sha512_symfony_tmp_t;

KERNEL_FQ KERNEL_FA void m33001_init (KERN_ATTR_TMPS (sha512_symfony_tmp_t))
{
  /**
   * base
   */

  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  /**
   * init
   */

  sha512_ctx_t sha512_ctx;

  sha512_init (&sha512_ctx);

  sha512_update_global_swap (&sha512_ctx, pws[gid].i, pws[gid].pw_len);

  sha512_update_global_swap (&sha512_ctx, salt_bufs[SALT_POS_HOST].salt_buf, salt_bufs[SALT_POS_HOST].salt_len);

  sha512_final (&sha512_ctx);

  tmps[gid].digest_buf[ 0] = h32_from_64_S (sha512_ctx.h[0]);
  tmps[gid].digest_buf[ 1] = l32_from_64_S (sha512_ctx.h[0]);
  tmps[gid].digest_buf[ 2] = h32_from_64_S (sha512_ctx.h[1]);
  tmps[gid].digest_buf[ 3] = l32_from_64_S (sha512_ctx.h[1]);
  tmps[gid].digest_buf[ 4] = h32_from_64_S (sha512_ctx.h[2]);
  tmps[gid].digest_buf[ 5] = l32_from_64_S (sha512_ctx.h[2]);
  tmps[gid].digest_buf[ 6] = h32_from_64_S (sha512_ctx.h[3]);
  tmps[gid].digest_buf[ 7] = l32_from_64_S (sha512_ctx.h[3]);
  tmps[gid].digest_buf[ 8] = h32_from_64_S (sha512_ctx.h[4]);
  tmps[gid].digest_buf[ 9] = l32_from_64_S (sha512_ctx.h[4]);
  tmps[gid].digest_buf[10] = h32_from_64_S (sha512_ctx.h[5]);
  tmps[gid].digest_buf[11] = l32_from_64_S (sha512_ctx.h[5]);
  tmps[gid].digest_buf[12] = h32_from_64_S (sha512_ctx.h[6]);
  tmps[gid].digest_buf[13] = l32_from_64_S (sha512_ctx.h[6]);
  tmps[gid].digest_buf[14] = h32_from_64_S (sha512_ctx.h[7]);
  tmps[gid].digest_buf[15] = l32_from_64_S (sha512_ctx.h[7]);
}

KERNEL_FQ KERNEL_FA void m33001_loop (KERN_ATTR_TMPS (sha512_symfony_tmp_t))
{
  /**
   * base
   */

  const u64 gid = get_global_id (0);
  const u64 lid = get_local_id (0);
  const u64 lsz = get_local_size (0);

  if ((gid * VECT_SIZE) >= GID_CNT) return;

  /**
   * init
   */

  const u32 pw_len = pws[gid].pw_len;

  u32 w[64] = { 0 };

  for (u32 i = 0, idx = 0; i < pw_len; i += 4, idx += 1)
  {
    w[idx] = hc_swap32_S (pws[gid].i[idx]);
  }

  const u32 salt_len = salt_bufs[SALT_POS_HOST].salt_len;

  u32 s[64] = { 0 };

  for (u32 i = 0, idx = 0; i < salt_len; i += 4, idx += 1)
  {
    s[idx] = hc_swap32_S (salt_bufs[SALT_POS_HOST].salt_buf[idx]);
  }

  u32x digest[16];

  digest[ 0] = packv (tmps, digest_buf, gid,  0);
  digest[ 1] = packv (tmps, digest_buf, gid,  1);
  digest[ 2] = packv (tmps, digest_buf, gid,  2);
  digest[ 3] = packv (tmps, digest_buf, gid,  3);
  digest[ 4] = packv (tmps, digest_buf, gid,  4);
  digest[ 5] = packv (tmps, digest_buf, gid,  5);
  digest[ 6] = packv (tmps, digest_buf, gid,  6);
  digest[ 7] = packv (tmps, digest_buf, gid,  7);
  digest[ 8] = packv (tmps, digest_buf, gid,  8);
  digest[ 9] = packv (tmps, digest_buf, gid,  9);
  digest[10] = packv (tmps, digest_buf, gid, 10);
  digest[11] = packv (tmps, digest_buf, gid, 11);
  digest[12] = packv (tmps, digest_buf, gid, 12);
  digest[13] = packv (tmps, digest_buf, gid, 13);
  digest[14] = packv (tmps, digest_buf, gid, 14);
  digest[15] = packv (tmps, digest_buf, gid, 15);

  /**
   * loop
   */

  for (u32 i = 0; i < LOOP_CNT; i++)
  {
    sha512_ctx_t ctx;

    sha512_init (&ctx);

    ctx.w0[0] = digest[ 0];
    ctx.w0[1] = digest[ 1];
    ctx.w0[2] = digest[ 2];
    ctx.w0[3] = digest[ 3];
    
    ctx.w1[0] = digest[ 4];
    ctx.w1[1] = digest[ 5];
    ctx.w1[2] = digest[ 6];
    ctx.w1[3] = digest[ 7];

    ctx.w2[0] = digest[ 8];
    ctx.w2[1] = digest[ 9];
    ctx.w2[2] = digest[10];
    ctx.w2[3] = digest[11];
    
    ctx.w3[0] = digest[12];
    ctx.w3[1] = digest[13];
    ctx.w3[2] = digest[14];
    ctx.w3[3] = digest[15];

    ctx.len = 64;

    sha512_update (&ctx, w, pw_len);

    sha512_update (&ctx, s, salt_len);

    sha512_final (&ctx);

    digest[ 0] = h32_from_64_S (ctx.h[0]);
    digest[ 1] = l32_from_64_S (ctx.h[0]);
    digest[ 2] = h32_from_64_S (ctx.h[1]);
    digest[ 3] = l32_from_64_S (ctx.h[1]);
    digest[ 4] = h32_from_64_S (ctx.h[2]);
    digest[ 5] = l32_from_64_S (ctx.h[2]);
    digest[ 6] = h32_from_64_S (ctx.h[3]);
    digest[ 7] = l32_from_64_S (ctx.h[3]);
    digest[ 8] = h32_from_64_S (ctx.h[4]);
    digest[ 9] = l32_from_64_S (ctx.h[4]);
    digest[10] = h32_from_64_S (ctx.h[5]);
    digest[11] = l32_from_64_S (ctx.h[5]);
    digest[12] = h32_from_64_S (ctx.h[6]);
    digest[13] = l32_from_64_S (ctx.h[6]);
    digest[14] = h32_from_64_S (ctx.h[7]);
    digest[15] = l32_from_64_S (ctx.h[7]);
  }

  unpackv (tmps, digest_buf, gid,  0, digest[ 0]);
  unpackv (tmps, digest_buf, gid,  1, digest[ 1]);
  unpackv (tmps, digest_buf, gid,  2, digest[ 2]);
  unpackv (tmps, digest_buf, gid,  3, digest[ 3]);
  unpackv (tmps, digest_buf, gid,  4, digest[ 4]);
  unpackv (tmps, digest_buf, gid,  5, digest[ 5]);
  unpackv (tmps, digest_buf, gid,  6, digest[ 6]);
  unpackv (tmps, digest_buf, gid,  7, digest[ 7]);
  unpackv (tmps, digest_buf, gid,  8, digest[ 8]);
  unpackv (tmps, digest_buf, gid,  9, digest[ 9]);
  unpackv (tmps, digest_buf, gid, 10, digest[10]);
  unpackv (tmps, digest_buf, gid, 11, digest[11]);
  unpackv (tmps, digest_buf, gid, 12, digest[12]);
  unpackv (tmps, digest_buf, gid, 13, digest[13]);
  unpackv (tmps, digest_buf, gid, 14, digest[14]);
  unpackv (tmps, digest_buf, gid, 15, digest[15]);
}

KERNEL_FQ KERNEL_FA void m33001_comp (KERN_ATTR_TMPS (sha512_symfony_tmp_t))
{
  /**
   * modifier
   */

  const u64 gid = get_global_id (0);
  const u64 lid = get_local_id (0);

  if (gid >= GID_CNT) return;

  /**
   * digest
   */

  const u32 r0 = tmps[gid].digest_buf[1];
  const u32 r1 = tmps[gid].digest_buf[0];
  const u32 r2 = tmps[gid].digest_buf[3];
  const u32 r3 = tmps[gid].digest_buf[2];

  #define il_pos 0

  #ifdef KERNEL_STATIC
  #include COMPARE_M
  #endif
}
