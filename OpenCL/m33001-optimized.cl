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

#define PUTCHAR32_BE(a,p,c) ((PRIVATE_AS u8 *)(a))[(p) ^ 3] = (u8) (c)
#define GETCHAR32_BE(a,p)   ((PRIVATE_AS const u8 *)(a))[(p) ^ 3]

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
  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  /**
   * password and salt bytes in the same BE word layout sha512_final () expects
   */

  const u32 pw_len = pws[gid].pw_len;
  const u32 salt_len = salt_bufs[SALT_POS_HOST].salt_len;

  u32 w[64] = { 0 };

  for (u32 i = 0, idx = 0; i < pw_len; i += 4, idx += 1)
  {
    w[idx] = hc_swap32_S (pws[gid].i[idx]);
  }

  u32 s[64] = { 0 };

  for (u32 i = 0, idx = 0; i < salt_len; i += 4, idx += 1)
  {
    s[idx] = hc_swap32_S (salt_bufs[SALT_POS_HOST].salt_buf[idx]);
  }

  /**
   * message = digest (64 bytes) || password || salt
   * only the first 64 bytes change between iterations, everything else is a template
   */

  const u32 total = 64 + pw_len + salt_len;

  u32 block0[32] = { 0 };
  u32 block1[32] = { 0 };
  u32 block2[32] = { 0 };

  for (u32 j = 0; j < pw_len; j++)
  {
    const u32 p = 64 + j;
    const u8  c = GETCHAR32_BE (w, j);

    if (p < 128) PUTCHAR32_BE (block0, p, c);
    else         PUTCHAR32_BE (block1, p - 128, c);
  }

  for (u32 j = 0; j < salt_len; j++)
  {
    const u32 p = 64 + pw_len + j;
    const u8  c = GETCHAR32_BE (s, j);

    if (p < 128) PUTCHAR32_BE (block0, p, c);
    else         PUTCHAR32_BE (block1, p - 128, c);
  }

  const u32 pad_block = total / 128;
  const u32 pad_off   = total & 127;

  if (pad_block == 0)
  {
    PUTCHAR32_BE (block0, pad_off, 0x80);

    if (pad_off < 112)
    {
      block0[30] = 0;
      block0[31] = total * 8;
    }
    else
    {
      block1[30] = 0;
      block1[31] = total * 8;
    }
  }
  else
  {
    PUTCHAR32_BE (block1, pad_off, 0x80);

    if (pad_off < 112)
    {
      block1[30] = 0;
      block1[31] = total * 8;
    }
    else
    {
      block2[30] = 0;
      block2[31] = total * 8;
    }
  }

  /**
   * loop
   */

  u32 digest[16];

  #ifdef _unroll
  #pragma unroll
  #endif
  for (u32 i = 0; i < 16; i++) digest[i] = tmps[gid].digest_buf[i];

  for (u32 i = 0; i < LOOP_CNT; i++)
  {
    #ifdef _unroll
    #pragma unroll
    #endif
    for (u32 k = 0; k < 16; k++) block0[k] = digest[k];

    u64 d[8] =
    {
      SHA512M_A, SHA512M_B, SHA512M_C, SHA512M_D,
      SHA512M_E, SHA512M_F, SHA512M_G, SHA512M_H
    };

    sha512_transform (block0 +  0, block0 +  4, block0 +  8, block0 + 12,
                      block0 + 16, block0 + 20, block0 + 24, block0 + 28, d);

    if (total >= 128)
    {
      sha512_transform (block1 +  0, block1 +  4, block1 +  8, block1 + 12,
                        block1 + 16, block1 + 20, block1 + 24, block1 + 28, d);
    }

    if (pad_off >= 112)
    {
      if (pad_block == 0)
      {
        sha512_transform (block1 +  0, block1 +  4, block1 +  8, block1 + 12,
                          block1 + 16, block1 + 20, block1 + 24, block1 + 28, d);
      }
      else
      {
        sha512_transform (block2 +  0, block2 +  4, block2 +  8, block2 + 12,
                          block2 + 16, block2 + 20, block2 + 24, block2 + 28, d);
      }
    }

    #ifdef _unroll
    #pragma unroll
    #endif
    for (u32 k = 0; k < 8; k++)
    {
      digest[2 * k + 0] = h32_from_64_S (d[k]);
      digest[2 * k + 1] = l32_from_64_S (d[k]);
    }
  }

  #ifdef _unroll
  #pragma unroll
  #endif
  for (u32 i = 0; i < 16; i++) tmps[gid].digest_buf[i] = digest[i];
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
