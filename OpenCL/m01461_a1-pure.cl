/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

#ifdef KERNEL_STATIC
#include M2S(INCLUDE_PATH/inc_vendor.h)
#include M2S(INCLUDE_PATH/inc_types.h)
#include M2S(INCLUDE_PATH/inc_platform.cl)
#include M2S(INCLUDE_PATH/inc_common.cl)
#include M2S(INCLUDE_PATH/inc_simd.cl)
#include M2S(INCLUDE_PATH/inc_hash_sha256.cl)
#endif

DECLSPEC void m01461_sha256_init_ipad (PRIVATE_AS sha256_ctx_t *ctx)
{
  sha256_init (ctx);

  //precomputed ipad because wattpad devs aren't sharpest tool in the shed

  ctx->h[0] = 0xa950e7e0;
  ctx->h[1] = 0x0f0c9d8f;
  ctx->h[2] = 0x12e582d4;
  ctx->h[3] = 0x06a70285;
  ctx->h[4] = 0x4c7f54a8;
  ctx->h[5] = 0x83e5c334;
  ctx->h[6] = 0x5b2fd063;
  ctx->h[7] = 0xe2c930d3;

  ctx->len = 64;
}

DECLSPEC void m01461_sha256_init_opad (PRIVATE_AS sha256_ctx_t *ctx)
{
  sha256_init (ctx);

  //precomputed opad because wattpad devs aren't sharpest tool in the shed

  ctx->h[0] = 0xebbaa0ea;
  ctx->h[1] = 0x878963fa;
  ctx->h[2] = 0x44fdf678;
  ctx->h[3] = 0xf6577504;
  ctx->h[4] = 0x4cf5bf64;
  ctx->h[5] = 0x82dc921d;
  ctx->h[6] = 0x18415fb3;
  ctx->h[7] = 0xbc703b91;

  ctx->len = 64;
}

DECLSPEC void m01461_hmac_sha256 (PRIVATE_AS const u32 *salt, PRIVATE_AS const u32 *pw, const int pw_len, PRIVATE_AS u32 *digest)
{
  sha256_ctx_t ctx;

  m01461_sha256_init_ipad (&ctx);

  sha256_update_swap (&ctx, salt, 40);
  sha256_update_swap (&ctx, pw, pw_len);
  sha256_final (&ctx);

  u32 w0[4];
  u32 w1[4];
  u32 w2[4];
  u32 w3[4];

  w0[0] = ctx.h[0];
  w0[1] = ctx.h[1];
  w0[2] = ctx.h[2];
  w0[3] = ctx.h[3];
  w1[0] = ctx.h[4];
  w1[1] = ctx.h[5];
  w1[2] = ctx.h[6];
  w1[3] = ctx.h[7];
  w2[0] = 0;
  w2[1] = 0;
  w2[2] = 0;
  w2[3] = 0;
  w3[0] = 0;
  w3[1] = 0;
  w3[2] = 0;
  w3[3] = 0;

  m01461_sha256_init_opad (&ctx);

  sha256_update_64 (&ctx, w0, w1, w2, w3, 32);
  sha256_final (&ctx);

  digest[0] = ctx.h[0];
  digest[1] = ctx.h[1];
  digest[2] = ctx.h[2];
  digest[3] = ctx.h[3];
  digest[4] = ctx.h[4];
  digest[5] = ctx.h[5];
  digest[6] = ctx.h[6];
  digest[7] = ctx.h[7];
}

DECLSPEC void m01461_concat_le (PRIVATE_AS u32 *dst, PRIVATE_AS const u32 *left, PRIVATE_AS const u32 *right, const int left_len, const int right_len)
{
  for (u32 i = 0; i < 64; i++) dst[i] = left[i];

  const u32 word_off = left_len >> 2;
  const u32 shift    = (left_len & 3) * 8;

  if (word_off >= 64) return;

  if (shift == 0)
  {
    for (u32 i = 0; i < 64 - word_off; i++)
    {
      dst[word_off + i] |= right[i];
    }
  }
  else
  {
    for (u32 i = 0; i < 63 - word_off; i++)
    {
      dst[word_off + i + 0] |= right[i] << shift;
      dst[word_off + i + 1] |= right[i] >> (32 - shift);
    }
  }
}

DECLSPEC u32x m01461_digest_vector (PRIVATE_AS const u32 *digests, const int idx)
{
  u32x v;

  #if VECT_SIZE == 1
  v = digests[idx];
  #elif VECT_SIZE == 2
  v.s0 = digests[0 * 8 + idx];
  v.s1 = digests[1 * 8 + idx];
  #elif VECT_SIZE == 4
  v.s0 = digests[0 * 8 + idx];
  v.s1 = digests[1 * 8 + idx];
  v.s2 = digests[2 * 8 + idx];
  v.s3 = digests[3 * 8 + idx];
  #elif VECT_SIZE == 8
  v.s0 = digests[0 * 8 + idx];
  v.s1 = digests[1 * 8 + idx];
  v.s2 = digests[2 * 8 + idx];
  v.s3 = digests[3 * 8 + idx];
  v.s4 = digests[4 * 8 + idx];
  v.s5 = digests[5 * 8 + idx];
  v.s6 = digests[6 * 8 + idx];
  v.s7 = digests[7 * 8 + idx];
  #elif VECT_SIZE == 16
  v.s0  = digests[ 0 * 8 + idx];
  v.s1  = digests[ 1 * 8 + idx];
  v.s2  = digests[ 2 * 8 + idx];
  v.s3  = digests[ 3 * 8 + idx];
  v.s4  = digests[ 4 * 8 + idx];
  v.s5  = digests[ 5 * 8 + idx];
  v.s6  = digests[ 6 * 8 + idx];
  v.s7  = digests[ 7 * 8 + idx];
  v.s8  = digests[ 8 * 8 + idx];
  v.s9  = digests[ 9 * 8 + idx];
  v.sa  = digests[10 * 8 + idx];
  v.sb  = digests[11 * 8 + idx];
  v.sc  = digests[12 * 8 + idx];
  v.sd  = digests[13 * 8 + idx];
  v.se  = digests[14 * 8 + idx];
  v.sf  = digests[15 * 8 + idx];
  #endif

  return v;
}

KERNEL_FQ KERNEL_FA void m01461_mxx (KERN_ATTR_BASIC ())
{
  /**
   * modifier
   */

  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  /**
   * base
   */

  u32 left[64];

  for (u32 i = 0; i < 64; i++) left[i] = pws[gid].i[i];

  const int left_len = pws[gid].pw_len;

  /**
   * salt
   */

  u32 salt[16] = { 0 };

  salt[0] = salt_bufs[SALT_POS_HOST].salt_buf_pc[0];
  salt[1] = salt_bufs[SALT_POS_HOST].salt_buf_pc[1];
  salt[2] = salt_bufs[SALT_POS_HOST].salt_buf_pc[2];
  salt[3] = salt_bufs[SALT_POS_HOST].salt_buf_pc[3];
  salt[4] = salt_bufs[SALT_POS_HOST].salt_buf_pc[4];
  salt[5] = salt_bufs[SALT_POS_HOST].salt_buf_pc[5];
  salt[6] = salt_bufs[SALT_POS_HOST].salt_buf_pc[6];
  salt[7] = salt_bufs[SALT_POS_HOST].salt_buf_pc[7];
  salt[8] = salt_bufs[SALT_POS_HOST].salt_buf_pc[8];
  salt[9] = salt_bufs[SALT_POS_HOST].salt_buf_pc[9];

  /**
   * loop
   */

  for (u32 il_pos = 0; il_pos < IL_CNT; il_pos += VECT_SIZE)
  {
    u32 digests[VECT_SIZE * 8];

    for (u32 lane = 0; lane < VECT_SIZE; lane++)
    {
      const pw_t right = combs_buf[il_pos + lane];

      u32 pw[64];

      if (COMBS_MODE == COMBINATOR_MODE_BASE_LEFT)
      {
        m01461_concat_le (pw, left, right.i, left_len, right.pw_len);
      }
      else
      {
        m01461_concat_le (pw, right.i, left, right.pw_len, left_len);
      }

      m01461_hmac_sha256 (salt, pw, left_len + right.pw_len, digests + (lane * 8));
    }

    const u32x d3 = m01461_digest_vector (digests, 3);
    const u32x d7 = m01461_digest_vector (digests, 7);
    const u32x d2 = m01461_digest_vector (digests, 2);
    const u32x d6 = m01461_digest_vector (digests, 6);

    COMPARE_M_SIMD (d3, d7, d2, d6);
  }
}

KERNEL_FQ KERNEL_FA void m01461_sxx (KERN_ATTR_BASIC ())
{
  /**
   * modifier
   */

  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  /**
   * base
   */

  u32 left[64];

  for (u32 i = 0; i < 64; i++) left[i] = pws[gid].i[i];

  const int left_len = pws[gid].pw_len;

  /**
   * digest
   */

  const u32 search[4] =
  {
    digests_buf[DIGESTS_OFFSET_HOST].digest_buf[DGST_R0],
    digests_buf[DIGESTS_OFFSET_HOST].digest_buf[DGST_R1],
    digests_buf[DIGESTS_OFFSET_HOST].digest_buf[DGST_R2],
    digests_buf[DIGESTS_OFFSET_HOST].digest_buf[DGST_R3]
  };

  /**
   * salt
   */

  u32 salt[16] = { 0 };

  salt[0] = salt_bufs[SALT_POS_HOST].salt_buf_pc[0];
  salt[1] = salt_bufs[SALT_POS_HOST].salt_buf_pc[1];
  salt[2] = salt_bufs[SALT_POS_HOST].salt_buf_pc[2];
  salt[3] = salt_bufs[SALT_POS_HOST].salt_buf_pc[3];
  salt[4] = salt_bufs[SALT_POS_HOST].salt_buf_pc[4];
  salt[5] = salt_bufs[SALT_POS_HOST].salt_buf_pc[5];
  salt[6] = salt_bufs[SALT_POS_HOST].salt_buf_pc[6];
  salt[7] = salt_bufs[SALT_POS_HOST].salt_buf_pc[7];
  salt[8] = salt_bufs[SALT_POS_HOST].salt_buf_pc[8];
  salt[9] = salt_bufs[SALT_POS_HOST].salt_buf_pc[9];

  /**
   * loop
   */

  for (u32 il_pos = 0; il_pos < IL_CNT; il_pos += VECT_SIZE)
  {
    u32 digests[VECT_SIZE * 8];

    for (u32 lane = 0; lane < VECT_SIZE; lane++)
    {
      const pw_t right = combs_buf[il_pos + lane];

      u32 pw[64];

      if (COMBS_MODE == COMBINATOR_MODE_BASE_LEFT)
      {
        m01461_concat_le (pw, left, right.i, left_len, right.pw_len);
      }
      else
      {
        m01461_concat_le (pw, right.i, left, right.pw_len, left_len);
      }

      m01461_hmac_sha256 (salt, pw, left_len + right.pw_len, digests + (lane * 8));
    }

    const u32x d3 = m01461_digest_vector (digests, 3);
    const u32x d7 = m01461_digest_vector (digests, 7);
    const u32x d2 = m01461_digest_vector (digests, 2);
    const u32x d6 = m01461_digest_vector (digests, 6);

    COMPARE_S_SIMD (d3, d7, d2, d6);
  }
}
