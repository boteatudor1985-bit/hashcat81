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
#include M2S(INCLUDE_PATH/inc_simd.cl)
#include M2S(INCLUDE_PATH/inc_hash_sha256.cl)
#endif

DECLSPEC void m01461_init_ipad_vector (PRIVATE_AS sha256_ctx_vector_t *ctx)
{
  sha256_init_vector (ctx);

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

DECLSPEC void m01461_init_opad_vector (PRIVATE_AS sha256_ctx_vector_t *ctx)
{
  sha256_init_vector (ctx);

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

DECLSPEC void m01461_hmac_sha256_vector (PRIVATE_AS const u32 *salt, PRIVATE_AS const u32x *pw, const int pw_len, PRIVATE_AS u32x *digest)
{
  u32x saltx[16];

  for (u32 i = 0; i < 16; i++) saltx[i] = salt[i];

  sha256_ctx_vector_t ctx;

  m01461_init_ipad_vector (&ctx);

  sha256_update_vector_swap (&ctx, saltx, 40);

  // -a 3 with OPTS_TYPE_PT_GENERATE_BE stores the password words in big endian order

  sha256_update_vector (&ctx, pw, pw_len);
  sha256_final_vector (&ctx);

  u32x w0[4];
  u32x w1[4];
  u32x w2[4];
  u32x w3[4];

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

  m01461_init_opad_vector (&ctx);

  sha256_update_vector_64 (&ctx, w0, w1, w2, w3, 32);
  sha256_final_vector (&ctx);

  for (u32 i = 0; i < 8; i++) digest[i] = ctx.h[i];
}

KERNEL_FQ KERNEL_FA void m01461_mxx (KERN_ATTR_VECTOR ())
{
  /**
   * modifier
   */

  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  /**
   * base
   */

  const u32 pw_len = pws[gid].pw_len;

  u32x w[64] = { 0 };

  for (u32 idx = 0; idx < 64; idx++)
  {
    w[idx] = pws[gid].i[idx];
  }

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

  const u32x w0l = w[0];

  for (u32 il_pos = 0; il_pos < IL_CNT; il_pos += VECT_SIZE)
  {
    w[0] = w0l | words_buf_r[il_pos / VECT_SIZE];

    u32x digest[8];

    m01461_hmac_sha256_vector (salt, w, pw_len, digest);

    COMPARE_M_SIMD (digest[3], digest[7], digest[2], digest[6]);
  }
}

KERNEL_FQ KERNEL_FA void m01461_sxx (KERN_ATTR_VECTOR ())
{
  /**
   * modifier
   */

  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  /**
   * base
   */

  const u32 pw_len = pws[gid].pw_len;

  u32x w[64] = { 0 };

  for (u32 idx = 0; idx < 64; idx++)
  {
    w[idx] = pws[gid].i[idx];
  }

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

  const u32x w0l = w[0];

  for (u32 il_pos = 0; il_pos < IL_CNT; il_pos += VECT_SIZE)
  {
    w[0] = w0l | words_buf_r[il_pos / VECT_SIZE];

    u32x digest[8];

    m01461_hmac_sha256_vector (salt, w, pw_len, digest);

    COMPARE_S_SIMD (digest[3], digest[7], digest[2], digest[6]);
  }
}
