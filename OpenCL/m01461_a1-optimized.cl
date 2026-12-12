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

DECLSPEC void hmac_sha256_run (u32x *w0, u32x *w1, u32x *w2, u32x *w3, u32x *ipad, u32x *opad, u32x *digest)
{
  digest[0] = ipad[0];
  digest[1] = ipad[1];
  digest[2] = ipad[2];
  digest[3] = ipad[3];
  digest[4] = ipad[4];
  digest[5] = ipad[5];
  digest[6] = ipad[6];
  digest[7] = ipad[7];

  sha256_transform_vector (w0, w1, w2, w3, digest);

  w0[0] = digest[0];
  w0[1] = digest[1];
  w0[2] = digest[2];
  w0[3] = digest[3];
  w1[0] = digest[4];
  w1[1] = digest[5];
  w1[2] = digest[6];
  w1[3] = digest[7];
  w2[0] = 0x80000000;
  w2[1] = 0;
  w2[2] = 0;
  w2[3] = 0;
  w3[0] = 0;
  w3[1] = 0;
  w3[2] = 0;
  w3[3] = (64 + 32) * 8;

  digest[0] = opad[0];
  digest[1] = opad[1];
  digest[2] = opad[2];
  digest[3] = opad[3];
  digest[4] = opad[4];
  digest[5] = opad[5];
  digest[6] = opad[6];
  digest[7] = opad[7];

  sha256_transform_vector (w0, w1, w2, w3, digest);
}

KERNEL_FQ KERNEL_FA void m01461_m04 (KERN_ATTR_BASIC ())
{
  /**
   * modifier
   */

  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  /**
   * base
   */

  u32x base0[4];
  u32x base1[4];

  base0[0] = pws[gid].i[0];
  base0[1] = pws[gid].i[1];
  base0[2] = pws[gid].i[2];
  base0[3] = pws[gid].i[3];
  base1[0] = pws[gid].i[4];
  base1[1] = pws[gid].i[5];
  base1[2] = pws[gid].i[6];
  base1[3] = pws[gid].i[7];

  const u32x pw_l_len = pws[gid].pw_len;

  /**
   * salt
   */

  u32 salt_buf0[4];
  u32 salt_buf1[4];
  u32 salt_buf2[4];

  salt_buf0[0] = hc_swap32_S (salt_bufs[SALT_POS_HOST].salt_buf_pc[0]);
  salt_buf0[1] = hc_swap32_S (salt_bufs[SALT_POS_HOST].salt_buf_pc[1]);
  salt_buf0[2] = hc_swap32_S (salt_bufs[SALT_POS_HOST].salt_buf_pc[2]);
  salt_buf0[3] = hc_swap32_S (salt_bufs[SALT_POS_HOST].salt_buf_pc[3]);
  salt_buf1[0] = hc_swap32_S (salt_bufs[SALT_POS_HOST].salt_buf_pc[4]);
  salt_buf1[1] = hc_swap32_S (salt_bufs[SALT_POS_HOST].salt_buf_pc[5]);
  salt_buf1[2] = hc_swap32_S (salt_bufs[SALT_POS_HOST].salt_buf_pc[6]);
  salt_buf1[3] = hc_swap32_S (salt_bufs[SALT_POS_HOST].salt_buf_pc[7]);
  salt_buf2[0] = hc_swap32_S (salt_bufs[SALT_POS_HOST].salt_buf_pc[8]);
  salt_buf2[1] = hc_swap32_S (salt_bufs[SALT_POS_HOST].salt_buf_pc[9]);
  salt_buf2[2] = 0;
  salt_buf2[3] = 0;

  /**
   * pads
   */

  u32x ipad[8];
  u32x opad[8];

  ipad[0] = 0xa950e7e0;
  ipad[1] = 0x0f0c9d8f;
  ipad[2] = 0x12e582d4;
  ipad[3] = 0x06a70285;
  ipad[4] = 0x4c7f54a8;
  ipad[5] = 0x83e5c334;
  ipad[6] = 0x5b2fd063;
  ipad[7] = 0xe2c930d3;

  opad[0] = 0xebbaa0ea;
  opad[1] = 0x878963fa;
  opad[2] = 0x44fdf678;
  opad[3] = 0xf6577504;
  opad[4] = 0x4cf5bf64;
  opad[5] = 0x82dc921d;
  opad[6] = 0x18415fb3;
  opad[7] = 0xbc703b91;

  /**
   * loop
   */

  for (u32 il_pos = 0; il_pos < IL_CNT; il_pos += VECT_SIZE)
  {
    const u32x pw_r_len = pwlenx_create_combt (combs_buf, il_pos);

    u32x wordl0[4] = { base0[0], base0[1], base0[2], base0[3] };
    u32x wordl1[4] = { base1[0], base1[1], base1[2], base1[3] };
    u32x wordl2[4] = { 0, 0, 0, 0 };
    u32x wordl3[4] = { 0, 0, 0, 0 };

    u32x wordr0[4];
    u32x wordr1[4];
    u32x wordr2[4] = { 0, 0, 0, 0 };
    u32x wordr3[4] = { 0, 0, 0, 0 };

    wordr0[0] = ix_create_combt (combs_buf, il_pos, 0);
    wordr0[1] = ix_create_combt (combs_buf, il_pos, 1);
    wordr0[2] = ix_create_combt (combs_buf, il_pos, 2);
    wordr0[3] = ix_create_combt (combs_buf, il_pos, 3);
    wordr1[0] = ix_create_combt (combs_buf, il_pos, 4);
    wordr1[1] = ix_create_combt (combs_buf, il_pos, 5);
    wordr1[2] = ix_create_combt (combs_buf, il_pos, 6);
    wordr1[3] = ix_create_combt (combs_buf, il_pos, 7);

    if (COMBS_MODE == COMBINATOR_MODE_BASE_LEFT)
    {
      switch_buffer_by_offset_le_VV (wordr0, wordr1, wordr2, wordr3, pw_l_len);
    }
    else
    {
      switch_buffer_by_offset_le_VV (wordl0, wordl1, wordl2, wordl3, pw_r_len);
    }

    u32x w0[4];
    u32x w1[4];

    #define M01461_OR4(dst, l, r) \
      dst[0] = l[0] | r[0]; \
      dst[1] = l[1] | r[1]; \
      dst[2] = l[2] | r[2]; \
      dst[3] = l[3] | r[3];

    M01461_OR4 (w0, wordl0, wordr0)
    M01461_OR4 (w1, wordl1, wordr1)

    #undef M01461_OR4

    const u32x out_len = pw_l_len + pw_r_len;

    append_0x80_2x4_VV (w0, w1, out_len);

    u32x w0_t[4];
    u32x w1_t[4];
    u32x w2_t[4];
    u32x w3_t[4];

    w0_t[0] = salt_buf0[0];
    w0_t[1] = salt_buf0[1];
    w0_t[2] = salt_buf0[2];
    w0_t[3] = salt_buf0[3];
    w1_t[0] = salt_buf1[0];
    w1_t[1] = salt_buf1[1];
    w1_t[2] = salt_buf1[2];
    w1_t[3] = salt_buf1[3];
    w2_t[0] = salt_buf2[0];
    w2_t[1] = salt_buf2[1];
    w2_t[2] = hc_swap32 (w0[0]);
    w2_t[3] = hc_swap32 (w0[1]);
    w3_t[0] = hc_swap32 (w0[2]);
    w3_t[1] = hc_swap32 (w0[3]);
    w3_t[2] = 0;
    w3_t[3] = (104 + out_len) * 8;

    u32x digest[8];

    hmac_sha256_run (w0_t, w1_t, w2_t, w3_t, ipad, opad, digest);

    COMPARE_M_SIMD (digest[3], digest[7], digest[2], digest[6]);
  }
}

KERNEL_FQ KERNEL_FA void m01461_m08 (KERN_ATTR_BASIC ())
{
}

KERNEL_FQ KERNEL_FA void m01461_m16 (KERN_ATTR_BASIC ())
{
}

KERNEL_FQ KERNEL_FA void m01461_s04 (KERN_ATTR_BASIC ())
{
  /**
   * modifier
   */

  const u64 gid = get_global_id (0);

  if (gid >= GID_CNT) return;

  /**
   * base
   */

  u32x base0[4];
  u32x base1[4];

  base0[0] = pws[gid].i[0];
  base0[1] = pws[gid].i[1];
  base0[2] = pws[gid].i[2];
  base0[3] = pws[gid].i[3];
  base1[0] = pws[gid].i[4];
  base1[1] = pws[gid].i[5];
  base1[2] = pws[gid].i[6];
  base1[3] = pws[gid].i[7];

  const u32x pw_l_len = pws[gid].pw_len;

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

  u32 salt_buf0[4];
  u32 salt_buf1[4];
  u32 salt_buf2[4];

  salt_buf0[0] = hc_swap32_S (salt_bufs[SALT_POS_HOST].salt_buf_pc[0]);
  salt_buf0[1] = hc_swap32_S (salt_bufs[SALT_POS_HOST].salt_buf_pc[1]);
  salt_buf0[2] = hc_swap32_S (salt_bufs[SALT_POS_HOST].salt_buf_pc[2]);
  salt_buf0[3] = hc_swap32_S (salt_bufs[SALT_POS_HOST].salt_buf_pc[3]);
  salt_buf1[0] = hc_swap32_S (salt_bufs[SALT_POS_HOST].salt_buf_pc[4]);
  salt_buf1[1] = hc_swap32_S (salt_bufs[SALT_POS_HOST].salt_buf_pc[5]);
  salt_buf1[2] = hc_swap32_S (salt_bufs[SALT_POS_HOST].salt_buf_pc[6]);
  salt_buf1[3] = hc_swap32_S (salt_bufs[SALT_POS_HOST].salt_buf_pc[7]);
  salt_buf2[0] = hc_swap32_S (salt_bufs[SALT_POS_HOST].salt_buf_pc[8]);
  salt_buf2[1] = hc_swap32_S (salt_bufs[SALT_POS_HOST].salt_buf_pc[9]);
  salt_buf2[2] = 0;
  salt_buf2[3] = 0;

  /**
   * pads
   */

  u32x ipad[8];
  u32x opad[8];

  ipad[0] = 0xa950e7e0;
  ipad[1] = 0x0f0c9d8f;
  ipad[2] = 0x12e582d4;
  ipad[3] = 0x06a70285;
  ipad[4] = 0x4c7f54a8;
  ipad[5] = 0x83e5c334;
  ipad[6] = 0x5b2fd063;
  ipad[7] = 0xe2c930d3;

  opad[0] = 0xebbaa0ea;
  opad[1] = 0x878963fa;
  opad[2] = 0x44fdf678;
  opad[3] = 0xf6577504;
  opad[4] = 0x4cf5bf64;
  opad[5] = 0x82dc921d;
  opad[6] = 0x18415fb3;
  opad[7] = 0xbc703b91;

  /**
   * loop
   */

  for (u32 il_pos = 0; il_pos < IL_CNT; il_pos += VECT_SIZE)
  {
    const u32x pw_r_len = pwlenx_create_combt (combs_buf, il_pos);

    u32x wordl0[4] = { base0[0], base0[1], base0[2], base0[3] };
    u32x wordl1[4] = { base1[0], base1[1], base1[2], base1[3] };
    u32x wordl2[4] = { 0, 0, 0, 0 };
    u32x wordl3[4] = { 0, 0, 0, 0 };

    u32x wordr0[4];
    u32x wordr1[4];
    u32x wordr2[4] = { 0, 0, 0, 0 };
    u32x wordr3[4] = { 0, 0, 0, 0 };

    wordr0[0] = ix_create_combt (combs_buf, il_pos, 0);
    wordr0[1] = ix_create_combt (combs_buf, il_pos, 1);
    wordr0[2] = ix_create_combt (combs_buf, il_pos, 2);
    wordr0[3] = ix_create_combt (combs_buf, il_pos, 3);
    wordr1[0] = ix_create_combt (combs_buf, il_pos, 4);
    wordr1[1] = ix_create_combt (combs_buf, il_pos, 5);
    wordr1[2] = ix_create_combt (combs_buf, il_pos, 6);
    wordr1[3] = ix_create_combt (combs_buf, il_pos, 7);

    if (COMBS_MODE == COMBINATOR_MODE_BASE_LEFT)
    {
      switch_buffer_by_offset_le_VV (wordr0, wordr1, wordr2, wordr3, pw_l_len);
    }
    else
    {
      switch_buffer_by_offset_le_VV (wordl0, wordl1, wordl2, wordl3, pw_r_len);
    }

    u32x w0[4];
    u32x w1[4];

    #define M01461_OR4(dst, l, r) \
      dst[0] = l[0] | r[0]; \
      dst[1] = l[1] | r[1]; \
      dst[2] = l[2] | r[2]; \
      dst[3] = l[3] | r[3];

    M01461_OR4 (w0, wordl0, wordr0)
    M01461_OR4 (w1, wordl1, wordr1)

    #undef M01461_OR4

    const u32x out_len = pw_l_len + pw_r_len;

    append_0x80_2x4_VV (w0, w1, out_len);

    u32x w0_t[4];
    u32x w1_t[4];
    u32x w2_t[4];
    u32x w3_t[4];

    w0_t[0] = salt_buf0[0];
    w0_t[1] = salt_buf0[1];
    w0_t[2] = salt_buf0[2];
    w0_t[3] = salt_buf0[3];
    w1_t[0] = salt_buf1[0];
    w1_t[1] = salt_buf1[1];
    w1_t[2] = salt_buf1[2];
    w1_t[3] = salt_buf1[3];
    w2_t[0] = salt_buf2[0];
    w2_t[1] = salt_buf2[1];
    w2_t[2] = hc_swap32 (w0[0]);
    w2_t[3] = hc_swap32 (w0[1]);
    w3_t[0] = hc_swap32 (w0[2]);
    w3_t[1] = hc_swap32 (w0[3]);
    w3_t[2] = 0;
    w3_t[3] = (104 + out_len) * 8;

    u32x digest[8];

    hmac_sha256_run (w0_t, w1_t, w2_t, w3_t, ipad, opad, digest);

    COMPARE_S_SIMD (digest[3], digest[7], digest[2], digest[6]);
  }
}

KERNEL_FQ KERNEL_FA void m01461_s08 (KERN_ATTR_BASIC ())
{
}

KERNEL_FQ KERNEL_FA void m01461_s16 (KERN_ATTR_BASIC ())
{
}
