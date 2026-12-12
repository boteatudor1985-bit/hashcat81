/**
 * Author......: See docs/credits.txt
 * License.....: MIT
 */

#include <inttypes.h>
#include "common.h"
#include "types.h"
#include "modules.h"
#include "bitops.h"
#include "convert.h"
#include "shared.h"
#include "parser.h"
#include "memory.h"
#include "emu_inc_hash_sha256.h"

static const u32   ATTACK_EXEC    = ATTACK_EXEC_OUTSIDE_KERNEL;
static const u32   DGST_POS0      = 0;
static const u32   DGST_POS1      = 1;
static const u32   DGST_POS2      = 2;
static const u32   DGST_POS3      = 3;
static const u32   DGST_SIZE      = DGST_SIZE_4_16;
static const u32   HASH_CATEGORY  = HASH_CATEGORY_GENERIC_KDF;
static const char *HASH_NAME      = "Tarsnap scrypt";
static const u64   KERN_TYPE      = 90001;
static const u32   OPTI_TYPE      = OPTI_TYPE_ZERO_BYTE;
static const u64   OPTS_TYPE      = OPTS_TYPE_PT_GENERATE_LE
                                  | OPTS_TYPE_MP_MULTI_DISABLE
                                  | OPTS_TYPE_THREAD_MULTI_DISABLE
                                  | OPTS_TYPE_NATIVE_THREADS;
static const u64   KERN_BITS      = KERN_BIT_LOOP_PREPARE;
static const u32   SALT_TYPE      = SALT_TYPE_EMBEDDED;
static const char *ST_PASS        = "hashcat";
static const char *ST_HASH        = "c2NyeXB0AAoAAAAIAAAAAQABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f2kbOtdVzi2/IZeE31Wq1iRaMvsrQ3rrv19gyHeHkIdUA4OdeDtY5cW9OrOf9uJNY";

#include "hooks_common.c"

static u64 module_kern_bits (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const user_options_t *user_options, MAYBE_UNUSED const user_options_extra_t *user_options_extra) { return KERN_BITS; }

static const u32 SCRYPT_THREADS = 32;

#include "scrypt_common.c"

static int module_hash_decode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED void *digest_buf, MAYBE_UNUSED salt_t *salt, MAYBE_UNUSED void *esalt_buf, MAYBE_UNUSED void *hook_salt_buf, MAYBE_UNUSED hashinfo_t *hash_info, const char *line_buf, MAYBE_UNUSED const int line_len)
{
  u8 raw[128] = { 0 };

  const int raw_len = base64_decode (base64_to_int, (const u8 *) line_buf, line_len, raw);

  if (raw_len != 96) return (PARSER_HASH_LENGTH);

  if (memcmp (raw, "scrypt", 6) != 0) return (PARSER_HASH_VALUE);

  if (raw[6] != 0) return (PARSER_HASH_VALUE);

  const u32 logN = raw[7];

  if (logN < 1 || logN > 30) return (PARSER_SALT_VALUE);

  salt->scrypt_N = 1U << logN;
  salt->scrypt_r = (raw[ 8] << 24) | (raw[ 9] << 16) | (raw[10] << 8) | raw[11];
  salt->scrypt_p = (raw[12] << 24) | (raw[13] << 16) | (raw[14] << 8) | raw[15];

  if (salt->scrypt_r == 0 || salt->scrypt_p == 0) return (PARSER_SALT_VALUE);

  salt->salt_iter    = salt->scrypt_N;
  salt->salt_repeats = salt->scrypt_p - 1;

  u32 head[12] = { 0 };

  for (u32 i = 0; i < 12; i++)
  {
    u32 w = 0;

    memcpy (&w, raw + (i * 4), 4);

    head[i] = byte_swap_32 (w);
  }

  sha256_ctx_t ctx;

  sha256_init (&ctx);
  sha256_update (&ctx, head, 48);
  sha256_final (&ctx);

  u32 chk[4] = { 0 };

  for (u32 i = 0; i < 4; i++)
  {
    u32 w = 0;

    memcpy (&w, raw + 48 + (i * 4), 4);

    chk[i] = byte_swap_32 (w);
  }

  if (memcmp (chk, ctx.h, 16) != 0) return (PARSER_HASH_VALUE);

  memcpy (salt->salt_buf, raw + 16, 32);

  salt->salt_len = 32;

  for (u32 i = 0; i < 16; i++)
  {
    u32 w = 0;

    memcpy (&w, raw + (i * 4), 4);

    salt->salt_buf[8 + i] = byte_swap_32 (w);
  }

  memcpy (digest_buf, raw + 64, 32);

  salt->salt_len_pc = 32;

  return (PARSER_OK);
}

static int module_hash_encode (MAYBE_UNUSED const hashconfig_t *hashconfig, MAYBE_UNUSED const void *digest_buf, MAYBE_UNUSED const salt_t *salt, MAYBE_UNUSED const void *esalt_buf, MAYBE_UNUSED const void *hook_salt_buf, MAYBE_UNUSED const hashinfo_t *hash_info, char *line_buf, MAYBE_UNUSED const int line_size)
{
  u8 raw[128] = { 0 };

  for (u32 i = 0; i < 16; i++)
  {
    const u32 w = byte_swap_32 (salt->salt_buf[8 + i]);

    memcpy (raw + (i * 4), &w, 4);
  }

  memcpy (raw + 64, digest_buf, 32);

  const int line_len = base64_encode (int_to_base64, raw, 96, (u8 *) line_buf);

  line_buf[line_len] = 0;

  return line_len;
}

void module_init (module_ctx_t *module_ctx)
{
  module_init_common (module_ctx);

  module_ctx->module_benchmark_cost           = scrypt_module_benchmark_cost;
  module_ctx->module_extra_buffer_size        = scrypt_module_extra_buffer_size;
  module_ctx->module_extra_tmp_size           = scrypt_module_extra_tmp_size;
  module_ctx->module_extra_tuningdb_block     = scrypt_module_extra_tuningdb_block;
  module_ctx->module_hash_decode              = module_hash_decode;
  module_ctx->module_hash_encode              = module_hash_encode;
  module_ctx->module_jit_build_options        = scrypt_module_jit_build_options;
  module_ctx->module_kernel_accel_max         = scrypt_module_kernel_accel_max;
  module_ctx->module_kernel_loops_max         = scrypt_module_kernel_loops_max;
  module_ctx->module_kernel_loops_min         = scrypt_module_kernel_loops_min;
  module_ctx->module_kernel_threads_max       = scrypt_module_kernel_threads_max;
  module_ctx->module_kern_bits                = module_kern_bits;
  module_ctx->module_register_options         = scrypt_module_register_options;
  module_ctx->module_tmp_size                 = scrypt_module_tmp_size;
  module_ctx->module_tune_variants            = scrypt_module_tune_variants;
}
