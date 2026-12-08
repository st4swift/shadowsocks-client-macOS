#include "blake3.h"
#include <string.h>

enum blake3_flags {
    CHUNK_START         = 1 << 0,
    CHUNK_END           = 1 << 1,
    PARENT              = 1 << 2,
    ROOT                = 1 << 3,
    KEYED_HASH          = 1 << 4,
    DERIVE_KEY_CONTEXT  = 1 << 5,
    DERIVE_KEY_MATERIAL = 1 << 6,
};

static const uint32_t IV[8] = {
    0x6A09E667UL, 0xBB67AE85UL, 0x3C6EF372UL, 0xA54FF53AUL,
    0x510E527FUL, 0x9B05688CUL, 0x1F83D9ABUL, 0x5BE0CD19UL,
};

static const uint8_t MSG_SCHEDULE[7][16] = {
    {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
    {2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8},
    {3, 4, 10, 12, 13, 2, 7, 14, 6, 5, 9, 0, 11, 15, 8, 1},
    {10, 7, 12, 9, 14, 3, 13, 15, 4, 0, 11, 2, 5, 8, 1, 6},
    {12, 13, 9, 11, 15, 10, 14, 8, 7, 2, 5, 3, 0, 1, 6, 4},
    {9, 14, 11, 5, 8, 12, 15, 1, 13, 3, 0, 10, 2, 6, 4, 7},
    {11, 15, 5, 0, 1, 9, 8, 6, 14, 10, 2, 12, 3, 4, 7, 13},
};

static inline uint32_t rotr32(uint32_t w, uint32_t c) {
    return (w >> c) | (w << (32 - c));
}

static inline uint32_t load32(const void *src) {
    const uint8_t *p = (const uint8_t *)src;
    return ((uint32_t)p[0] << 0) | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline void load_key_words(const uint8_t key[BLAKE3_KEY_LEN], uint32_t key_words[8]) {
    for (size_t i = 0; i < 8; i++) {
        key_words[i] = load32(&key[i * 4]);
    }
}

static inline void store32(void *dst, uint32_t w) {
    uint8_t *p = (uint8_t *)dst;
    p[0] = (uint8_t)(w >> 0);
    p[1] = (uint8_t)(w >> 8);
    p[2] = (uint8_t)(w >> 16);
    p[3] = (uint8_t)(w >> 24);
}

static inline void store_cv_words(uint8_t bytes_out[32], const uint32_t cv_words[8]) {
    for (size_t i = 0; i < 8; i++) {
        store32(&bytes_out[i * 4], cv_words[i]);
    }
}

static inline void g_fn(uint32_t *state, size_t a, size_t b, size_t c, size_t d, uint32_t x, uint32_t y) {
    state[a] = state[a] + state[b] + x;
    state[d] = rotr32(state[d] ^ state[a], 16);
    state[c] = state[c] + state[d];
    state[b] = rotr32(state[b] ^ state[c], 12);
    state[a] = state[a] + state[b] + y;
    state[d] = rotr32(state[d] ^ state[a], 8);
    state[c] = state[c] + state[d];
    state[b] = rotr32(state[b] ^ state[c], 7);
}

static inline void round_fn(uint32_t state[16], const uint32_t *msg, size_t round) {
    const uint8_t *schedule = MSG_SCHEDULE[round];
    g_fn(state, 0, 4, 8, 12, msg[schedule[0]], msg[schedule[1]]);
    g_fn(state, 1, 5, 9, 13, msg[schedule[2]], msg[schedule[3]]);
    g_fn(state, 2, 6, 10, 14, msg[schedule[4]], msg[schedule[5]]);
    g_fn(state, 3, 7, 11, 15, msg[schedule[6]], msg[schedule[7]]);

    g_fn(state, 0, 5, 10, 15, msg[schedule[8]], msg[schedule[9]]);
    g_fn(state, 1, 6, 11, 12, msg[schedule[10]], msg[schedule[11]]);
    g_fn(state, 2, 7, 8, 13, msg[schedule[12]], msg[schedule[13]]);
    g_fn(state, 3, 4, 9, 14, msg[schedule[14]], msg[schedule[15]]);
}

static void compress_pre(uint32_t state[16],
                         const uint32_t cv[8],
                         const uint8_t block[BLAKE3_BLOCK_LEN],
                         uint8_t block_len,
                         uint64_t counter,
                         uint8_t flags) {
    uint32_t block_words[16];
    for (size_t i = 0; i < 16; i++) {
        block_words[i] = load32(&block[i * 4]);
    }

    memcpy(state, cv, 8 * sizeof(uint32_t));
    state[8] = IV[0];
    state[9] = IV[1];
    state[10] = IV[2];
    state[11] = IV[3];
    state[12] = (uint32_t)counter;
    state[13] = (uint32_t)(counter >> 32);
    state[14] = (uint32_t)block_len;
    state[15] = (uint32_t)flags;

    for (size_t r = 0; r < 7; r++) {
        round_fn(state, block_words, r);
    }
}

static void blake3_compress_in_place(uint32_t cv[8],
                                     const uint8_t block[BLAKE3_BLOCK_LEN],
                                     uint8_t block_len,
                                     uint64_t counter,
                                     uint8_t flags) {
    uint32_t state[16];
    compress_pre(state, cv, block, block_len, counter, flags);
    for (size_t i = 0; i < 8; i++) {
        cv[i] = state[i] ^ state[i + 8];
    }
}

static void blake3_compress_xof(const uint32_t cv[8],
                                const uint8_t block[BLAKE3_BLOCK_LEN],
                                uint8_t block_len,
                                uint64_t counter,
                                uint8_t flags,
                                uint8_t out[64]) {
    uint32_t state[16];
    compress_pre(state, cv, block, block_len, counter, flags);
    for (size_t i = 0; i < 8; i++) {
        store32(&out[i * 4], state[i] ^ state[i + 8]);
        store32(&out[(i + 8) * 4], state[i + 8] ^ cv[i]);
    }
}

static void chunk_state_init(blake3_chunk_state *self, const uint32_t key[8], uint8_t flags) {
    memcpy(self->cv, key, 8 * sizeof(uint32_t));
    self->chunk_counter = 0;
    memset(self->buf, 0, BLAKE3_BLOCK_LEN);
    self->buf_len = 0;
    self->blocks_compressed = 0;
    self->flags = flags;
}

static void chunk_state_reset(blake3_chunk_state *self, const uint32_t key[8], uint64_t chunk_counter) {
    memcpy(self->cv, key, 8 * sizeof(uint32_t));
    self->chunk_counter = chunk_counter;
    self->blocks_compressed = 0;
    memset(self->buf, 0, BLAKE3_BLOCK_LEN);
    self->buf_len = 0;
}

static size_t chunk_state_len(const blake3_chunk_state *self) {
    return (size_t)BLAKE3_BLOCK_LEN * (size_t)self->blocks_compressed + (size_t)self->buf_len;
}

static size_t chunk_state_fill_buf(blake3_chunk_state *self, const uint8_t *input, size_t input_len) {
    size_t take = BLAKE3_BLOCK_LEN - (size_t)self->buf_len;
    if (take > input_len) {
        take = input_len;
    }
    if (take > 0) {
        memcpy(self->buf + self->buf_len, input, take);
        self->buf_len += (uint8_t)take;
    }
    return take;
}

static uint8_t chunk_state_maybe_start_flag(const blake3_chunk_state *self) {
    return (self->blocks_compressed == 0) ? CHUNK_START : 0;
}

typedef struct {
    uint32_t input_cv[8];
    uint64_t counter;
    uint8_t block[BLAKE3_BLOCK_LEN];
    uint8_t block_len;
    uint8_t flags;
} output_t;

static output_t make_output(const uint32_t input_cv[8],
                            const uint8_t block[BLAKE3_BLOCK_LEN],
                            uint8_t block_len,
                            uint64_t counter,
                            uint8_t flags) {
    output_t ret;
    memcpy(ret.input_cv, input_cv, 8 * sizeof(uint32_t));
    memcpy(ret.block, block, BLAKE3_BLOCK_LEN);
    ret.block_len = block_len;
    ret.counter = counter;
    ret.flags = flags;
    return ret;
}

static void output_chaining_value(const output_t *self, uint8_t cv[32]) {
    uint32_t cv_words[8];
    memcpy(cv_words, self->input_cv, 8 * sizeof(uint32_t));
    blake3_compress_in_place(cv_words, self->block, self->block_len, self->counter, self->flags);
    store_cv_words(cv, cv_words);
}

static void output_root_bytes(const output_t *self, uint64_t seek, uint8_t *out, size_t out_len) {
    if (out_len == 0) {
        return;
    }
    uint64_t output_block_counter = seek / 64;
    size_t offset_within_block = (size_t)(seek % 64);
    uint8_t wide_buf[64];
    while (out_len > 0) {
        blake3_compress_xof(self->input_cv,
                            self->block,
                            self->block_len,
                            output_block_counter,
                            self->flags | ROOT,
                            wide_buf);
        size_t available_bytes = 64 - offset_within_block;
        size_t memcpy_len = (out_len < available_bytes) ? out_len : available_bytes;
        memcpy(out, wide_buf + offset_within_block, memcpy_len);
        out += memcpy_len;
        out_len -= memcpy_len;
        output_block_counter += 1;
        offset_within_block = 0;
    }
}

static void chunk_state_update(blake3_chunk_state *self, const uint8_t *input, size_t input_len) {
    if (self->buf_len > 0) {
        size_t take = chunk_state_fill_buf(self, input, input_len);
        input += take;
        input_len -= take;
        if (input_len > 0) {
            blake3_compress_in_place(self->cv,
                                     self->buf,
                                     BLAKE3_BLOCK_LEN,
                                     self->chunk_counter,
                                     self->flags | chunk_state_maybe_start_flag(self));
            self->blocks_compressed += 1;
            self->buf_len = 0;
            memset(self->buf, 0, BLAKE3_BLOCK_LEN);
        }
    }

    while (input_len > BLAKE3_BLOCK_LEN) {
        blake3_compress_in_place(self->cv,
                                 input,
                                 BLAKE3_BLOCK_LEN,
                                 self->chunk_counter,
                                 self->flags | chunk_state_maybe_start_flag(self));
        self->blocks_compressed += 1;
        input += BLAKE3_BLOCK_LEN;
        input_len -= BLAKE3_BLOCK_LEN;
    }

    size_t take = chunk_state_fill_buf(self, input, input_len);
    (void)take;
}

static output_t chunk_state_output(const blake3_chunk_state *self) {
    uint8_t block_flags = self->flags | chunk_state_maybe_start_flag(self) | CHUNK_END;
    return make_output(self->cv, self->buf, self->buf_len, self->chunk_counter, block_flags);
}

static output_t parent_output(const uint8_t block[BLAKE3_BLOCK_LEN], const uint32_t key[8], uint8_t flags) {
    return make_output(key, block, BLAKE3_BLOCK_LEN, 0, flags | PARENT);
}

static void hasher_init_base(blake3_hasher *self, const uint32_t key[8], uint8_t flags) {
    memcpy(self->key, key, 8 * sizeof(uint32_t));
    chunk_state_init(&self->chunk, key, flags);
    self->cv_stack_len = 0;
}

void blake3_hasher_init(blake3_hasher *self) {
    hasher_init_base(self, IV, 0);
}

void blake3_hasher_init_keyed(blake3_hasher *self, const uint8_t key[BLAKE3_KEY_LEN]) {
    uint32_t key_words[8];
    load_key_words(key, key_words);
    hasher_init_base(self, key_words, KEYED_HASH);
}

void blake3_hasher_init_derive_key_raw(blake3_hasher *self, const void *context, size_t context_len) {
    blake3_hasher context_hasher;
    hasher_init_base(&context_hasher, IV, DERIVE_KEY_CONTEXT);
    blake3_hasher_update(&context_hasher, context, context_len);
    uint8_t context_key[BLAKE3_KEY_LEN];
    blake3_hasher_finalize(&context_hasher, context_key, BLAKE3_KEY_LEN);
    uint32_t context_key_words[8];
    load_key_words(context_key, context_key_words);
    hasher_init_base(self, context_key_words, DERIVE_KEY_MATERIAL);
}

void blake3_hasher_init_derive_key(blake3_hasher *self, const char *context) {
    blake3_hasher_init_derive_key_raw(self, context, strlen(context));
}

static void hasher_add_chunk_cv(blake3_hasher *self, uint8_t new_cv[BLAKE3_OUT_LEN], uint64_t total_chunks) {
    while ((total_chunks & 1) == 0) {
        uint8_t parent_block[BLAKE3_BLOCK_LEN];
        memcpy(parent_block, &self->cv_stack[(self->cv_stack_len - 1) * BLAKE3_OUT_LEN], BLAKE3_OUT_LEN);
        memcpy(parent_block + BLAKE3_OUT_LEN, new_cv, BLAKE3_OUT_LEN);
        output_t output = parent_output(parent_block, self->key, self->chunk.flags);
        output_chaining_value(&output, new_cv);
        self->cv_stack_len -= 1;
        total_chunks >>= 1;
    }
    memcpy(&self->cv_stack[self->cv_stack_len * BLAKE3_OUT_LEN], new_cv, BLAKE3_OUT_LEN);
    self->cv_stack_len += 1;
}

void blake3_hasher_update(blake3_hasher *self, const void *input, size_t input_len) {
    if (input_len == 0) {
        return;
    }
    const uint8_t *input_bytes = (const uint8_t *)input;

    if (chunk_state_len(&self->chunk) > 0) {
        size_t take = BLAKE3_CHUNK_LEN - chunk_state_len(&self->chunk);
        if (take > input_len) {
            take = input_len;
        }
        chunk_state_update(&self->chunk, input_bytes, take);
        input_bytes += take;
        input_len -= take;
        if (input_len > 0) {
            output_t output = chunk_state_output(&self->chunk);
            uint8_t chunk_cv[32];
            output_chaining_value(&output, chunk_cv);
            uint64_t total_chunks = self->chunk.chunk_counter + 1;
            hasher_add_chunk_cv(self, chunk_cv, total_chunks);
            chunk_state_reset(&self->chunk, self->key, total_chunks);
        } else {
            return;
        }
    }

    while (input_len > BLAKE3_CHUNK_LEN) {
        blake3_chunk_state chunk;
        chunk_state_init(&chunk, self->key, self->chunk.flags);
        chunk.chunk_counter = self->chunk.chunk_counter;
        chunk_state_update(&chunk, input_bytes, BLAKE3_CHUNK_LEN);
        output_t output = chunk_state_output(&chunk);
        uint8_t chunk_cv[32];
        output_chaining_value(&output, chunk_cv);
        uint64_t total_chunks = chunk.chunk_counter + 1;
        hasher_add_chunk_cv(self, chunk_cv, total_chunks);
        self->chunk.chunk_counter = total_chunks;
        input_bytes += BLAKE3_CHUNK_LEN;
        input_len -= BLAKE3_CHUNK_LEN;
    }

    if (input_len > 0) {
        chunk_state_update(&self->chunk, input_bytes, input_len);
    }
}

void blake3_hasher_finalize_seek(const blake3_hasher *self, uint64_t seek, uint8_t *out, size_t out_len) {
    if (out_len == 0) {
        return;
    }
    output_t output = chunk_state_output(&self->chunk);
    size_t parent_nodes_remaining = self->cv_stack_len;
    while (parent_nodes_remaining > 0) {
        parent_nodes_remaining -= 1;
        uint8_t parent_block[BLAKE3_BLOCK_LEN];
        memcpy(parent_block, &self->cv_stack[parent_nodes_remaining * 32], 32);
        output_chaining_value(&output, &parent_block[32]);
        output = parent_output(parent_block, self->key, self->chunk.flags);
    }
    output_root_bytes(&output, seek, out, out_len);
}

void blake3_hasher_finalize(const blake3_hasher *self, uint8_t *out, size_t out_len) {
    blake3_hasher_finalize_seek(self, 0, out, out_len);
}

void blake3_hasher_reset(blake3_hasher *self) {
    chunk_state_reset(&self->chunk, self->key, 0);
    self->cv_stack_len = 0;
}

void blake3_hash_oneshot(const void *input, size_t input_len, uint8_t *out, size_t out_len) {
    blake3_hasher h;
    blake3_hasher_init(&h);
    blake3_hasher_update(&h, input, input_len);
    blake3_hasher_finalize(&h, out, out_len);
}

void blake3_derive_key_oneshot(const char *context,
                               const void *key_material,
                               size_t key_material_len,
                               uint8_t *out,
                               size_t out_len) {
    blake3_hasher h;
    blake3_hasher_init_derive_key(&h, context);
    blake3_hasher_update(&h, key_material, key_material_len);
    blake3_hasher_finalize(&h, out, out_len);
}
