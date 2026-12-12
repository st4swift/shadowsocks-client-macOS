#include "crypto/crypto_2022.h"
#include "blake3.h"

#include <sodium.h>
#include <string.h>

int ss_crypto_global_init(void) {
    if (sodium_init() < 0) {
        return -1;
    }
    return 0;
}

void ss_crypto_random_bytes(void *buf, size_t len) {
    randombytes_buf(buf, len);
}

uint16_t ss_crypto_random_range(uint16_t min_val, uint16_t max_val) {
    if (max_val <= min_val) {
        return min_val;
    }
    uint32_t span = (uint32_t)(max_val - min_val) + 1U;
    return (uint16_t)(min_val + randombytes_uniform(span));
}

static void nonce_increment_le12(uint8_t nonce[SS2022_AEAD_NONCE_LEN]) {
    for (size_t i = 0; i < SS2022_AEAD_NONCE_LEN; i++) {
        if (++nonce[i] != 0) {
            break;
        }
    }
}

void ss2022_derive_session_subkey(const uint8_t *psk,
                                  size_t key_len,
                                  const uint8_t *salt,
                                  size_t salt_len,
                                  uint8_t *out_subkey) {
    uint8_t material[128];
    if (!psk || !salt || !out_subkey || key_len == 0 || key_len > 64 ||
        salt_len > 64 || key_len + salt_len > sizeof(material)) {
        return;
    }
    memcpy(material, psk, key_len);
    memcpy(material + key_len, salt, salt_len);
    blake3_derive_key_oneshot(SS2022_SESSION_CONTEXT, material, key_len + salt_len, out_subkey, key_len);
    sodium_memzero(material, sizeof(material));
}

void ss2022_derive_identity_subkey(const uint8_t *ipsk,
                                   size_t key_len,
                                   const uint8_t *salt,
                                   size_t salt_len,
                                   uint8_t *out_subkey) {
    uint8_t material[128];
    if (!ipsk || !salt || !out_subkey || key_len == 0 || key_len > 64 ||
        salt_len > 64 || key_len + salt_len > sizeof(material)) {
        return;
    }
    memcpy(material, ipsk, key_len);
    memcpy(material + key_len, salt, salt_len);
    blake3_derive_key_oneshot(SS2022_IDENTITY_CONTEXT, material, key_len + salt_len, out_subkey, key_len);
    sodium_memzero(material, sizeof(material));
}

/* Reusable thread-local EVP contexts avoid per-packet heap allocation on the UDP hot path */
static EVP_CIPHER_CTX *get_tls_evp_ctx(EVP_CIPHER_CTX **slot) {
    if (!*slot) {
        *slot = EVP_CIPHER_CTX_new();
    } else {
        EVP_CIPHER_CTX_reset(*slot);
    }
    return *slot;
}

int ss2022_aes_ecb_encrypt_block(const uint8_t *key, size_t key_len, const uint8_t in[16], uint8_t out[16]) {
    const EVP_CIPHER *cipher = (key_len == 16) ? EVP_aes_128_ecb() :
                               (key_len == 32) ? EVP_aes_256_ecb() : NULL;
    if (!cipher) {
        return -1;
    }
    static _Thread_local EVP_CIPHER_CTX *tls_ecb_enc = NULL;
    EVP_CIPHER_CTX *ctx = get_tls_evp_ctx(&tls_ecb_enc);
    if (!ctx) {
        return -1;
    }
    int len = 0;
    int ok = EVP_EncryptInit_ex(ctx, cipher, NULL, key, NULL) == 1 &&
             EVP_CIPHER_CTX_set_padding(ctx, 0) == 1 &&
             EVP_EncryptUpdate(ctx, out, &len, in, 16) == 1 &&
             len == 16;
    return ok ? 0 : -1;
}

int ss2022_aes_ecb_decrypt_block(const uint8_t *key, size_t key_len, const uint8_t in[16], uint8_t out[16]) {
    const EVP_CIPHER *cipher = (key_len == 16) ? EVP_aes_128_ecb() :
                               (key_len == 32) ? EVP_aes_256_ecb() : NULL;
    if (!cipher) {
        return -1;
    }
    static _Thread_local EVP_CIPHER_CTX *tls_ecb_dec = NULL;
    EVP_CIPHER_CTX *ctx = get_tls_evp_ctx(&tls_ecb_dec);
    if (!ctx) {
        return -1;
    }
    int len = 0;
    int ok = EVP_DecryptInit_ex(ctx, cipher, NULL, key, NULL) == 1 &&
             EVP_CIPHER_CTX_set_padding(ctx, 0) == 1 &&
             EVP_DecryptUpdate(ctx, out, &len, in, 16) == 1 &&
             len == 16;
    return ok ? 0 : -1;
}

int ss2022_build_tcp_eih(const ss_node_t *node,
                         const uint8_t *req_salt,
                         uint8_t *out_eih,
                         size_t *out_eih_len) {
    if (!node || !req_salt || !out_eih_len) {
        return -1;
    }
    if (node->psk_count <= 1) {
        *out_eih_len = 0;
        return 0;
    }
    for (size_t i = 0; i + 1 < node->psk_count; i++) {
        uint8_t id_subkey[32];
        uint8_t next_hash[16];
        ss2022_derive_identity_subkey(node->psks[i], node->key_len, req_salt, node->salt_len, id_subkey);
        blake3_hash_oneshot(node->psks[i + 1], node->key_len, next_hash, 16);
        if (ss2022_aes_ecb_encrypt_block(id_subkey, node->key_len, next_hash, out_eih + i * 16) != 0) {
            sodium_memzero(id_subkey, sizeof(id_subkey));
            return -1;
        }
        sodium_memzero(id_subkey, sizeof(id_subkey));
    }
    *out_eih_len = (node->psk_count - 1) * 16;
    return 0;
}

int ss2022_verify_tcp_eih(const ss_node_t *node,
                          const uint8_t *req_salt,
                          const uint8_t *eih_bytes,
                          size_t eih_len) {
    if (!node || !req_salt) {
        return -1;
    }
    size_t expected_len = (node->psk_count > 1) ? ((node->psk_count - 1) * 16) : 0;
    if (eih_len != expected_len) {
        return -1;
    }
    for (size_t i = 0; i + 1 < node->psk_count; i++) {
        uint8_t id_subkey[32];
        uint8_t expected_hash[16];
        uint8_t actual_hash[16];
        ss2022_derive_identity_subkey(node->psks[i], node->key_len, req_salt, node->salt_len, id_subkey);
        blake3_hash_oneshot(node->psks[i + 1], node->key_len, expected_hash, 16);
        if (ss2022_aes_ecb_decrypt_block(id_subkey, node->key_len, eih_bytes + i * 16, actual_hash) != 0 ||
            sodium_memcmp(expected_hash, actual_hash, 16) != 0) {
            sodium_memzero(id_subkey, sizeof(id_subkey));
            return -1;
        }
        sodium_memzero(id_subkey, sizeof(id_subkey));
    }
    return 0;
}

int ss2022_build_udp_eih(const ss_node_t *node,
                         const uint8_t sep_hdr_plain[16],
                         uint8_t *out_eih,
                         size_t *out_eih_len) {
    if (!node || !sep_hdr_plain || !out_eih_len) {
        return -1;
    }
    if (node->psk_count <= 1) {
        *out_eih_len = 0;
        return 0;
    }
    for (size_t i = 0; i + 1 < node->psk_count; i++) {
        uint8_t next_hash[16];
        blake3_hash_oneshot(node->psks[i + 1], node->key_len, next_hash, 16);
        for (size_t b = 0; b < 16; b++) {
            next_hash[b] ^= sep_hdr_plain[b];
        }
        if (ss2022_aes_ecb_encrypt_block(node->psks[i], node->key_len, next_hash, out_eih + i * 16) != 0) {
            return -1;
        }
    }
    *out_eih_len = (node->psk_count - 1) * 16;
    return 0;
}

int ss2022_verify_udp_eih(const ss_node_t *node,
                          const uint8_t sep_hdr_plain[16],
                          const uint8_t *eih_bytes,
                          size_t eih_len) {
    if (!node || !sep_hdr_plain) {
        return -1;
    }
    size_t expected_len = (node->psk_count > 1) ? ((node->psk_count - 1) * 16) : 0;
    if (eih_len != expected_len) {
        return -1;
    }
    for (size_t i = 0; i + 1 < node->psk_count; i++) {
        uint8_t expected_hash[16];
        uint8_t plain[16];
        blake3_hash_oneshot(node->psks[i + 1], node->key_len, expected_hash, 16);
        if (ss2022_aes_ecb_decrypt_block(node->psks[i], node->key_len, eih_bytes + i * 16, plain) != 0) {
            return -1;
        }
        for (size_t b = 0; b < 16; b++) {
            plain[b] ^= sep_hdr_plain[b];
        }
        if (sodium_memcmp(expected_hash, plain, 16) != 0) {
            return -1;
        }
    }
    return 0;
}

int ss_aead_ctx_init(ss_aead_ctx_t *ctx,
                     ss_cipher_type_t cipher,
                     const uint8_t *subkey,
                     size_t key_len,
                     bool is_encrypt) {
    if (!ctx || !subkey || key_len == 0 || key_len > sizeof(ctx->key)) {
        return -1;
    }
    memset(ctx, 0, sizeof(*ctx));
    ctx->cipher = cipher;
    ctx->key_len = key_len;
    memcpy(ctx->key, subkey, key_len);
    ctx->is_encrypt = is_encrypt;

    if (cipher == SS_CIPHER_2022_BLAKE3_AES_128_GCM ||
        cipher == SS_CIPHER_2022_BLAKE3_AES_256_GCM) {
        const EVP_CIPHER *evp_cipher = (cipher == SS_CIPHER_2022_BLAKE3_AES_128_GCM)
                                           ? EVP_aes_128_gcm()
                                           : EVP_aes_256_gcm();
        ctx->evp = EVP_CIPHER_CTX_new();
        if (!ctx->evp) {
            return -1;
        }
        int ok = is_encrypt
                     ? EVP_EncryptInit_ex(ctx->evp, evp_cipher, NULL, NULL, NULL)
                     : EVP_DecryptInit_ex(ctx->evp, evp_cipher, NULL, NULL, NULL);
        if (ok != 1 ||
            EVP_CIPHER_CTX_ctrl(ctx->evp, EVP_CTRL_GCM_SET_IVLEN, SS2022_AEAD_NONCE_LEN, NULL) != 1) {
            EVP_CIPHER_CTX_free(ctx->evp);
            ctx->evp = NULL;
            return -1;
        }
        ok = is_encrypt
                 ? EVP_EncryptInit_ex(ctx->evp, NULL, NULL, ctx->key, NULL)
                 : EVP_DecryptInit_ex(ctx->evp, NULL, NULL, ctx->key, NULL);
        if (ok != 1) {
            EVP_CIPHER_CTX_free(ctx->evp);
            ctx->evp = NULL;
            return -1;
        }
    } else if (cipher != SS_CIPHER_2022_BLAKE3_CHACHA20_POLY1305) {
        return -1;
    }
    return 0;
}

void ss_aead_ctx_free(ss_aead_ctx_t *ctx) {
    if (!ctx) {
        return;
    }
    if (ctx->evp) {
        EVP_CIPHER_CTX_free(ctx->evp);
        ctx->evp = NULL;
    }
    sodium_memzero(ctx->key, sizeof(ctx->key));
    sodium_memzero(ctx->nonce, sizeof(ctx->nonce));
}

int ss_aead_encrypt_next(ss_aead_ctx_t *ctx,
                         const uint8_t *plaintext,
                         size_t plain_len,
                         uint8_t *out_cipher_and_tag) {
    if (!ctx || !ctx->is_encrypt || !out_cipher_and_tag) {
        return -1;
    }
    if (ctx->cipher == SS_CIPHER_2022_BLAKE3_CHACHA20_POLY1305) {
        unsigned long long clen = 0;
        if (crypto_aead_chacha20poly1305_ietf_encrypt(out_cipher_and_tag,
                                                      &clen,
                                                      plaintext,
                                                      plain_len,
                                                      NULL,
                                                      0,
                                                      NULL,
                                                      ctx->nonce,
                                                      ctx->key) != 0) {
            return -1;
        }
        nonce_increment_le12(ctx->nonce);
        return 0;
    }

    int outlen = 0, finallen = 0;
    if (EVP_EncryptInit_ex(ctx->evp, NULL, NULL, NULL, ctx->nonce) != 1) {
        return -1;
    }
    if (plain_len > 0) {
        if (EVP_EncryptUpdate(ctx->evp, out_cipher_and_tag, &outlen, plaintext, (int)plain_len) != 1) {
            return -1;
        }
    }
    if (EVP_EncryptFinal_ex(ctx->evp, out_cipher_and_tag + outlen, &finallen) != 1) {
        return -1;
    }
    if (EVP_CIPHER_CTX_ctrl(ctx->evp,
                            EVP_CTRL_GCM_GET_TAG,
                            SS2022_AEAD_TAG_LEN,
                            out_cipher_and_tag + plain_len) != 1) {
        return -1;
    }
    nonce_increment_le12(ctx->nonce);
    return 0;
}

int ss_aead_decrypt_next(ss_aead_ctx_t *ctx,
                         const uint8_t *cipher_and_tag,
                         size_t cipher_and_tag_len,
                         uint8_t *out_plaintext) {
    if (!ctx || ctx->is_encrypt || !cipher_and_tag || cipher_and_tag_len < SS2022_AEAD_TAG_LEN) {
        return -1;
    }
    size_t plain_len = cipher_and_tag_len - SS2022_AEAD_TAG_LEN;

    if (ctx->cipher == SS_CIPHER_2022_BLAKE3_CHACHA20_POLY1305) {
        unsigned long long mlen = 0;
        if (crypto_aead_chacha20poly1305_ietf_decrypt(out_plaintext,
                                                      &mlen,
                                                      NULL,
                                                      cipher_and_tag,
                                                      cipher_and_tag_len,
                                                      NULL,
                                                      0,
                                                      ctx->nonce,
                                                      ctx->key) != 0) {
            return -1;
        }
        nonce_increment_le12(ctx->nonce);
        return 0;
    }

    int outlen = 0, finallen = 0;
    if (EVP_DecryptInit_ex(ctx->evp, NULL, NULL, NULL, ctx->nonce) != 1) {
        return -1;
    }
    if (plain_len > 0) {
        if (EVP_DecryptUpdate(ctx->evp, out_plaintext, &outlen, cipher_and_tag, (int)plain_len) != 1) {
            return -1;
        }
    }
    uint8_t tag_copy[SS2022_AEAD_TAG_LEN];
    memcpy(tag_copy, cipher_and_tag + plain_len, SS2022_AEAD_TAG_LEN);
    if (EVP_CIPHER_CTX_ctrl(ctx->evp, EVP_CTRL_GCM_SET_TAG, SS2022_AEAD_TAG_LEN, tag_copy) != 1) {
        return -1;
    }
    if (EVP_DecryptFinal_ex(ctx->evp, out_plaintext + outlen, &finallen) != 1) {
        return -1;
    }
    nonce_increment_le12(ctx->nonce);
    return 0;
}

int ss_aead_oneshot_encrypt(ss_cipher_type_t cipher,
                            const uint8_t *key,
                            size_t key_len,
                            const uint8_t *nonce,
                            size_t nonce_len,
                            const uint8_t *plaintext,
                            size_t plain_len,
                            uint8_t *out_cipher_and_tag) {
    if (cipher == SS_CIPHER_2022_BLAKE3_CHACHA20_POLY1305) {
        if (key_len != 32 || nonce_len != SS2022_XCHACHA_NONCE_LEN) {
            return -1;
        }
        unsigned long long clen = 0;
        return crypto_aead_xchacha20poly1305_ietf_encrypt(out_cipher_and_tag,
                                                         &clen,
                                                         plaintext,
                                                         plain_len,
                                                         NULL,
                                                         0,
                                                         NULL,
                                                         nonce,
                                                         key);
    }

    if (nonce_len != SS2022_AEAD_NONCE_LEN) {
        return -1;
    }
    const EVP_CIPHER *evp_cipher = (cipher == SS_CIPHER_2022_BLAKE3_AES_128_GCM) ? EVP_aes_128_gcm() :
                                   (cipher == SS_CIPHER_2022_BLAKE3_AES_256_GCM) ? EVP_aes_256_gcm() : NULL;
    if (!evp_cipher) {
        return -1;
    }
    static _Thread_local EVP_CIPHER_CTX *tls_gcm_enc = NULL;
    EVP_CIPHER_CTX *evp = get_tls_evp_ctx(&tls_gcm_enc);
    if (!evp) {
        return -1;
    }
    int outlen = 0, finallen = 0;
    int ok = EVP_EncryptInit_ex(evp, evp_cipher, NULL, NULL, NULL) == 1 &&
             EVP_CIPHER_CTX_ctrl(evp, EVP_CTRL_GCM_SET_IVLEN, SS2022_AEAD_NONCE_LEN, NULL) == 1 &&
             EVP_EncryptInit_ex(evp, NULL, NULL, key, nonce) == 1 &&
             (plain_len == 0 || EVP_EncryptUpdate(evp, out_cipher_and_tag, &outlen, plaintext, (int)plain_len) == 1) &&
             EVP_EncryptFinal_ex(evp, out_cipher_and_tag + outlen, &finallen) == 1 &&
             EVP_CIPHER_CTX_ctrl(evp, EVP_CTRL_GCM_GET_TAG, SS2022_AEAD_TAG_LEN, out_cipher_and_tag + plain_len) == 1;
    return ok ? 0 : -1;
}

int ss_aead_oneshot_decrypt(ss_cipher_type_t cipher,
                            const uint8_t *key,
                            size_t key_len,
                            const uint8_t *nonce,
                            size_t nonce_len,
                            const uint8_t *cipher_and_tag,
                            size_t cipher_and_tag_len,
                            uint8_t *out_plaintext) {
    if (cipher_and_tag_len < SS2022_AEAD_TAG_LEN) {
        return -1;
    }
    if (cipher == SS_CIPHER_2022_BLAKE3_CHACHA20_POLY1305) {
        if (key_len != 32 || nonce_len != SS2022_XCHACHA_NONCE_LEN) {
            return -1;
        }
        unsigned long long mlen = 0;
        return crypto_aead_xchacha20poly1305_ietf_decrypt(out_plaintext,
                                                         &mlen,
                                                         NULL,
                                                         cipher_and_tag,
                                                         cipher_and_tag_len,
                                                         NULL,
                                                         0,
                                                         nonce,
                                                         key);
    }

    if (nonce_len != SS2022_AEAD_NONCE_LEN) {
        return -1;
    }
    const EVP_CIPHER *evp_cipher = (cipher == SS_CIPHER_2022_BLAKE3_AES_128_GCM) ? EVP_aes_128_gcm() :
                                   (cipher == SS_CIPHER_2022_BLAKE3_AES_256_GCM) ? EVP_aes_256_gcm() : NULL;
    if (!evp_cipher) {
        return -1;
    }
    size_t plain_len = cipher_and_tag_len - SS2022_AEAD_TAG_LEN;
    uint8_t tag_copy[SS2022_AEAD_TAG_LEN];
    memcpy(tag_copy, cipher_and_tag + plain_len, SS2022_AEAD_TAG_LEN);

    static _Thread_local EVP_CIPHER_CTX *tls_gcm_dec = NULL;
    EVP_CIPHER_CTX *evp = get_tls_evp_ctx(&tls_gcm_dec);
    if (!evp) {
        return -1;
    }
    int outlen = 0, finallen = 0;
    int ok = EVP_DecryptInit_ex(evp, evp_cipher, NULL, NULL, NULL) == 1 &&
             EVP_CIPHER_CTX_ctrl(evp, EVP_CTRL_GCM_SET_IVLEN, SS2022_AEAD_NONCE_LEN, NULL) == 1 &&
             EVP_DecryptInit_ex(evp, NULL, NULL, key, nonce) == 1 &&
             (plain_len == 0 || EVP_DecryptUpdate(evp, out_plaintext, &outlen, cipher_and_tag, (int)plain_len) == 1) &&
             EVP_CIPHER_CTX_ctrl(evp, EVP_CTRL_GCM_SET_TAG, SS2022_AEAD_TAG_LEN, tag_copy) == 1 &&
             EVP_DecryptFinal_ex(evp, out_plaintext + outlen, &finallen) == 1;
    return ok ? 0 : -1;
}

bool ss2022_validate_timestamp(uint64_t peer_epoch_sec, uint64_t now_epoch_sec) {
    uint64_t diff = (peer_epoch_sec > now_epoch_sec)
                        ? (peer_epoch_sec - now_epoch_sec)
                        : (now_epoch_sec - peer_epoch_sec);
    return diff <= SS2022_TIMESTAMP_TOLERANCE;
}

void ss_replay_window_init(ss_replay_window_t *win) {
    if (win) {
        memset(win, 0, sizeof(*win));
    }
}

bool ss_replay_window_accept(ss_replay_window_t *win, uint64_t packet_id) {
    if (!win) {
        return false;
    }
    const uint64_t word_mask = SS2022_REPLAY_BITMAP_WORDS - 1;
    if (!win->initialized) {
        memset(win->bitmap, 0, sizeof(win->bitmap));
        win->initialized = true;
        win->max_packet_id = packet_id;
        win->bitmap[(packet_id >> 6) & word_mask] = 1ULL << (packet_id & 63);
        return true;
    }
    if (packet_id > win->max_packet_id) {
        uint64_t cur_block = win->max_packet_id >> 6;
        uint64_t new_block = packet_id >> 6;
        uint64_t block_diff = new_block - cur_block;
        if (block_diff >= SS2022_REPLAY_BITMAP_WORDS) {
            memset(win->bitmap, 0, sizeof(win->bitmap));
        } else {
            for (uint64_t b = 1; b <= block_diff; b++) {
                win->bitmap[(cur_block + b) & word_mask] = 0;
            }
        }
        win->max_packet_id = packet_id;
        win->bitmap[new_block & word_mask] |= 1ULL << (packet_id & 63);
        return true;
    }
    uint64_t diff = win->max_packet_id - packet_id;
    if (diff >= SS2022_REPLAY_WINDOW_SIZE) {
        return false;
    }
    uint64_t word_idx = (packet_id >> 6) & word_mask;
    uint64_t mask = 1ULL << (packet_id & 63);
    if (win->bitmap[word_idx] & mask) {
        return false; /* duplicate / replay */
    }
    win->bitmap[word_idx] |= mask;
    return true;
}
