#ifndef SS2022_CRYPTO_2022_H
#define SS2022_CRYPTO_2022_H

#include "config/config.h"
#include <openssl/evp.h>

#define SS2022_AEAD_TAG_LEN   16
#define SS2022_AEAD_NONCE_LEN 12
#define SS2022_XCHACHA_NONCE_LEN 24

#define SS2022_SESSION_CONTEXT  "shadowsocks 2022 session subkey"
#define SS2022_IDENTITY_CONTEXT "shadowsocks 2022 identity subkey"

typedef struct {
    ss_cipher_type_t cipher;
    uint8_t key[32];
    size_t key_len;
    uint8_t nonce[SS2022_AEAD_NONCE_LEN];
    bool is_encrypt;
    EVP_CIPHER_CTX *evp;
} ss_aead_ctx_t;

/* 2048-packet sliding window for UDP anti-replay (64x64=4096-bit ring avoids wrap collision) */
#define SS2022_REPLAY_WINDOW_SIZE  2048
#define SS2022_REPLAY_BITMAP_WORDS 64

typedef struct {
    bool initialized;
    uint64_t max_packet_id;
    uint64_t bitmap[SS2022_REPLAY_BITMAP_WORDS];
} ss_replay_window_t;

int  ss_crypto_global_init(void);
void ss_crypto_random_bytes(void *buf, size_t len);
uint16_t ss_crypto_random_range(uint16_t min_val, uint16_t max_val);

void ss2022_derive_session_subkey(const uint8_t *psk,
                                  size_t key_len,
                                  const uint8_t *salt,
                                  size_t salt_len,
                                  uint8_t *out_subkey);

void ss2022_derive_identity_subkey(const uint8_t *ipsk,
                                   size_t key_len,
                                   const uint8_t *salt,
                                   size_t salt_len,
                                   uint8_t *out_subkey);

/* Single 16-byte block AES-128-ECB or AES-256-ECB (used by SIP022 UDP Separate Header & SIP023 EIH) */
int  ss2022_aes_ecb_encrypt_block(const uint8_t *key, size_t key_len, const uint8_t in[16], uint8_t out[16]);
int  ss2022_aes_ecb_decrypt_block(const uint8_t *key, size_t key_len, const uint8_t in[16], uint8_t out[16]);

/* SIP023 Extensible Identity Header generation (client) & verification (test server) */
int  ss2022_build_tcp_eih(const ss_node_t *node,
                          const uint8_t *req_salt,
                          uint8_t *out_eih,
                          size_t *out_eih_len);

int  ss2022_verify_tcp_eih(const ss_node_t *node,
                           const uint8_t *req_salt,
                           const uint8_t *eih_bytes,
                           size_t eih_len);

int  ss2022_build_udp_eih(const ss_node_t *node,
                          const uint8_t sep_hdr_plain[16],
                          uint8_t *out_eih,
                          size_t *out_eih_len);

int  ss2022_verify_udp_eih(const ss_node_t *node,
                           const uint8_t sep_hdr_plain[16],
                           const uint8_t *eih_bytes,
                           size_t eih_len);

/* Stream / sequential-nonce AEAD context */
int  ss_aead_ctx_init(ss_aead_ctx_t *ctx,
                      ss_cipher_type_t cipher,
                      const uint8_t *subkey,
                      size_t key_len,
                      bool is_encrypt);
void ss_aead_ctx_free(ss_aead_ctx_t *ctx);

/* Encrypts plaintext -> ciphertext || 16B tag, then increments 12B little-endian nonce */
int  ss_aead_encrypt_next(ss_aead_ctx_t *ctx,
                          const uint8_t *plaintext,
                          size_t plain_len,
                          uint8_t *out_cipher_and_tag);

/* Decrypts ciphertext || 16B tag -> plaintext, then increments 12B little-endian nonce */
int  ss_aead_decrypt_next(ss_aead_ctx_t *ctx,
                          const uint8_t *cipher_and_tag,
                          size_t cipher_and_tag_len,
                          uint8_t *out_plaintext);

/* Stateless AEAD with explicit nonce (for UDP AES-GCM & XChaCha20-Poly1305) */
int  ss_aead_oneshot_encrypt(ss_cipher_type_t cipher,
                             const uint8_t *key,
                             size_t key_len,
                             const uint8_t *nonce,
                             size_t nonce_len,
                             const uint8_t *plaintext,
                             size_t plain_len,
                             uint8_t *out_cipher_and_tag);

int  ss_aead_oneshot_decrypt(ss_cipher_type_t cipher,
                             const uint8_t *key,
                             size_t key_len,
                             const uint8_t *nonce,
                             size_t nonce_len,
                             const uint8_t *cipher_and_tag,
                             size_t cipher_and_tag_len,
                             uint8_t *out_plaintext);

/* Timestamp & UDP anti-replay helpers */
bool ss2022_validate_timestamp(uint64_t peer_epoch_sec, uint64_t now_epoch_sec);
void ss_replay_window_init(ss_replay_window_t *win);
bool ss_replay_window_accept(ss_replay_window_t *win, uint64_t packet_id);

#endif /* SS2022_CRYPTO_2022_H */
