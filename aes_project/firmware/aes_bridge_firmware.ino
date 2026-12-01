/*****************************************************************************************
 * EECS 3216 – AES-128 CBC Encryption Bridge Firmware
 * Target: Raspberry Pi Pico 2 W (arduino-pico core)
 *
 * Pipeline:
 *   PC (Wi-Fi TCP) --> plaintext --> PKCS#7 pad --> AES-128-CBC encrypt
 *     --> UART frame --> DE10-Lite FPGA (hardware decryption --> VGA)
 *
 * Features:
 *   - Own Wi-Fi network (access point) + TCP server for the computer app
 *   - Two-step web app flow: ENCRYPT_ONLY shows the ciphertext on the computer,
 *     SEND_PENDING later transmits exactly that frame to the FPGA
 *   - AES-128-CBC encryption (tiny-AES-c embedded, MIT License)
 *   - PKCS#7 padding, per-message IV from hardware RNG
 *   - UART frame TX to FPGA (start marker, lengths, IV, ciphertext, checksum)
 *   - Heartbeat LED on Core 0
 *   - Serial debug commands (USB) AND remote TCP commands (CMD: prefix)
 *   - Dual-core: Core 0 = Wi-Fi + encryption, Core 1 = serial debug (setup1/loop1)
 *
 * Frame sent to FPGA (big-endian lengths):
 *   AA 55 | pt_len_hi | pt_len_lo | IV[16] | ct_len_hi | ct_len_lo |
 *   ciphertext[N] | checksum(XOR of IV + ciphertext)
 *
 * Key note:
 *   AES_KEY[] MUST match the key hardcoded in the FPGA Verilog design.
 *   The key is NEVER transmitted over Wi-Fi or UART.
 *****************************************************************************************/

#include <Arduino.h>
#include <WiFi.h>
#include <string.h>
#include <stdio.h>

#include "pico/stdlib.h"
#include "pico/mutex.h"
#include "pico/rand.h"

/* ============================================================================
 * CONFIGURATION – EDIT THESE
 * ========================================================================== */

#define AP_SSID         "AESNetwork"        // network name the Pico creates
#define AP_PASSWORD     "AES123456"   // at least 8 characters - change it
#define TCP_PORT        8080

#define UART_TX_PIN     0       // Pico GPIO0  -> FPGA UART RX
#define UART_RX_PIN     1       // Pico GPIO1  <- FPGA UART TX (optional ACK)
#define UART_BAUD       115200

#define LED_DELAY_MS    500
#define MAX_PLAINTEXT   255     // FPGA buffers 256 bytes of ciphertext
#define MAX_PADDED      256     // MAX_PLAINTEXT + PKCS#7 padding

typedef struct Message Message;

/* Predefined 128-bit AES key – MUST match FPGA Verilog key byte-for-byte */
static const uint8_t AES_KEY[16] = {
    0x2B, 0x7E, 0x15, 0x16, 0x28, 0xAE, 0xD2, 0xA6,
    0xAB, 0xF7, 0x15, 0x88, 0x09, 0xCF, 0x4F, 0x3C
};

/* ============================================================================
 * AES-128 ENCRYPTION  (tiny-AES-c, MIT License, kokke/tiny-AES-c)
 * Embedded for single-file convenience. Encryption only – decryption
 * is performed by the DE10-Lite FPGA.
 * ========================================================================== */

#define Nb 4
#define Nk 4
#define Nr 10

static const uint8_t sbox[256] = {
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16
};

static const uint8_t Rcon[11] = {
    0x8d, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36
};

typedef struct {
    uint8_t RoundKey[176];
    uint8_t Iv[16];
} AES_ctx;

static void KeyExpansion(uint8_t* RoundKey, const uint8_t* Key) {
    unsigned i, j, k;
    uint8_t tempa[4];
    for (i = 0; i < Nk; ++i) {
        RoundKey[(i * 4) + 0] = Key[(i * 4) + 0];
        RoundKey[(i * 4) + 1] = Key[(i * 4) + 1];
        RoundKey[(i * 4) + 2] = Key[(i * 4) + 2];
        RoundKey[(i * 4) + 3] = Key[(i * 4) + 3];
    }
    for (i = Nk; i < Nb * (Nr + 1); ++i) {
        k = (i - 1) * 4;
        tempa[0] = RoundKey[k + 0];
        tempa[1] = RoundKey[k + 1];
        tempa[2] = RoundKey[k + 2];
        tempa[3] = RoundKey[k + 3];

        if (i % Nk == 0) {
            const uint8_t u8tmp = tempa[0];
            tempa[0] = tempa[1];
            tempa[1] = tempa[2];
            tempa[2] = tempa[3];
            tempa[3] = u8tmp;
            tempa[0] = sbox[tempa[0]];
            tempa[1] = sbox[tempa[1]];
            tempa[2] = sbox[tempa[2]];
            tempa[3] = sbox[tempa[3]];
            tempa[0] ^= Rcon[i / Nk];
        }
        j = i * 4;
        k = (i - Nk) * 4;
        RoundKey[j + 0] = RoundKey[k + 0] ^ tempa[0];
        RoundKey[j + 1] = RoundKey[k + 1] ^ tempa[1];
        RoundKey[j + 2] = RoundKey[k + 2] ^ tempa[2];
        RoundKey[j + 3] = RoundKey[k + 3] ^ tempa[3];
    }
}

static void AddRoundKey(uint8_t round, uint8_t* state, const uint8_t* RoundKey) {
    uint8_t i, j;
    for (i = 0; i < 4; ++i) {
        for (j = 0; j < 4; ++j) {
            state[i * 4 + j] ^= RoundKey[(round * Nb * 4) + (i * Nb) + j];
        }
    }
}

static void SubBytes(uint8_t* state) {
    uint8_t i;
    for (i = 0; i < 16; ++i) state[i] = sbox[state[i]];
}

static void ShiftRows(uint8_t* state) {
    uint8_t tempa[4];
    // Row 1 -> left 1
    tempa[0] = state[1]; tempa[1] = state[5]; tempa[2] = state[9]; tempa[3] = state[13];
    state[1] = tempa[1]; state[5] = tempa[2]; state[9] = tempa[3]; state[13] = tempa[0];
    // Row 2 -> left 2
    tempa[0] = state[2]; tempa[1] = state[6]; tempa[2] = state[10]; tempa[3] = state[14];
    state[2] = tempa[2]; state[6] = tempa[3]; state[10] = tempa[0]; state[14] = tempa[1];
    // Row 3 -> left 3
    tempa[0] = state[3]; tempa[1] = state[7]; tempa[2] = state[11]; tempa[3] = state[15];
    state[3] = tempa[3]; state[7] = tempa[0]; state[11] = tempa[1]; state[15] = tempa[2];
}

static uint8_t xtime(uint8_t x) {
    return (uint8_t)((x << 1) ^ (((x >> 7) & 1) * 0x1b));
}

static void MixColumns(uint8_t* state) {
    uint8_t i, Tmp, Tm, t;
    for (i = 0; i < 4; ++i) {
        t   = state[i * 4 + 0];
        Tmp = state[i * 4 + 0] ^ state[i * 4 + 1] ^ state[i * 4 + 2] ^ state[i * 4 + 3];
        Tm = state[i * 4 + 0] ^ state[i * 4 + 1]; Tm = xtime(Tm); state[i * 4 + 0] ^= Tm ^ Tmp;
        Tm = state[i * 4 + 1] ^ state[i * 4 + 2]; Tm = xtime(Tm); state[i * 4 + 1] ^= Tm ^ Tmp;
        Tm = state[i * 4 + 2] ^ state[i * 4 + 3]; Tm = xtime(Tm); state[i * 4 + 2] ^= Tm ^ Tmp;
        Tm = state[i * 4 + 3] ^ t;                Tm = xtime(Tm); state[i * 4 + 3] ^= Tm ^ Tmp;
    }
}

static void Cipher(uint8_t* state, const uint8_t* RoundKey) {
    uint8_t round = 0;
    AddRoundKey(0, state, RoundKey);
    for (round = 1; round < Nr; ++round) {
        SubBytes(state);
        ShiftRows(state);
        MixColumns(state);
        AddRoundKey(round, state, RoundKey);
    }
    SubBytes(state);
    ShiftRows(state);
    AddRoundKey(Nr, state, RoundKey);
}

static void AES_init_ctx_iv(AES_ctx* ctx, const uint8_t* key, const uint8_t* iv) {
    KeyExpansion(ctx->RoundKey, key);
    memcpy(ctx->Iv, iv, 16);
}

static void AES_CBC_encrypt_buffer(AES_ctx* ctx, uint8_t* buf, size_t length) {
    size_t i;
    uint8_t* Iv = ctx->Iv;
    for (i = 0; i < length; i += 16) {
        uint8_t j;
        for (j = 0; j < 16; ++j) buf[i + j] ^= Iv[j];
        Cipher(buf + i, ctx->RoundKey);
        Iv = buf + i;
    }
    memcpy(ctx->Iv, Iv, 16);
}

/* ============================================================================
 * PKCS#7 PADDING
 * ========================================================================== */

static size_t pkcs7_pad(const uint8_t* in, size_t in_len,
                        uint8_t* out, size_t out_cap) {
    size_t pad = 16 - (in_len % 16);
    size_t out_len = in_len + pad;
    if (out_len > out_cap) return 0;
    memcpy(out, in, in_len);
    memset(out + in_len, (uint8_t)pad, pad);
    return out_len;
}

/* ============================================================================
 * IV GENERATION (hardware RNG)
 * ========================================================================== */

static void generate_iv(uint8_t iv[16]) {
    for (int i = 0; i < 16; i += 4) {
        uint32_t r = get_rand_32();
        memcpy(iv + i, &r, 4);
    }
}

/* ============================================================================
 * GLOBALS
 * ========================================================================== */

auto_init_mutex(serial_mutex);     // ready before either core runs
auto_init_mutex(encrypt_mutex);
auto_init_mutex(command_mutex);    // both cores share the hex input buffer
static WiFiServer tcpServer(TCP_PORT);

static volatile bool     core0_ready      = false;
static volatile bool     wifi_up          = false;
static char              wifi_ip[16]      = "0.0.0.0";  // written by Core 0 only
static volatile uint32_t encrypt_count    = 0;
static volatile bool     last_encrypt_ok  = false;

/* ============================================================================
 * MUTEX-SAFE SERIAL HELPERS
 * ========================================================================== */

static inline void serial_println(const char* msg) {
    mutex_enter_blocking(&serial_mutex);
    Serial.println(msg);
    mutex_exit(&serial_mutex);
}
static inline void serial_print(const char* msg) {
    mutex_enter_blocking(&serial_mutex);
    Serial.print(msg);
    mutex_exit(&serial_mutex);
}

/* ============================================================================
 * HEARTBEAT LED  (on the Pico 2 W the LED hangs off the Wi-Fi chip, so it is
 * driven from Core 0's loop, never from a timer interrupt)
 * ========================================================================== */

static void heartbeat_update() {
    static uint32_t last = 0;
    static bool on = false;
    if (millis() - last >= LED_DELAY_MS) {
        last = millis();
        on = !on;
        digitalWrite(LED_BUILTIN, on ? HIGH : LOW);
    }
}

/* ============================================================================
 * UART FRAME TRANSMITTER (Pico -> FPGA)
 *   AA 55 | pt_len_hi | pt_len_lo | IV[16] | ct_len_hi | ct_len_lo |
 *   ciphertext[N] | checksum(XOR of IV + ciphertext)
 * ========================================================================== */

static void send_uart_frame(const uint8_t iv[16],
                            const uint8_t* ciphertext, size_t ct_len,
                            size_t original_pt_len) {
    Serial1.write(0xAA);
    Serial1.write(0x55);
    Serial1.write((original_pt_len >> 8) & 0xFF);
    Serial1.write(original_pt_len & 0xFF);
    Serial1.write(iv, 16);
    Serial1.write((ct_len >> 8) & 0xFF);
    Serial1.write(ct_len & 0xFF);
    Serial1.write(ciphertext, ct_len);

    uint8_t checksum = 0;
    for (size_t i = 0; i < 16; i++)       checksum ^= iv[i];
    for (size_t i = 0; i < ct_len; i++)   checksum ^= ciphertext[i];
    Serial1.write(checksum);
    Serial1.flush();
}

/* ============================================================================
 * ENCRYPTION PIPELINE
 *   PKCS#7 pad -> IV -> AES-128-CBC encrypt  (then, separately, UART frame)
 * Thread-safe: shared static buffers are protected by encrypt_mutex.
 * ========================================================================== */

struct Message {
    uint8_t iv[16];
    uint8_t ct[MAX_PADDED];
    size_t  ct_len;
    size_t  pt_len;
};

static Message  pending;               // encrypted, waiting for SEND_PENDING
static bool     pending_valid = false;
static uint32_t pending_id    = 0;     // ties a SEND to what the user was shown

/* Caller must hold encrypt_mutex. */
static bool encrypt_message(const uint8_t* plaintext, size_t pt_len, Message* m) {
    if (pt_len == 0 || pt_len > MAX_PLAINTEXT) return false;

    size_t padded_len = pkcs7_pad(plaintext, pt_len, m->ct, sizeof(m->ct));
    if (padded_len == 0) return false;

    generate_iv(m->iv);

    AES_ctx ctx;
    AES_init_ctx_iv(&ctx, AES_KEY, m->iv);
    AES_CBC_encrypt_buffer(&ctx, m->ct, padded_len);    // in place

    m->ct_len = padded_len;
    m->pt_len = pt_len;
    encrypt_count++;
    last_encrypt_ok = true;
    return true;
}

/* One step: used by the debug commands and raw TCP lines. */
static bool encrypt_and_send(const uint8_t* plaintext, size_t pt_len) {
    static Message m;
    mutex_enter_blocking(&encrypt_mutex);
    bool ok = encrypt_message(plaintext, pt_len, &m);
    if (ok) send_uart_frame(m.iv, m.ct, m.ct_len, m.pt_len);
    mutex_exit(&encrypt_mutex);
    return ok;
}

static void append_hex(String& out, const uint8_t* data, size_t len) {
    static const char digits[] = "0123456789ABCDEF";
    for (size_t i = 0; i < len; i++) {
        out += digits[data[i] >> 4];
        out += digits[data[i] & 0x0F];
    }
}

/* Step 1: encrypt and hold. Reply: OK:CT,<id>,<iv hex>,<ciphertext hex> */
static String encrypt_and_hold(const uint8_t* plaintext, size_t pt_len) {
    mutex_enter_blocking(&encrypt_mutex);
    pending_valid = encrypt_message(plaintext, pt_len, &pending);
    if (!pending_valid) {
        mutex_exit(&encrypt_mutex);
        return "ERROR:Encrypt failed";
    }
    pending_id = get_rand_32();

    char head[24];
    snprintf(head, sizeof(head), "OK:CT,%08lX,", (unsigned long)pending_id);
    String reply(head);
    reply.reserve(64 + 2 * pending.ct_len);
    append_hex(reply, pending.iv, 16);
    reply += ',';
    append_hex(reply, pending.ct, pending.ct_len);

    mutex_exit(&encrypt_mutex);
    return reply;
}

/* Step 2: transmit the held frame, only if the ID matches. */
static String send_pending(uint32_t id) {
    mutex_enter_blocking(&encrypt_mutex);
    bool match = pending_valid && id == pending_id;
    if (match) send_uart_frame(pending.iv, pending.ct, pending.ct_len, pending.pt_len);
    mutex_exit(&encrypt_mutex);
    return match ? "OK:SENT" : "ERROR:Stale ciphertext, encrypt again";
}

/* ============================================================================
 * Wi-Fi ACCESS POINT  (Core 0 only)
 *   The Pico creates its own network; computers join it and connect to
 *   192.168.42.1 (printed on the serial monitor).
 * ========================================================================== */

static_assert(sizeof(AP_PASSWORD) >= 9, "AP_PASSWORD needs at least 8 characters");

/* Starts the access point and TCP server; retries every 10 s if it fails. */
static void wifi_update() {
    static uint32_t last_try = 0;
    if (wifi_up) return;
    if (last_try != 0 && millis() - last_try < 10000) return;
    last_try = millis();

    serial_println("[WiFi] Starting access point...");
    WiFi.mode(WIFI_AP);
    WiFi.beginAP(AP_SSID, AP_PASSWORD);
    if (WiFi.status() != WL_CONNECTED) {
        serial_println("[WiFi] FAILED - retrying in 10 s");
        return;
    }

    snprintf(wifi_ip, sizeof(wifi_ip), "%s", WiFi.softAPIP().toString().c_str());
    tcpServer.begin();
    tcpServer.setNoDelay(true);
    wifi_up = true;

    char buf[96];
    snprintf(buf, sizeof(buf), "[WiFi] Network \"%s\" ready. Pico IP %s, TCP port %d",
             AP_SSID, wifi_ip, TCP_PORT);
    serial_println(buf);
}

/* ============================================================================
 * DEBUG COMMAND PARSER
 * Returns a response String so both Serial (USB) and TCP can share it.
 * ========================================================================== */

static int hex_char_to_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static String command_response(const String& raw) {
    String text_cmd = raw;                 // keeps the user's spaces
    while (text_cmd.endsWith("\r") || text_cmd.endsWith("\n"))
        text_cmd.remove(text_cmd.length() - 1);
    String c = text_cmd;
    c.trim();
    if (c.length() == 0) return "";

    /* ---- Simple commands ---- */
    if (c == "PING") return "PONG";

    if (c == "INFO")
        return "OK:Pico 2W AES-128-CBC bridge | UART 115200 | TCP 8080";

    if (c == "HELP")
        return "Commands: PING INFO STATUS KEY_HASH HELP ENCRYPT,text ENCRYPT_HEX,hex "
               "ENCRYPT_ONLY,hex SEND_PENDING,id";

    if (c == "STATUS") {
        char buf[160];
        const char* wifi_state = wifi_up ? "UP" : "DOWN";
        const char* ip = wifi_up ? wifi_ip : "0.0.0.0";
        snprintf(buf, sizeof(buf),
                 "OK:wifi=%s,ip=%s,encrypts=%lu,last=%s",
                 wifi_state, ip,
                 (unsigned long)encrypt_count,
                 last_encrypt_ok ? "OK" : "NONE");
        return String(buf);
    }

    if (c == "KEY_HASH") {
        /* FNV-1a 32-bit — lets you verify the Pico key matches the FPGA
         * without exposing the key itself. */
        uint32_t h = 2166136261u;
        for (int i = 0; i < 16; i++) {
            h ^= AES_KEY[i];
            h *= 16777619u;
        }
        char buf[32];
        snprintf(buf, sizeof(buf), "OK:KEYHASH=%08lX", (unsigned long)h);
        return String(buf);
    }

    /* ---- ENCRYPT_HEX,<hex>  (encrypt + send)  /  ENCRYPT_ONLY,<hex> ---- */
    bool hold = c.startsWith("ENCRYPT_ONLY,");
    if (hold || c.startsWith("ENCRYPT_HEX,")) {
        String hex = c.substring(hold ? 13 : 12);
        hex.trim();
        if (hex.length() == 0 || (hex.length() & 1))
            return "ERROR:Invalid hex";

        size_t n = hex.length() / 2;
        if (n > MAX_PLAINTEXT) return "ERROR:Too long";

        static uint8_t buf_in[MAX_PLAINTEXT];
        mutex_enter_blocking(&command_mutex);
        for (size_t i = 0; i < n; i++) {
            int hi = hex_char_to_nibble(hex[i * 2]);
            int lo = hex_char_to_nibble(hex[i * 2 + 1]);
            if (hi < 0 || lo < 0) {
                mutex_exit(&command_mutex);
                return "ERROR:Bad hex char";
            }
            buf_in[i] = (uint8_t)((hi << 4) | lo);
        }
        String reply;
        if (hold)
            reply = encrypt_and_hold(buf_in, n);
        else
            reply = encrypt_and_send(buf_in, n) ? "OK:SENT" : "ERROR:Encrypt failed";
        mutex_exit(&command_mutex);
        return reply;
    }

    /* ---- SEND_PENDING,<8 hex digit id> ---- */
    if (c.startsWith("SEND_PENDING,")) {
        String arg = c.substring(13);
        if (arg.length() != 8) return "ERROR:Bad id";
        uint32_t id = 0;
        for (int i = 0; i < 8; i++) {
            int v = hex_char_to_nibble(arg[i]);
            if (v < 0) return "ERROR:Bad id";
            id = (id << 4) | (uint32_t)v;
        }
        return send_pending(id);
    }

    /* ---- ENCRYPT,<ascii text> ---- */
    if (text_cmd.startsWith("ENCRYPT,")) {
        String text = text_cmd.substring(8);
        if (text.length() == 0) return "ERROR:Empty";
        if ((size_t)text.length() > MAX_PLAINTEXT) return "ERROR:Too long";
        return encrypt_and_send((const uint8_t*)text.c_str(), text.length())
                   ? "OK:SENT"
                   : "ERROR:Encrypt failed";
    }

    return "ERROR:UNKNOWN_COMMAND";
}

/* ============================================================================
 * CORE 1 – SERIAL COMMAND LISTENER (USB debug)
 * ========================================================================== */

void setup1() {
    while (!core0_ready) delay(10);        // wait until UART is configured
}

void loop1() {
    if (Serial.available()) {
        String cmd = Serial.readStringUntil('\n');
        String resp = command_response(cmd);
        if (resp.length() > 0) serial_println(resp.c_str());
    }
    delay(10);
}

/* ============================================================================
 * SETUP
 * ========================================================================== */

void setup() {
    pinMode(LED_BUILTIN, OUTPUT);
    digitalWrite(LED_BUILTIN, LOW);

    Serial.begin(115200);
    uint32_t start = millis();
    while (!Serial && (millis() - start) < 2000) delay(10);

    /* UART to FPGA (Serial1 on Pico = uart0, default pins GPIO0/1), 8N1 */
    Serial1.setTX(UART_TX_PIN);
    Serial1.setRX(UART_RX_PIN);
    Serial1.begin(UART_BAUD);

    serial_println("");
    serial_println("================================================");
    serial_println("  EECS 3216 – AES-128-CBC Pico 2W Firmware");
    serial_println("  Type HELP for commands");
    serial_println("================================================");

    wifi_update();
    core0_ready = true;
    serial_println("[Core 0] Ready");
}

/* ============================================================================
 * LOOP – TCP client handling on Core 0
 *   Plaintext line  -> encrypt and reply OK:encrypted
 *   "CMD:<command>" -> run debug command remotely, reply with result
 *   Every request must end with a newline.
 * ========================================================================== */

#define MAX_LINE  (2 * MAX_PLAINTEXT + 32)  // fits CMD:ENCRYPT_HEX,<hex>

/* Returns false on timeout, disconnect or an over-long line. */
static bool read_line(WiFiClient& client, String& line) {
    uint32_t start = millis();
    while (millis() - start < 2000) {
        while (client.available()) {
            char ch = (char)client.read();
            if (ch == '\n') {
                if (line.endsWith("\r")) line.remove(line.length() - 1);
                return true;
            }
            if (line.length() >= MAX_LINE) return false;
            line += ch;
        }
        if (!client.connected()) break;
        delay(1);
    }
    return false;
}

void loop() {
    heartbeat_update();
    wifi_update();

    WiFiClient client = tcpServer.accept();
    if (!client) {
        delay(10);
        return;
    }

    serial_println("[TCP] Client connected");

    String line;
    if (!read_line(client, line)) {
        client.println("ERR:incomplete_or_too_long");
    } else if (line.length() == 0) {
        client.println("ERR:empty");
    } else if (line.startsWith("CMD:")) {
        String resp = command_response(line.substring(4));
        client.println(resp.length() > 0 ? resp : String("ERR:empty_cmd"));
    } else if (line.length() > MAX_PLAINTEXT) {
        client.println("ERR:too_long");
    } else {
        bool ok = encrypt_and_send((const uint8_t*)line.c_str(), line.length());
        client.println(ok ? "OK:encrypted" : "ERR:encrypt_failed");
    }
    client.stop();
}
