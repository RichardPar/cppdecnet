#include "decnet/common/websocket.h"

#include <random>

#ifdef DN_HAVE_OPENSSL
#include <openssl/evp.h>
#endif

namespace decnet::ws {

namespace {

std::string base64 (const std::uint8_t *p, std::size_t n)
{
    static const char t[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    for (std::size_t i = 0; i < n; i += 3) {
        std::uint32_t v = static_cast<std::uint32_t> (p[i]) << 16;
        if (i + 1 < n) v |= static_cast<std::uint32_t> (p[i + 1]) << 8;
        if (i + 2 < n) v |= p[i + 2];
        out += t[(v >> 18) & 63];
        out += t[(v >> 12) & 63];
        out += i + 1 < n ? t[(v >> 6) & 63] : '=';
        out += i + 2 < n ? t[v & 63] : '=';
    }
    return out;
}

// Masking keeps a confused proxy from taking our bytes for a request of its
// own; it is no secret, so any random numbers will do.
std::uint32_t mask_key ()
{
    thread_local std::mt19937 rng (std::random_device {} ());
    return static_cast<std::uint32_t> (rng ());
}

}   // namespace

std::string accept_key (const std::string &key)
{
#ifdef DN_HAVE_OPENSSL
    const std::string s = key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    unsigned char md[EVP_MAX_MD_SIZE];
    unsigned len = 0;
    if (EVP_Digest (s.data (), s.size (), md, &len, EVP_sha1 (), nullptr) != 1) return {};
    return base64 (md, len);
#else
    (void) key;
    return {};
#endif
}

std::string new_key ()
{
    std::uint8_t b[16];
    for (int i = 0; i < 16; i += 4) {
        std::uint32_t v = mask_key ();
        for (int j = 0; j < 4; ++j) b[i + j] = static_cast<std::uint8_t> (v >> (8 * j));
    }
    return base64 (b, sizeof b);
}

void frame (Bytes &out, std::uint8_t opcode, const std::uint8_t *p,
            std::size_t n, bool mask)
{
    out.push_back (static_cast<std::uint8_t> (0x80 | opcode));     // FIN
    const std::uint8_t m = mask ? 0x80 : 0;
    if (n < 126) {
        out.push_back (static_cast<std::uint8_t> (m | n));
    } else if (n < 65536) {
        out.push_back (static_cast<std::uint8_t> (m | 126));
        out.push_back (static_cast<std::uint8_t> (n >> 8));
        out.push_back (static_cast<std::uint8_t> (n));
    } else {
        out.push_back (static_cast<std::uint8_t> (m | 127));
        for (int i = 7; i >= 0; --i)
            out.push_back (static_cast<std::uint8_t> (static_cast<std::uint64_t> (n) >> (8 * i)));
    }
    if (!mask) {
        out.insert (out.end (), p, p + n);
        return;
    }
    const std::uint32_t k = mask_key ();
    const std::uint8_t key[4] = { static_cast<std::uint8_t> (k >> 24), static_cast<std::uint8_t> (k >> 16),
                                  static_cast<std::uint8_t> (k >> 8), static_cast<std::uint8_t> (k) };
    out.insert (out.end (), key, key + 4);
    for (std::size_t i = 0; i < n; ++i) out.push_back (p[i] ^ key[i & 3]);
}

Decoder::Found Decoder::feed (const std::uint8_t *p, std::size_t n, Bytes &data)
{
    Found f;
    buf_.insert (buf_.end (), p, p + n);
    std::size_t at = 0;
    for (;;) {
        const std::size_t left = buf_.size () - at;
        if (left < 2) break;
        const std::uint8_t *h = buf_.data () + at;
        const std::uint8_t op = h[0] & 0x0f;
        if (h[0] & 0x70) { f.bad = true; break; }         // no extensions agreed
        const bool masked = h[1] & 0x80;
        std::uint64_t len = h[1] & 0x7f;
        std::size_t head = 2;
        if (len == 126) {
            if (left < 4) break;
            len = (static_cast<std::uint64_t> (h[2]) << 8) | h[3];
            head = 4;
        } else if (len == 127) {
            if (left < 10) break;
            len = 0;
            for (int i = 0; i < 8; ++i) len = (len << 8) | h[2 + i];
            head = 10;
        }
        if (len > max_message) { f.bad = true; break; }
        if (masked) head += 4;
        if (left < head + len) break;
        const std::uint8_t *key = masked ? h + head - 4 : nullptr;
        const std::uint8_t *body = h + head;
        Bytes payload;
        Bytes *to = (op == text || op == binary || op == continuation) ? &data : &payload;
        const std::size_t start = to->size ();
        to->insert (to->end (), body, body + len);
        if (key)
            for (std::size_t i = 0; i < len; ++i) (*to)[start + i] ^= key[i & 3];
        if (op == ping) f.pings.push_back (std::move (payload));
        else if (op == close) f.closed = true;
        else if (op != text && op != binary && op != continuation && op != pong) f.bad = true;
        at += head + static_cast<std::size_t> (len);
        if (f.closed || f.bad) break;
    }
    buf_.erase (buf_.begin (), buf_.begin () + static_cast<std::ptrdiff_t> (at));
    return f;
}

}   // namespace decnet::ws
