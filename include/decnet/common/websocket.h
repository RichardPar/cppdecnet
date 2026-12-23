// decnet/common/websocket.h -- just enough of WebSocket (RFC 6455) to carry
// Multinet through a web proxy, such as a Cloudflare tunnel, which passes
// HTTP and WebSockets but not other TLS.
//
// The caller asks for GET /multinet with Upgrade: websocket and its token
// in a DECnet-Token header.  After the 101 answer the server sends one text
// message, "OK\n" or "NO why\n", as over plain Multinet over TLS, and from
// then on both ways are binary messages carrying the Multinet byte stream.
// Message boundaries mean nothing: the stream's own frame lengths count.
//
// Each Multinet frame goes in a message of its own, so no message is over
// max_sent: far under what any proxy takes (Cloudflare's limit is on one
// request's body, 100 MB; a WebSocket's messages are each counted alone).
// A connection is never one long upload.

#ifndef DECNET_COMMON_WEBSOCKET_H
#define DECNET_COMMON_WEBSOCKET_H

#include "decnet/common/types.h"

#include <cstdint>
#include <string>
#include <vector>

namespace decnet::ws {

// Where a cppdecnet takes Multinet callers by WebSocket.
inline constexpr const char *path = "/multinet";
// The header a caller's token goes in.
inline constexpr const char *token_header = "DECnet-Token";

enum Opcode : std::uint8_t {
    continuation = 0, text = 1, binary = 2, close = 8, ping = 9, pong = 10,
};

// The Sec-WebSocket-Accept answer to a Sec-WebSocket-Key.  Empty without
// OpenSSL, which has the SHA-1.
std::string accept_key (const std::string &key);
// A new Sec-WebSocket-Key: 16 random bytes, in base64.
std::string new_key ();

// The most one message sent carries: a whole Multinet frame and its header.
inline constexpr std::size_t max_sent = 65535 + 4;

// Append one whole message to out.  A client masks what it sends (mask),
// a server does not.
void frame (Bytes &out, std::uint8_t opcode, const std::uint8_t *p,
            std::size_t n, bool mask);
inline Bytes frame (std::uint8_t opcode, const std::string &s, bool mask)
{
    Bytes b;
    frame (b, opcode, reinterpret_cast<const std::uint8_t *> (s.data ()), s.size (), mask);
    return b;
}

// Takes the bytes read from the connection, in whatever pieces they come,
// and gives back what the messages carry.
class Decoder {
public:
    // What one feed found besides data.
    struct Found {
        std::vector<Bytes> pings;   // to answer, each with a pong
        bool               closed = false;
        bool               bad = false;  // not WebSocket: drop the connection
    };

    // Text and binary messages, and their continuations, are appended to
    // data.  A message longer than max_message is bad.
    Found feed (const std::uint8_t *p, std::size_t n, Bytes &data);
    void reset () { buf_.clear (); }

    static constexpr std::size_t max_message = 1 << 20;

private:
    Bytes buf_;                     // the start of a message not yet whole
};

}   // namespace decnet::ws

#endif  // DECNET_COMMON_WEBSOCKET_H
