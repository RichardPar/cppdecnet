// decnet/http/tls.h -- HTTPS for the monitoring and configuration pages.
//
// A connection is a Stream, plain or TLS, so the request handling does not
// care which.  The TLS itself is decnet/common/tls.h; without OpenSSL
// Tls::init says so and no HTTPS is offered.
//
// With no certificate configured, a self-signed one is made on first start
// and kept in the state directory (https-cert.pem, https-key.pem), so the
// browser's warning about it is the same one each time and can be
// accepted once.  It is also the node's identity for Multinet over TLS,
// which can share the HTTPS port: a client offering ALPN decnet-multinet
// is handed to the Multinet server instead of being served pages.

#ifndef DECNET_HTTP_TLS_H
#define DECNET_HTTP_TLS_H

#include "decnet/common/tls.h"

#include <memory>
#include <string>

namespace decnet::http {

class Stream {
public:
    virtual ~Stream () = default;
    // As recv and send: bytes moved, zero at the end, negative on error.
    virtual long read (char *buf, std::size_t len) = 0;
    virtual long write (const char *buf, std::size_t len) = 0;
    // The TLS session under it, for the connection to go on without the
    // stream; null for a plain one.
    virtual std::unique_ptr<tls::Session> release () { return nullptr; }
};

std::unique_ptr<Stream> plain_stream (int fd);
// The pages over a TLS connection already made.
std::unique_ptr<Stream> tls_stream (std::unique_ptr<tls::Session> s);

class Tls {
public:
    Tls ();
    ~Tls ();
    Tls (const Tls &) = delete;
    Tls &operator= (const Tls &) = delete;

    // Load cert and key, or with both empty, the self-signed pair in
    // state_dir, made now (for common_name) if it is not there.  Returns
    // why not, or empty.
    std::string init (const std::string &cert, const std::string &key,
                      const std::string &state_dir,
                      const std::string &common_name);

    bool ready () const noexcept { return ctx_ != nullptr; }

    // The certificate in use, and its key's fingerprint, for the log.
    const std::string &cert_path () const noexcept { return cert_; }
    const std::string &fingerprint () const noexcept { return fingerprint_; }

    // Do the TLS handshake on an accepted socket.  Null if it fails (a
    // browser that gave up, or something that is not TLS at all).
    std::unique_ptr<tls::Session> handshake (int fd);

private:
    std::unique_ptr<tls::Context> ctx_;
    std::string                   cert_, fingerprint_;
};

// Is HTTPS available in this build?
inline bool tls_available () noexcept { return tls::available (); }

}   // namespace decnet::http

#endif  // DECNET_HTTP_TLS_H
