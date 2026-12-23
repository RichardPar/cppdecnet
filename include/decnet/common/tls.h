// decnet/common/tls.h -- TLS for HTTPS and for Multinet over TLS.
//
// Needs OpenSSL at build time (DN_HAVE_OPENSSL); without it available()
// is false and every context fails to load, saying why.
//
// A node has one TLS identity: a certificate and key.  Given none, a
// self-signed pair is made on first start and kept in the state directory
// (https-cert.pem, https-key.pem).  A Multinet peer knows it by the
// fingerprint of its public key, "SHA256:" and 64 hex digits, which stays
// the same when a certificate is renewed with the same key.
//
// A Session is one connection.  It works on blocking sockets (the web
// server's) and non-blocking ones (Multinet's): on a non-blocking socket
// read and write return would_block, and wants_write says whether to wait
// for the socket to be writable rather than readable.  One thread at a
// time: OpenSSL does not allow two to use a connection at once.

#ifndef DECNET_COMMON_TLS_H
#define DECNET_COMMON_TLS_H

#include <cstddef>
#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace decnet::tls {

// Is TLS available in this build?
bool available () noexcept;

// The ALPN protocol name a Multinet over TLS client offers.
inline constexpr const char *multinet_alpn = "decnet-multinet";

// The certificate and key to use: cert and key if given, else the
// self-signed pair in state_dir, made now (for common_name) if it is not
// there.  Returns why not, or empty.
std::string identity (const std::string &cert, const std::string &key,
                      const std::string &state_dir,
                      const std::string &common_name,
                      std::string &cert_out, std::string &key_out);

// "SHA256:<hex>" for the public key in the PEM certificate at path, or
// empty and why set.
std::string key_fingerprint (const std::string &cert_path, std::string &why);

// The SHA-256 of s, as 64 hex digits; empty without OpenSSL.
std::string sha256_hex (const std::string &s);

// Is s a fingerprint as key_fingerprint writes it?  Case does not matter.
bool valid_fingerprint (const std::string &s);
// Do two fingerprints name the same key?  Case does not matter.
bool same_fingerprint (const std::string &a, const std::string &b);

class Context {
public:
    ~Context ();
    Context (const Context &) = delete;
    Context &operator= (const Context &) = delete;

    // A server context with this certificate and key.  alpn lists the
    // protocols it agrees to, in order of preference; a client offering
    // none of them gets no ALPN answer.  Null and why set if it fails.
    static std::unique_ptr<Context> server (const std::string &cert,
                                            const std::string &key,
                                            std::vector<std::string> alpn,
                                            std::string &why);
    // A client context offering alpn.  Unless verify, it does not check
    // the server's certificate chain: the caller checks its key
    // fingerprint.  With verify the chain must lead to one of this system's
    // trusted authorities, as for a web site, and Session::verify_host
    // names who it must be for.
    static std::unique_ptr<Context> client (const std::string &alpn,
                                            std::string &why, bool verify = false);

    void *raw () const noexcept { return ctx_; }

private:
    Context () = default;
    void                    *ctx_ = nullptr;        // SSL_CTX
    std::vector<std::string> alpn_;
};

class Session {
public:
    // Over fd, accepting (server) or connecting.  host, for a client, is
    // sent as the server name.
    Session (const Context &ctx, int fd, bool server,
             const std::string &host = {});
    ~Session ();
    Session (const Session &) = delete;
    Session &operator= (const Session &) = delete;

    bool valid () const noexcept { return ssl_ != nullptr; }

    // Run the handshake, waiting with poll until it is done, timeout_ms
    // passes, or stop says to give up.  Returns why it failed, or empty.
    std::string handshake (int timeout_ms,
                           const std::function<bool ()> &stop = {});

    static constexpr long would_block = -2;
    // Bytes moved, 0 at a clean end (read only), -1 on an error, or
    // would_block.
    long read (void *buf, std::size_t len);
    long write (const void *buf, std::size_t len);
    // After would_block: wait for writable (true) or readable.
    bool wants_write () const noexcept { return want_write_; }
    // Bytes read and decrypted but not yet handed out: poll will not say
    // there is anything to read while these wait.
    std::size_t pending () const;

    // Blocking with poll, on a socket of either kind: write all of s, or
    // read one line (without its newline, at most max bytes).  False on an
    // error, the end, or timeout_ms passing.  A line is read a byte at a
    // time, so nothing after it is taken from the connection.
    bool write_all (const std::string &s, int timeout_ms);
    // Read exactly n bytes, the same way.
    bool read_exact (void *buf, std::size_t n, int timeout_ms);
    // Before the handshake, on a client of a verifying context: the
    // certificate must be for host, a name or an address.
    void verify_host (const std::string &host);
    bool read_line (std::string &line, int timeout_ms, std::size_t max = 512);

    // The peer certificate's key fingerprint, or empty if it sent none.
    std::string peer_fingerprint () const;
    // The protocol ALPN agreed, or empty.
    std::string alpn () const;

    // Send the close notification, if the connection will take it now.
    void shutdown ();

private:
    // Wait for the socket as the last call asked.  False on timeout or an
    // error.
    bool wait (int ms);

    void *ssl_ = nullptr;               // SSL
    int   fd_ = -1;
    bool  want_write_ = false;
};

}   // namespace decnet::tls

#endif  // DECNET_COMMON_TLS_H
