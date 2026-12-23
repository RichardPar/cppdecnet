#include "decnet/http/tls.h"

#include "decnet/common/socket.h"

namespace decnet::http {

namespace {

class PlainStream : public Stream {
public:
    explicit PlainStream (int fd) : fd_ (fd) {}
    long read (char *buf, std::size_t len) override
    { return static_cast<long> (sock_recv (fd_, buf, len)); }
    long write (const char *buf, std::size_t len) override
    { return static_cast<long> (sock_send (fd_, buf, len)); }

private:
    int fd_;
};

// The web server's sockets block, with timeouts: a read or write that
// would block has timed out.
class TlsStream : public Stream {
public:
    explicit TlsStream (std::unique_ptr<tls::Session> s) : s_ (std::move (s)) {}
    ~TlsStream () override { if (s_) s_->shutdown (); }
    std::unique_ptr<tls::Session> release () override { return std::move (s_); }
    long read (char *buf, std::size_t len) override
    {
        long n = s_->read (buf, len);
        return n >= 0 ? n : -1;
    }
    long write (const char *buf, std::size_t len) override
    {
        long n = s_->write (buf, len);
        return n > 0 ? n : -1;
    }

private:
    std::unique_ptr<tls::Session> s_;
};

}   // namespace

std::unique_ptr<Stream> plain_stream (int fd)
{
    return std::make_unique<PlainStream> (fd);
}

std::unique_ptr<Stream> tls_stream (std::unique_ptr<tls::Session> s)
{
    return std::make_unique<TlsStream> (std::move (s));
}

Tls::Tls () = default;
Tls::~Tls () = default;

std::string Tls::init (const std::string &cert_in, const std::string &key_in,
                       const std::string &state_dir,
                       const std::string &common_name)
{
    std::string cert, key, why;
    if (why = tls::identity (cert_in, key_in, state_dir, common_name, cert, key);
        !why.empty ())
        return why;
    auto ctx = tls::Context::server (cert, key, { tls::multinet_alpn, "http/1.1" }, why);
    if (!ctx) return why;
    std::string ignored;
    fingerprint_ = tls::key_fingerprint (cert, ignored);
    ctx_ = std::move (ctx);
    cert_ = cert;
    return {};
}

std::unique_ptr<tls::Session> Tls::handshake (int fd)
{
    if (!ctx_) return nullptr;
    auto s = std::make_unique<tls::Session> (*ctx_, fd, true);
    if (!s->valid () || !s->handshake (10000).empty ()) return nullptr;
    return s;
}

}   // namespace decnet::http
