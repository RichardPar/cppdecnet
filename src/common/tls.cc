#include "decnet/common/tls.h"

#include "decnet/common/logging.h"
#include "decnet/common/socket.h"

#include <cctype>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <filesystem>

#ifdef DN_HAVE_OPENSSL
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#endif

#ifndef _WIN32
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace decnet::tls {

bool valid_fingerprint (const std::string &s)
{
    static const std::string prefix = "SHA256:";
    if (s.size () != prefix.size () + 64) return false;
    for (std::size_t i = 0; i < prefix.size (); ++i)
        if (std::toupper (static_cast<unsigned char> (s[i])) != prefix[i])
            return false;
    for (std::size_t i = prefix.size (); i < s.size (); ++i)
        if (!std::isxdigit (static_cast<unsigned char> (s[i]))) return false;
    return true;
}

bool same_fingerprint (const std::string &a, const std::string &b)
{
    if (a.size () != b.size () || a.empty ()) return false;
    for (std::size_t i = 0; i < a.size (); ++i)
        if (std::tolower (static_cast<unsigned char> (a[i]))
            != std::tolower (static_cast<unsigned char> (b[i])))
            return false;
    return true;
}

#ifdef DN_HAVE_OPENSSL

bool available () noexcept { return true; }

namespace {

std::string ssl_error ()
{
    unsigned long e = ERR_get_error ();
    if (!e) return "unknown TLS error";
    char buf[256];
    ERR_error_string_n (e, buf, sizeof buf);
    ERR_clear_error ();
    return buf;
}

std::string fingerprint_of (X509 *x)
{
    if (!x) return {};
    unsigned char *der = nullptr;
    int len = i2d_X509_PUBKEY (X509_get_X509_PUBKEY (x), &der);
    if (len <= 0) return {};
    unsigned char md[EVP_MAX_MD_SIZE];
    unsigned int mdlen = 0;
    bool ok = EVP_Digest (der, static_cast<std::size_t> (len), md, &mdlen,
                          EVP_sha256 (), nullptr) == 1;
    OPENSSL_free (der);
    if (!ok) return {};
    static const char hex[] = "0123456789abcdef";
    std::string out = "SHA256:";
    for (unsigned i = 0; i < mdlen; ++i) {
        out += hex[md[i] >> 4];
        out += hex[md[i] & 15];
    }
    return out;
}

// Make a self-signed certificate and key, ten years, for common_name.
std::string make_self_signed (const std::string &cert, const std::string &key,
                              const std::string &common_name)
{
    EVP_PKEY *pkey = EVP_EC_gen ("P-256");
    if (!pkey) return "cannot make a key: " + ssl_error ();
    X509 *x = X509_new ();
    std::string why;
    do {
        X509_set_version (x, 2);
        unsigned char serial[8];
        if (RAND_bytes (serial, sizeof serial) != 1) { why = ssl_error (); break; }
        serial[0] &= 0x7f;
        BIGNUM *bn = BN_bin2bn (serial, sizeof serial, nullptr);
        BN_to_ASN1_INTEGER (bn, X509_get_serialNumber (x));
        BN_free (bn);
        X509_gmtime_adj (X509_getm_notBefore (x), -3600);
        X509_gmtime_adj (X509_getm_notAfter (x), 3650L * 24 * 3600);
        X509_set_pubkey (x, pkey);
        X509_NAME *name = X509_get_subject_name (x);
        X509_NAME_add_entry_by_txt (name, "O", MBSTRING_ASC,
            reinterpret_cast<const unsigned char *> ("cppdecnet"), -1, -1, 0);
        X509_NAME_add_entry_by_txt (name, "CN", MBSTRING_ASC,
            reinterpret_cast<const unsigned char *> (common_name.c_str ()), -1, -1, 0);
        X509_set_issuer_name (x, name);

        char host[256] = "localhost";
#ifndef _WIN32
        ::gethostname (host, sizeof host - 1);
#endif
        std::string san = "DNS:localhost,IP:127.0.0.1,DNS:" + std::string (host);
        X509V3_CTX v3;
        X509V3_set_ctx_nodb (&v3);
        X509V3_set_ctx (&v3, x, x, nullptr, nullptr, 0);
        for (auto [nid, value] : { std::pair<int, std::string> { NID_subject_alt_name, san },
                                   { NID_basic_constraints, "critical,CA:FALSE" },
                                   { NID_ext_key_usage, "serverAuth,clientAuth" } }) {
            X509_EXTENSION *ext = X509V3_EXT_conf_nid (nullptr, &v3, nid, value.c_str ());
            if (ext) {
                X509_add_ext (x, ext, -1);
                X509_EXTENSION_free (ext);
            }
        }
        if (!X509_sign (x, pkey, EVP_sha256 ())) { why = ssl_error (); break; }

        // The key first, readable by this user only.
        FILE *kf = std::fopen (key.c_str (), "w");
        if (!kf) { why = "cannot write " + key; break; }
#ifndef _WIN32
        ::fchmod (fileno (kf), 0600);
#endif
        bool ok = PEM_write_PrivateKey (kf, pkey, nullptr, nullptr, 0, nullptr, nullptr);
        std::fclose (kf);
        if (!ok) { why = "cannot write " + key; break; }
        FILE *cf = std::fopen (cert.c_str (), "w");
        if (!cf) { why = "cannot write " + cert; break; }
        ok = PEM_write_X509 (cf, x);
        std::fclose (cf);
        if (!ok) why = "cannot write " + cert;
    } while (false);
    X509_free (x);
    EVP_PKEY_free (pkey);
    return why;
}

// ALPN on the server: the first of the context's protocols the client
// offers.
int select_alpn (SSL *, const unsigned char **out, unsigned char *outlen,
                 const unsigned char *in, unsigned int inlen, void *arg)
{
    auto *mine = static_cast<const std::vector<std::string> *> (arg);
    for (const std::string &want : *mine) {
        for (unsigned i = 0; i < inlen; ) {
            unsigned n = in[i];
            if (i + 1 + n > inlen) break;
            if (n == want.size ()
                && want.compare (0, n, reinterpret_cast<const char *> (in + i + 1), n) == 0) {
                *out = in + i + 1;
                *outlen = static_cast<unsigned char> (n);
                return SSL_TLSEXT_ERR_OK;
            }
            i += 1 + n;
        }
    }
    return SSL_TLSEXT_ERR_NOACK;
}

// A socket BIO that sends and receives as the rest of the code does:
// send never raises SIGPIPE when the peer has gone, which OpenSSL's own
// socket BIO, using write, would.
int bio_write (BIO *b, const char *buf, int len)
{
    int fd = static_cast<int> (reinterpret_cast<std::intptr_t> (BIO_get_data (b)));
    BIO_clear_retry_flags (b);
    ssize_t n = sock_send (fd, buf, static_cast<std::size_t> (len));
    if (n < 0) {
        int err = sock_errno ();
        if (sock_would_block (err) || sock_interrupted (err)) BIO_set_retry_write (b);
        return -1;
    }
    return static_cast<int> (n);
}

int bio_read (BIO *b, char *buf, int len)
{
    int fd = static_cast<int> (reinterpret_cast<std::intptr_t> (BIO_get_data (b)));
    BIO_clear_retry_flags (b);
    ssize_t n = sock_recv (fd, buf, static_cast<std::size_t> (len));
    if (n < 0) {
        int err = sock_errno ();
        if (sock_would_block (err) || sock_interrupted (err)) BIO_set_retry_read (b);
        return -1;
    }
    return static_cast<int> (n);
}

long bio_ctrl (BIO *, int cmd, long, void *)
{
    return cmd == BIO_CTRL_FLUSH ? 1 : 0;
}

int bio_create (BIO *b)
{
    BIO_set_init (b, 1);
    return 1;
}

BIO_METHOD *socket_method ()
{
    static BIO_METHOD *m = [] {
        BIO_METHOD *bm = BIO_meth_new (BIO_get_new_index () | BIO_TYPE_SOURCE_SINK,
                                       "decnet socket");
        BIO_meth_set_write (bm, bio_write);
        BIO_meth_set_read (bm, bio_read);
        BIO_meth_set_ctrl (bm, bio_ctrl);
        BIO_meth_set_create (bm, bio_create);
        return bm;
    } ();
    return m;
}

// Take whatever certificate the server shows: the caller checks its key
// fingerprint instead of a chain.
int accept_any (int, X509_STORE_CTX *) { return 1; }

}   // namespace

std::string identity (const std::string &cert_in, const std::string &key_in,
                      const std::string &state_dir,
                      const std::string &common_name,
                      std::string &cert, std::string &key)
{
    cert = cert_in;
    key = key_in;
    if (!cert.empty ()) return {};
    cert = state_dir + "/https-cert.pem";
    key = state_dir + "/https-key.pem";
    std::error_code ec;
    if (std::filesystem::exists (cert, ec) && std::filesystem::exists (key, ec))
        return {};
    std::filesystem::create_directories (state_dir, ec);
    if (std::string why = make_self_signed (cert, key, common_name); !why.empty ())
        return why;
    DN_INFO ("tls: made a self-signed certificate, {}", cert);
    return {};
}

std::string sha256_hex (const std::string &s)
{
    unsigned char md[EVP_MAX_MD_SIZE];
    unsigned int mdlen = 0;
    if (EVP_Digest (s.data (), s.size (), md, &mdlen, EVP_sha256 (), nullptr) != 1)
        return {};
    static const char hex[] = "0123456789abcdef";
    std::string out;
    for (unsigned i = 0; i < mdlen; ++i) {
        out += hex[md[i] >> 4];
        out += hex[md[i] & 15];
    }
    return out;
}

std::string key_fingerprint (const std::string &cert_path, std::string &why)
{
    FILE *f = std::fopen (cert_path.c_str (), "r");
    if (!f) { why = "cannot read " + cert_path; return {}; }
    X509 *x = PEM_read_X509 (f, nullptr, nullptr, nullptr);
    std::fclose (f);
    if (!x) { why = cert_path + ": " + ssl_error (); return {}; }
    std::string fp = fingerprint_of (x);
    X509_free (x);
    if (fp.empty ()) why = cert_path + ": cannot read its key";
    return fp;
}

Context::~Context ()
{
    if (ctx_) SSL_CTX_free (static_cast<SSL_CTX *> (ctx_));
}

std::unique_ptr<Context> Context::server (const std::string &cert,
                                          const std::string &key,
                                          std::vector<std::string> alpn,
                                          std::string &why)
{
    SSL_CTX *ctx = SSL_CTX_new (TLS_server_method ());
    if (!ctx) { why = ssl_error (); return nullptr; }
    SSL_CTX_set_min_proto_version (ctx, TLS1_2_VERSION);
    SSL_CTX_set_options (ctx, SSL_OP_NO_RENEGOTIATION);
    if (SSL_CTX_use_certificate_chain_file (ctx, cert.c_str ()) != 1
        || SSL_CTX_use_PrivateKey_file (ctx, key.c_str (), SSL_FILETYPE_PEM) != 1
        || SSL_CTX_check_private_key (ctx) != 1) {
        why = cert + ": " + ssl_error ();
        SSL_CTX_free (ctx);
        return nullptr;
    }
    std::unique_ptr<Context> c (new Context);
    c->ctx_ = ctx;
    c->alpn_ = std::move (alpn);
    if (!c->alpn_.empty ())
        SSL_CTX_set_alpn_select_cb (ctx, select_alpn, &c->alpn_);
    return c;
}

std::unique_ptr<Context> Context::client (const std::string &alpn,
                                          std::string &why, bool verify)
{
    SSL_CTX *ctx = SSL_CTX_new (TLS_client_method ());
    if (!ctx) { why = ssl_error (); return nullptr; }
    SSL_CTX_set_min_proto_version (ctx, TLS1_2_VERSION);
    SSL_CTX_set_options (ctx, SSL_OP_NO_RENEGOTIATION);
    if (verify) {
        // As a browser would: the system's authorities, and the name.
        if (SSL_CTX_set_default_verify_paths (ctx) != 1) {
            why = "cannot load this system's trusted certificates: " + ssl_error ();
            SSL_CTX_free (ctx);
            return nullptr;
        }
        SSL_CTX_set_verify (ctx, SSL_VERIFY_PEER, nullptr);
    } else {
        // The fingerprint is the check; the chain is not.
        SSL_CTX_set_verify (ctx, SSL_VERIFY_PEER, accept_any);
    }
    std::string wire;
    wire += static_cast<char> (alpn.size ());
    wire += alpn;
    if (SSL_CTX_set_alpn_protos (ctx, reinterpret_cast<const unsigned char *> (wire.data ()),
                                 static_cast<unsigned> (wire.size ())) != 0) {
        why = "cannot set ALPN";
        SSL_CTX_free (ctx);
        return nullptr;
    }
    std::unique_ptr<Context> c (new Context);
    c->ctx_ = ctx;
    return c;
}

Session::Session (const Context &ctx, int fd, bool server, const std::string &host)
    : fd_ (fd)
{
    SSL *ssl = SSL_new (static_cast<SSL_CTX *> (ctx.raw ()));
    if (!ssl) return;
    BIO *bio = BIO_new (socket_method ());
    if (!bio) {
        SSL_free (ssl);
        return;
    }
    BIO_set_data (bio, reinterpret_cast<void *> (static_cast<std::intptr_t> (fd)));
    SSL_set_bio (ssl, bio, bio);
    SSL_set_mode (ssl, SSL_MODE_ENABLE_PARTIAL_WRITE
                     | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
    if (server) SSL_set_accept_state (ssl);
    else {
        SSL_set_connect_state (ssl);
        if (!host.empty ())   // SSL_set_tlsext_host_name, without its C cast
            SSL_ctrl (ssl, SSL_CTRL_SET_TLSEXT_HOSTNAME, TLSEXT_NAMETYPE_host_name,
                      const_cast<char *> (host.c_str ()));
    }
    ssl_ = ssl;
}

Session::~Session ()
{
    if (ssl_) SSL_free (static_cast<SSL *> (ssl_));
}

void Session::verify_host (const std::string &host)
{
    if (!ssl_) return;
    X509_VERIFY_PARAM *p = SSL_get0_param (static_cast<SSL *> (ssl_));
    // An address is checked as one; anything else is a name.
    if (X509_VERIFY_PARAM_set1_ip_asc (p, host.c_str ()) != 1)
        SSL_set1_host (static_cast<SSL *> (ssl_), host.c_str ());
}

bool Session::wait (int ms)
{
    if (ms <= 0) return false;
    PollResult p = poll_socket (fd_, !want_write_, want_write_, ms);
    return !p.error && !p.timeout;
}

std::string Session::handshake (int timeout_ms, const std::function<bool ()> &stop)
{
    if (!ssl_) return "cannot make a TLS connection";
    SSL *ssl = static_cast<SSL *> (ssl_);
    using clock = std::chrono::steady_clock;
    const auto deadline = clock::now () + std::chrono::milliseconds (timeout_ms);
    for (;;) {
        ERR_clear_error ();
        int r = SSL_do_handshake (ssl);
        if (r == 1) return {};
        int e = SSL_get_error (ssl, r);
        if (e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE) {
            std::string why = e == SSL_ERROR_SSL ? ssl_error ()
                                                 : "connection closed in the TLS handshake";
            ERR_clear_error ();
            return why;
        }
        want_write_ = e == SSL_ERROR_WANT_WRITE;
        // In short steps, to notice a stop.
        for (;;) {
            if (stop && stop ()) return "stopped";
            auto left = std::chrono::duration_cast<std::chrono::milliseconds> (
                deadline - clock::now ()).count ();
            if (left <= 0) return "TLS handshake timed out";
            PollResult p = poll_socket (fd_, !want_write_, want_write_,
                                        static_cast<int> (std::min<long long> (left, 50)));
            if (p.error && !p.readable) return "connection failed in the TLS handshake";
            if (!p.timeout) break;
        }
    }
}

long Session::read (void *buf, std::size_t len)
{
    SSL *ssl = static_cast<SSL *> (ssl_);
    ERR_clear_error ();
    int n = SSL_read (ssl, buf, static_cast<int> (len));
    if (n > 0) return n;
    want_write_ = false;
    switch (SSL_get_error (ssl, n)) {
    case SSL_ERROR_ZERO_RETURN: return 0;
    case SSL_ERROR_WANT_READ:   return would_block;
    case SSL_ERROR_WANT_WRITE:  want_write_ = true; return would_block;
    case SSL_ERROR_SYSCALL: {
        int err = sock_errno ();
        ERR_clear_error ();
        if (n == 0) return 0;               // the peer closed without notice
        if (sock_would_block (err) || sock_interrupted (err)) return would_block;
        return -1;
    }
    default:
        ERR_clear_error ();
        return -1;
    }
}

long Session::write (const void *buf, std::size_t len)
{
    SSL *ssl = static_cast<SSL *> (ssl_);
    if (len == 0) return 0;
    ERR_clear_error ();
    int n = SSL_write (ssl, buf, static_cast<int> (len));
    if (n > 0) return n;
    want_write_ = false;
    switch (SSL_get_error (ssl, n)) {
    case SSL_ERROR_WANT_WRITE:  want_write_ = true; return would_block;
    case SSL_ERROR_WANT_READ:   return would_block;
    case SSL_ERROR_SYSCALL: {
        int err = sock_errno ();
        ERR_clear_error ();
        if (sock_would_block (err) || sock_interrupted (err)) {
            want_write_ = true;
            return would_block;
        }
        return -1;
    }
    default:
        ERR_clear_error ();
        return -1;
    }
}

std::size_t Session::pending () const
{
    return ssl_ ? static_cast<std::size_t> (SSL_pending (static_cast<SSL *> (ssl_))) : 0;
}

bool Session::write_all (const std::string &s, int timeout_ms)
{
    using clock = std::chrono::steady_clock;
    const auto deadline = clock::now () + std::chrono::milliseconds (timeout_ms);
    std::size_t at = 0;
    while (at < s.size ()) {
        long n = write (s.data () + at, s.size () - at);
        if (n > 0) { at += static_cast<std::size_t> (n); continue; }
        if (n != would_block) return false;
        auto left = std::chrono::duration_cast<std::chrono::milliseconds> (
            deadline - clock::now ()).count ();
        if (!wait (static_cast<int> (left))) return false;
    }
    return true;
}

bool Session::read_exact (void *buf, std::size_t n, int timeout_ms)
{
    using clock = std::chrono::steady_clock;
    const auto deadline = clock::now () + std::chrono::milliseconds (timeout_ms);
    auto *p = static_cast<char *> (buf);
    std::size_t at = 0;
    while (at < n) {
        long r = read (p + at, n - at);
        if (r > 0) { at += static_cast<std::size_t> (r); continue; }
        if (r != would_block) return false;
        auto left = std::chrono::duration_cast<std::chrono::milliseconds> (
            deadline - clock::now ()).count ();
        if (!wait (static_cast<int> (left))) return false;
    }
    return true;
}

bool Session::read_line (std::string &line, int timeout_ms, std::size_t max)
{
    using clock = std::chrono::steady_clock;
    const auto deadline = clock::now () + std::chrono::milliseconds (timeout_ms);
    line.clear ();
    for (;;) {
        char c;
        long n = read (&c, 1);
        if (n == 1) {
            if (c == '\n') {
                if (!line.empty () && line.back () == '\r') line.pop_back ();
                return true;
            }
            if (line.size () >= max) return false;
            line += c;
            continue;
        }
        if (n != would_block) return false;
        auto left = std::chrono::duration_cast<std::chrono::milliseconds> (
            deadline - clock::now ()).count ();
        if (!wait (static_cast<int> (left))) return false;
    }
}

std::string Session::peer_fingerprint () const
{
    if (!ssl_) return {};
    X509 *x = SSL_get1_peer_certificate (static_cast<SSL *> (ssl_));
    std::string fp = fingerprint_of (x);
    X509_free (x);
    return fp;
}

std::string Session::alpn () const
{
    if (!ssl_) return {};
    const unsigned char *p = nullptr;
    unsigned int n = 0;
    SSL_get0_alpn_selected (static_cast<SSL *> (ssl_), &p, &n);
    return p ? std::string (reinterpret_cast<const char *> (p), n) : std::string ();
}

void Session::shutdown ()
{
    if (!ssl_) return;
    ERR_clear_error ();
    SSL_shutdown (static_cast<SSL *> (ssl_));
    ERR_clear_error ();
}

#else   // no OpenSSL

bool available () noexcept { return false; }

namespace {
const char *no_tls = "this decnetd was built without OpenSSL, so it has no TLS";
}

std::string identity (const std::string &, const std::string &,
                      const std::string &, const std::string &,
                      std::string &, std::string &)
{
    return no_tls;
}

std::string sha256_hex (const std::string &) { return {}; }

std::string key_fingerprint (const std::string &, std::string &why)
{
    why = no_tls;
    return {};
}

Context::~Context () = default;

std::unique_ptr<Context> Context::server (const std::string &, const std::string &,
                                          std::vector<std::string>, std::string &why)
{
    why = no_tls;
    return nullptr;
}

std::unique_ptr<Context> Context::client (const std::string &, std::string &why, bool)
{
    why = no_tls;
    return nullptr;
}

Session::Session (const Context &, int fd, bool, const std::string &) : fd_ (fd) {}
Session::~Session () = default;
bool Session::wait (int) { return false; }
std::string Session::handshake (int, const std::function<bool ()> &) { return no_tls; }
long Session::read (void *, std::size_t) { return -1; }
long Session::write (const void *, std::size_t) { return -1; }
std::size_t Session::pending () const { return 0; }
bool Session::write_all (const std::string &, int) { return false; }
bool Session::read_line (std::string &, int, std::size_t) { return false; }
bool Session::read_exact (void *, std::size_t, int) { return false; }
void Session::verify_host (const std::string &) {}
std::string Session::peer_fingerprint () const { return {}; }
std::string Session::alpn () const { return {}; }
void Session::shutdown () {}

#endif

}   // namespace decnet::tls
