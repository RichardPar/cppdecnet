#include "decnet/http/tls.h"

#include "decnet/common/logging.h"
#include "decnet/common/socket.h"

#include <cerrno>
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

namespace decnet::http {

// ---------------------------------------------------------------- plain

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

}   // namespace

std::unique_ptr<Stream> plain_stream (int fd)
{
    return std::make_unique<PlainStream> (fd);
}

#ifdef DN_HAVE_OPENSSL

bool tls_available () noexcept { return true; }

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

class TlsStream : public Stream {
public:
    explicit TlsStream (SSL *ssl) : ssl_ (ssl) {}
    ~TlsStream () override
    {
        SSL_shutdown (ssl_);
        SSL_free (ssl_);
    }
    long read (char *buf, std::size_t len) override
    {
        int n = SSL_read (ssl_, buf, static_cast<int> (len));
        return n > 0 ? n : (SSL_get_error (ssl_, n) == SSL_ERROR_ZERO_RETURN ? 0 : -1);
    }
    long write (const char *buf, std::size_t len) override
    {
        int n = SSL_write (ssl_, buf, static_cast<int> (len));
        return n > 0 ? n : -1;
    }

private:
    SSL *ssl_;
};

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
                                   { NID_ext_key_usage, "serverAuth" } }) {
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

}   // namespace

Tls::Tls () = default;

Tls::~Tls ()
{
    if (ctx_) SSL_CTX_free (static_cast<SSL_CTX *> (ctx_));
}

std::string Tls::init (const std::string &cert_in, const std::string &key_in,
                       const std::string &state_dir,
                       const std::string &common_name)
{
    std::string cert = cert_in, key = key_in;
    if (cert.empty ()) {
        cert = state_dir + "/https-cert.pem";
        key = state_dir + "/https-key.pem";
        std::error_code ec;
        if (!std::filesystem::exists (cert, ec) || !std::filesystem::exists (key, ec)) {
            std::filesystem::create_directories (state_dir, ec);
            if (std::string why = make_self_signed (cert, key, common_name); !why.empty ())
                return why;
            DN_INFO ("https: made a self-signed certificate, {}", cert);
        }
    }
    SSL_CTX *ctx = SSL_CTX_new (TLS_server_method ());
    if (!ctx) return ssl_error ();
    SSL_CTX_set_min_proto_version (ctx, TLS1_2_VERSION);
    if (SSL_CTX_use_certificate_chain_file (ctx, cert.c_str ()) != 1
        || SSL_CTX_use_PrivateKey_file (ctx, key.c_str (), SSL_FILETYPE_PEM) != 1
        || SSL_CTX_check_private_key (ctx) != 1) {
        std::string why = cert + ": " + ssl_error ();
        SSL_CTX_free (ctx);
        return why;
    }
    ctx_ = ctx;
    cert_ = cert;
    return {};
}

std::unique_ptr<Stream> Tls::accept (int fd)
{
    if (!ctx_) return nullptr;
    SSL *ssl = SSL_new (static_cast<SSL_CTX *> (ctx_));
    if (!ssl) return nullptr;
    SSL_set_fd (ssl, fd);
    if (SSL_accept (ssl) != 1) {
        ERR_clear_error ();
        SSL_free (ssl);
        return nullptr;
    }
    return std::make_unique<TlsStream> (ssl);
}

#else   // no OpenSSL

bool tls_available () noexcept { return false; }

Tls::Tls () = default;
Tls::~Tls () = default;

std::string Tls::init (const std::string &, const std::string &,
                       const std::string &, const std::string &)
{
    return "this decnetd was built without OpenSSL, so it cannot serve HTTPS";
}

std::unique_ptr<Stream> Tls::accept (int) { return nullptr; }

#endif

}   // namespace decnet::http
