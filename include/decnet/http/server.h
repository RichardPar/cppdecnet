// decnet/http/server.h -- the monitoring pages.
//
// Port of http.py and html.py.  Read only pages showing circuits,
// adjacencies, nodes and counters.  With HTTPS configured they, like the
// configuration pages, need a signed-in account (webconfig.cc).
//
// Page data comes from each layer's nice_read, so the pages show the same
// information NCP can read.  The server thread does socket I/O and posts a
// callback to gather data on the node thread.

#ifndef DECNET_HTTP_SERVER_H
#define DECNET_HTTP_SERVER_H

#include "decnet/common/element.h"
#include "decnet/common/socket.h"
#include "decnet/common/types.h"

#include <atomic>
#include <condition_variable>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <vector>

namespace decnet {

class Node;
class LiveConfig;
class AreaPlan;
struct Region;
#ifdef DN_WITH_DECDHCP
class DhcpTokens;
class DhcpServer;
#endif
namespace datalink { struct Admission; }
namespace tls { class Session; }

namespace http {

// One parsed request.  Enough of HTTP/1.1 to serve a browser: a method, a
// path, the query string that follows a "?", the headers, and a form body.
struct Request {
    std::string method;
    std::string path;
    std::string query;
    std::map<std::string, std::string> headers;    // names in lower case
    std::string body;
    std::string peer;           // the client, "address:port"
    bool        secure = false; // came over HTTPS, or by a Cloudflare tunnel
    bool        tunnel = false; // by a Cloudflare tunnel (cloudflared on this host)

    // The value of one query parameter, empty if it is not there.
    std::string param (const std::string &name) const;
    // A field of a form posted as application/x-www-form-urlencoded.
    std::string form (const std::string &name) const;
    std::string header (const std::string &name) const;
    std::string cookie (const std::string &name) const;
};

// Undo a URL's %xx escapes and, in form data, '+' for space.
std::string url_decode (const std::string &s, bool plus_is_space = true);

// A response, ready to write.
struct Response {
    int         status = 200;
    std::string content_type = "text/html; charset=utf-8";
    std::string body;
    std::vector<std::pair<std::string, std::string>> headers;   // extra

    // 303 See Other to location.
    static Response redirect (const std::string &location);

    Bytes encode () const;
};

class Tls;
class Stream;
class WebAccounts;
struct WebAccount;
struct Invite;
struct AddressRange;
class Sessions;
class LoginThrottle;
struct Session;

class Server : public Element {
public:
    // port is the plain HTTP port (0 for any free one, as the tests use);
    // with want_http false there is none.  https_port, if not zero, serves
    // the pages over TLS behind a sign-in, and the plain port then only
    // redirects there.
    Server (Node *node, unsigned port, unsigned https_port = 0,
            bool want_http = true);
    ~Server () override;

    void start ();
    void stop ();

    // Nothing is addressed to this element: the server's thread posts
    // CallbackWork, which dispatches itself.  Required by Element.
    void dispatch (Work &) override {}

    // The ports actually bound, which is what a test needs when it asks
    // for port 0 and lets the system choose.
    unsigned port () const noexcept { return port_; }
    unsigned https_port () const noexcept { return https_port_; }

    // Turn a request into a response without a socket.  Node thread; for
    // tests, and what the connection threads call there.
    Response serve (const Request &req);

    // Which nodes a Multinet over TLS caller giving token may be: those of
    // the web account it belongs to.  False if none.  Node thread.
    bool admit_token (const std::string &token, datalink::Admission &out) const;

    // This node's key fingerprint, for the other end of a Multinet over
    // TLS circuit to check.  Empty without HTTPS.
    std::string fingerprint () const;

private:
    void run (Socket &listener, bool secure);   // an accept loop
    void handle (Socket conn, bool secure);
    // A caller that asked for ALPN decnet-multinet: to the Multinet server
    // sharing this port.
    void hand_to_multinet (Socket conn, std::unique_ptr<tls::Session> s);
    // A caller asking for a WebSocket to ws::path: to the TLS server line,
    // if it may (over HTTPS, or from a proxy on this host).
    void hand_websocket (Socket conn, std::unique_ptr<Stream> io, const Request &req,
                         bool from_here);
    // The line another node calls this one with, giving token: by
    // WebSocket to the public name when the page came by a tunnel.
    std::string connect_line (const Request &req, const std::string &token) const;

    // Page builders.  Each returns the body of a page.
    // who is the account signed in, for the header; null with no sign-in.
    std::string index_page (const Session *who = nullptr) const;
    std::string entity_page (std::uint8_t kind, unsigned info, bool all,
                             const Session *who = nullptr) const;
    std::string files_page (const Session *who = nullptr) const;

    // The web configuration (webconfig.cc).  Every path under /config, and
    // /accounts, /invite, /login and /logout.
    Response config (const Request &req);
    Response config_page (const Request &req, Session *s,
                          const std::string &note = {},
                          const std::string &error = {});
    Response config_post (const Request &req, Session *s);
    // /accounts: the web accounts, by area.  System and zone admins.
    Response accounts_page (const Request &req, Session *s,
                            const std::string &note = {},
                            const std::string &error = {});
    Response login_page (const Request &req, const std::string &error = {});
    Response setup_page (const Request &req, const std::string &error = {});
    // A node with no address: what it is to be, once the first account
    // is made.  The answers go in Config::setup_path.
    Response wizard_page (const Request &req, Session *s, const std::string &error = {});
    Response wizard_post (const Request &req, Session *s);
    // /invite?c=CODE: making an account from an invite, signed in or not.
    Response invite (const Request &req);
    Response invite_page (const Request &req, const Invite &inv,
                          const std::string &code, const std::string &error = {});
    // The first run of count addresses in region r that nobody has: no
    // account or invite, known node, AUTOCONFIG range or DECDHCP pool.
    std::optional<AddressRange> free_block (const Region &r, unsigned count) const;
    bool can_set_up (const Request &req) const;
    // Why who may not set or remove the name of the node at id, or empty.
    std::string may_name (const WebAccount &who, Nodeid id) const;
    // The live session the request's cookie names, its role brought up to
    // date, or null.
    Session *signed_in (const Request &req);
    // With HTTPS, every page needs a signed-in account: what to send
    // instead of the page (HTTPS, the first admin, or the login), or
    // nothing when the page may be shown, with who the account signed in
    // (null when no sign-in is needed).
    std::optional<Response> sign_in_gate (const Request &req, Session *&who);

    Node             *node_;
    unsigned          port_;
    unsigned          https_port_;
    bool              want_http_;
    Socket            listener_, tls_listener_;
    std::thread       thread_, tls_thread_;
    std::atomic<bool> stopping_ { false };
    // Each connection is served on a thread of its own, so one that is slow
    // holds up nobody else: at most max_conns at once, and per_host from
    // any one address but this host's own (where cloudflared is).
    static constexpr unsigned max_conns = 32, per_host = 8;
    std::mutex                      conns_m_;
    std::condition_variable         conns_cv_;
    unsigned                        conns_ = 0;
    std::map<std::string, unsigned> conns_from_;
    std::unique_ptr<AreaPlan> plan_;    // null without an areas line

    // Web configuration: only with HTTPS.
    std::unique_ptr<Tls>           tls_;
    std::unique_ptr<LiveConfig>    live_;
    std::unique_ptr<WebAccounts>   accounts_;
    std::unique_ptr<Sessions>      sessions_;
    std::unique_ptr<LoginThrottle> throttle_;
#ifdef DN_WITH_DECDHCP
    std::unique_ptr<DhcpTokens>    dhcp_tokens_;
    std::unique_ptr<DhcpServer>    dhcp_;
#endif
};

}   // namespace decnet::http
}   // namespace decnet

#endif
