// Multinet over TLS: a connect circuit with --tls calls a server line with
// --tls, which makes a circuit for each caller (MUL-0, ...).  The caller
// checks the server's key fingerprint and gives a token from one of its
// web accounts; the server lets in only nodes that account covers.  On the
// HTTPS port the server shares the web server's listener.

#include "harness.h"

#include "decnet/common/socket.h"
#include "decnet/common/tls.h"
#include "decnet/common/websocket.h"
#include "decnet/config.h"
#include "decnet/datalink/datalink.h"
#include "decnet/datalink/multinet.h"
#include "decnet/node.h"
#include "decnet/routing/routing.h"
#include "decnet/routing/ptp.h"
#include "decnet/routing/l1router.h"

#include <cctype>
#include <chrono>
#include <deque>
#include <filesystem>
#include <fstream>
#include <future>
#include <set>
#include <stdexcept>
#include <thread>

#ifndef _WIN32
#include <unistd.h>
#endif

using namespace decnet;
namespace fs = std::filesystem;

namespace {

// A Node keeps a reference to its Config: the test's must outlive it.
const Config &keep (Config c)
{
    static std::deque<Config> kept;
    kept.push_back (std::move (c));
    return kept.back ();
}

std::uint16_t free_port ()
{
    SourceAddress any ("127.0.0.1", 0);
    Socket s = any.create_server ();
    if (!s) throw std::runtime_error ("cannot find a free port");
    sockaddr_storage sa {};
    socklen_t len = sizeof sa;
    ::getsockname (s.fd (), reinterpret_cast<sockaddr *> (&sa), &len);
    return ntohs (reinterpret_cast<sockaddr_in *> (&sa)->sin_port);
}

template <typename P>
bool wait_until (P pred, std::chrono::milliseconds timeout = std::chrono::seconds (15))
{
    auto deadline = std::chrono::steady_clock::now () + timeout;
    while (std::chrono::steady_clock::now () < deadline) {
        if (pred ()) return true;
        std::this_thread::sleep_for (std::chrono::milliseconds (20));
    }
    return pred ();
}

template <typename F>
auto on_node (Node &n, F fn) -> decltype (fn ())
{
    using R = decltype (fn ());
    auto p = std::make_shared<std::promise<R>> ();
    auto f = p->get_future ();
    n.add_work (std::make_unique<CallbackWork> ([p, fn] { p->set_value (fn ()); }));
    if (f.wait_for (std::chrono::seconds (5)) != std::future_status::ready)
        throw std::runtime_error ("node thread did not answer");
    return f.get ();
}

// The router's adjacencies: node number to circuit name.
std::map<unsigned, std::string> adjacencies (Node &n)
{
    return on_node (n, [&n] {
        std::map<unsigned, std::string> m;
        for (const auto &[id, adj] : n.routing ()->adjacencies ())
            m[adj->nodeid ().tid ()] = adj->circuit () ? adj->circuit ()->name () : "";
        return m;
    });
}

struct TempDir {
    fs::path path;
    TempDir ()
    {
        path = fs::temp_directory_path ()
             / ("dntls-" + std::to_string (::getpid ()) + "-"
                + std::to_string (std::chrono::steady_clock::now ()
                                      .time_since_epoch ().count ()));
        fs::create_directories (path);
    }
    ~TempDir () { std::error_code ec; fs::remove_all (path, ec); }
    std::string str () const { return path.string (); }
};

const std::string bob_token = "0123456789abcdef0123456789abcdef";

// A router, 1.1, with web accounts in dir: BOB, a user with 1.100-1.200,
// whose token is bob_token.  HTTPS, and with it the TLS server, on
// https_port.  Returns the router's fingerprint in fp.
std::unique_ptr<Node> make_router (const TempDir &dir, std::uint16_t https_port,
                                   std::string &fp)
{
    {
        std::ofstream f (dir.path / "web-users");
        f << "BOSS system $y$x\n"
          << "BOB user $y$x 1.100-1.200 token=0123:"
          << tls::sha256_hex (bob_token) << "\n";
    }
    std::string cert, key, why;
    why = tls::identity ("", "", dir.str (), "RTR", cert, key);
    if (!why.empty ()) throw std::runtime_error (why);
    fp = tls::key_fingerprint (cert, why);
    Config cfg = Config::from_string (
        "routing 1.1 --type l1router\nnode 1.1 RTR\n"
        "http --https-port " + std::to_string (https_port) + " --state " + dir.str () + "\n"
        "circuit mul Multinet 127.0.0.1::server --tls --t3 2\n");
    return std::make_unique<Node> (keep (std::move (cfg)));
}

// An endnode 1.<tid> calling the router.
std::unique_ptr<Node> make_caller (unsigned tid, std::uint16_t port,
                                   const std::string &fp, const std::string &token)
{
    std::string id = "1." + std::to_string (tid);
    Config cfg = Config::from_string (
        "routing " + id + " --type endnode\nnode " + id + " END\nnode 1.1 RTR\n"
        "circuit mul-0 Multinet 127.0.0.1:" + std::to_string (port)
        + ":connect --tls --tls-peer " + fp + " --token " + token + " --t3 2\n");
    return std::make_unique<Node> (keep (std::move (cfg)));
}

bool caller_up (Node &n) { return n.routing ()->adjacency_count () >= 1; }

// The same, by WebSocket to the HTTPS port, the fingerprint still checked.
std::unique_ptr<Node> make_ws_caller (unsigned tid, std::uint16_t port,
                                      const std::string &fp, const std::string &token)
{
    std::string id = "1." + std::to_string (tid);
    Config cfg = Config::from_string (
        "routing " + id + " --type endnode\nnode " + id + " END\nnode 1.1 RTR\n"
        "circuit mul-0 Multinet localhost:" + std::to_string (port)
        + ":connect --tls --websocket --tls-peer " + fp + " --token " + token + " --t3 2\n");
    return std::make_unique<Node> (keep (std::move (cfg)));
}

}   // namespace

// ---------------------------------------------------------------- config

DN_TEST (multls, the_options_are_checked)
{
    const std::string fp = "SHA256:" + std::string (64, 'a');
    const std::string head = "routing 1.5 --type endnode\nnode 1.5 END\n";
    // A connect circuit needs the other node's fingerprint and a token.
    Config ok = Config::from_string (
        head + "circuit c Multinet h::connect --tls --tls-peer " + fp + " --token t\n");
    DN_ASSERT (ok.circuits ().front ().tls);
    DN_ASSERT_EQ (datalink::MultinetDevice::from (ok.circuits ().front ()).dest_port, 443);
    DN_ASSERT_THROWS (std::exception, Config::from_string (
        head + "circuit c Multinet h:443:connect --tls --token t\n"));
    DN_ASSERT_THROWS (std::exception, Config::from_string (
        head + "circuit c Multinet h:443:connect --tls --tls-peer SHA256:12 --token t\n"));
    DN_ASSERT_THROWS (std::exception, Config::from_string (
        head + "circuit c Multinet h:443:connect --tls --tls-peer " + fp + "\n"));
    // Only connect and server: the answering end makes a circuit per caller.
    DN_ASSERT_THROWS (std::exception, Config::from_string (
        head + "circuit c Multinet h:443:listen --tls\n"));
    DN_ASSERT_THROWS (std::exception, Config::from_string (
        head + "circuit c Multinet h:443 --tls\n"));
    DN_ASSERT_THROWS (std::exception, Config::from_string (
        head + "circuit c Ethernet eth0 --tls\n"));
    DN_ASSERT_THROWS (std::exception, Config::from_string (
        head + "circuit c Multinet h:443:connect --token t\n"));
    // A server checks tokens against the web accounts, so needs HTTPS.
    DN_ASSERT_THROWS (std::exception, Config::from_string (
        "routing 1.1 --type l1router\nnode 1.1 RTR\n"
        "circuit mul Multinet :443:server --tls\n"));
    const std::string rtr = "routing 1.1 --type l1router\nnode 1.1 RTR\n"
                            "http --https-port 8443 --state /tmp/x\n";
    Config srv = Config::from_string (rtr + "circuit mul Multinet :8443:server --tls\n");
    DN_ASSERT (srv.circuits ().front ().tls);
    // It is on the HTTPS port: left out, it is that; another is an error.
    for (const char *dev : { ":server", "::server", "127.0.0.1::server" }) {
        Config c = Config::from_string (rtr + "circuit mul Multinet " + dev + " --tls\n");
        DN_ASSERT_EQ (datalink::MultinetDevice::from (c.circuits ().front ()).source_port, 8443);
    }
    DN_ASSERT_THROWS (std::exception, Config::from_string (
        rtr + "circuit mul Multinet :9000:server --tls\n"));
}

DN_TEST (multls, fingerprints)
{
    TempDir d;
    std::string cert, key, why;
    DN_ASSERT (tls::identity ("", "", d.str (), "X", cert, key).empty ());
    std::string fp = tls::key_fingerprint (cert, why);
    DN_ASSERT (tls::valid_fingerprint (fp));
    // The same key the next time.
    DN_ASSERT (tls::identity ("", "", d.str (), "X", cert, key).empty ());
    DN_ASSERT_EQ (tls::key_fingerprint (cert, why), fp);
    std::string upper = fp;
    for (char &c : upper) c = static_cast<char> (std::toupper (static_cast<unsigned char> (c)));
    DN_ASSERT (tls::same_fingerprint (fp, upper));
    DN_ASSERT (!tls::same_fingerprint (fp, "SHA256:" + std::string (64, '0')));
}

DN_TEST (multls, the_websocket_option_is_checked)
{
    const std::string head = "routing 1.5 --type endnode\nnode 1.5 END\n";
    // Through a web proxy the certificate is the proxy's: no fingerprint.
    Config ok = Config::from_string (
        head + "circuit c Multinet decnet.example.org::connect --tls --websocket --token t\n");
    DN_ASSERT (ok.circuits ().front ().websocket);
    DN_ASSERT_EQ (datalink::MultinetDevice::from (ok.circuits ().front ()).dest_port, 443);
    DN_ASSERT_THROWS (std::exception, Config::from_string (
        head + "circuit c Multinet h::connect --websocket --token t\n"));
    DN_ASSERT_THROWS (std::exception, Config::from_string (
        head + "circuit c Multinet h::connect --tls --websocket\n"));
    DN_ASSERT_THROWS (std::exception, Config::from_string (
        head + "circuit c Multinet h::connect --tls --websocket --tls-peer SHA256:12 --token t\n"));
    DN_ASSERT_THROWS (std::exception, Config::from_string (
        "routing 1.1 --type l1router\nnode 1.1 RTR\nhttp --https-port 8443 --state /tmp/x\n"
        "circuit mul Multinet :server --tls --websocket\n"));
}

DN_TEST (multls, websocket_messages)
{
    // RFC 6455's own example.
    DN_ASSERT_EQ (ws::accept_key ("dGhlIHNhbXBsZSBub25jZQ=="),
                  std::string ("s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));
    DN_ASSERT_EQ (ws::new_key ().size (), std::size_t (24));
    // Every length form, masked and not, fed a byte at a time or at once.
    for (std::size_t n : { std::size_t (0), std::size_t (125), std::size_t (126),
                           std::size_t (65535), ws::max_sent }) {
        for (bool mask : { false, true }) {
            Bytes msg (n);
            for (std::size_t i = 0; i < n; ++i) msg[i] = static_cast<std::uint8_t> (i * 7);
            Bytes wire;
            ws::frame (wire, ws::binary, msg.data (), msg.size (), mask);
            ws::frame (wire, ws::ping, msg.data (), std::min<std::size_t> (n, 100), mask);
            ws::frame (wire, ws::binary, msg.data (), msg.size (), mask);
            ws::Decoder d;
            Bytes got;
            std::size_t pings = 0;
            const std::size_t step = n < 200 ? 1 : 4093;
            for (std::size_t at = 0; at < wire.size (); at += step) {
                auto f = d.feed (wire.data () + at, std::min (step, wire.size () - at), got);
                DN_ASSERT (!f.bad && !f.closed);
                pings += f.pings.size ();
            }
            DN_ASSERT_EQ (pings, std::size_t (1));
            Bytes want = msg;
            want.insert (want.end (), msg.begin (), msg.end ());
            DN_ASSERT (got == want);
        }
    }
    ws::Decoder d;
    Bytes got;
    Bytes close = ws::frame (ws::close, std::string (), false);
    DN_ASSERT (d.feed (close.data (), close.size (), got).closed);
    ws::Decoder e;
    const std::uint8_t reserved[] = { 0xc2, 0x00 };    // an extension never agreed
    DN_ASSERT (e.feed (reserved, sizeof reserved, got).bad);
    ws::Decoder big;
    const std::uint8_t huge[] = { 0x82, 0x7f, 0, 0, 0, 1, 0, 0, 0, 0 };
    DN_ASSERT (big.feed (huge, sizeof huge, got).bad);
}

// ------------------------------------------------------------ connections

DN_TEST (multls, a_caller_by_websocket_comes_up_and_a_wrong_token_does_not)
{
    TempDir d;
    std::uint16_t port = free_port ();
    std::string fp;
    auto r = make_router (d, port, fp);
    auto e = make_ws_caller (130, port, fp, bob_token);
    auto bad = make_ws_caller (131, port, fp, "not-a-token");
    r->start (); e->start (); bad->start ();
    DN_ASSERT (wait_until ([&] { return adjacencies (*r).count (130) == 1; }));
    DN_ASSERT (wait_until ([&] { return on_node (*e, [&] { return caller_up (*e); }); }));
    const std::string name = adjacencies (*r)[130];
    DN_ASSERT_EQ (on_node (*r, [&] {
        const datalink::Datalink *dl = r->datalink ()->circuit (name);
        return dl && dl->admission () ? dl->admission ()->account : std::string ();
    }), std::string ("BOB"));
    DN_ASSERT (!wait_until ([&] { return adjacencies (*r).count (131) == 1; },
                            std::chrono::seconds (3)));
    bad->stop (); e->stop (); r->stop ();
}

DN_TEST (multls, a_caller_in_its_range_comes_up_on_its_own_circuit)
{
    TempDir d;
    std::uint16_t port = free_port ();
    std::string fp;
    auto r = make_router (d, port, fp);
    auto e = make_caller (120, port, fp, bob_token);
    r->start (); e->start ();
    DN_ASSERT (wait_until ([&] { return adjacencies (*r).count (120) == 1; }));
    DN_ASSERT_EQ (adjacencies (*r)[120], std::string ("MUL-0"));
    DN_ASSERT (wait_until ([&] { return on_node (*e, [&] { return caller_up (*e); }); }));
    // The circuit knows whose token it came in on, for the pages to show.
    DN_ASSERT_EQ (on_node (*r, [&] {
        const datalink::Datalink *dl = r->datalink ()->circuit ("MUL-0");
        return dl && dl->admission () ? dl->admission ()->account : std::string ();
    }), std::string ("BOB"));
    e->stop (); r->stop ();
}

DN_TEST (multls, the_https_port_carries_both_pages_and_multinet)
{
    TempDir d;
    std::uint16_t https = free_port ();
    std::string fp;
    auto r = make_router (d, https, fp);
    auto e = make_caller (150, https, fp, bob_token);
    r->start (); e->start ();
    DN_ASSERT (wait_until ([&] { return adjacencies (*r).count (150) == 1; }));
    DN_ASSERT_EQ (adjacencies (*r)[150], std::string ("MUL-0"));

    // A browser on the same port still gets the pages: here the sign-in.
    std::string why;
    auto ctx = tls::Context::client ("http/1.1", why);
    DN_ASSERT (ctx != nullptr);
    HostAddress to ("127.0.0.1", https);
    Socket s = create_connection (to, SourceAddress ("", 0));
    DN_ASSERT (s.valid ());
    DN_ASSERT (!poll_socket (s.fd (), false, true, 5000).timeout);
    tls::Session ts (*ctx, s.fd (), false);
    DN_ASSERT (ts.handshake (5000).empty ());
    DN_ASSERT (ts.write_all ("GET / HTTP/1.1\r\nHost: localhost\r\n\r\n", 5000));
    std::string line;
    DN_ASSERT (ts.read_line (line, 5000));
    DN_ASSERT (line.find ("303") != std::string::npos);
    e->stop (); r->stop ();
}

DN_TEST (multls, a_caller_outside_the_tokens_range_is_refused)
{
    TempDir d;
    std::uint16_t port = free_port ();
    std::string fp;
    auto r = make_router (d, port, fp);
    auto e = make_caller (300, port, fp, bob_token);       // BOB has 1.100-1.200
    r->start (); e->start ();
    DN_ASSERT (!wait_until ([&] { return adjacencies (*r).count (300) == 1; },
                            std::chrono::seconds (5)));
    e->stop (); r->stop ();
}

DN_TEST (multls, a_wrong_token_or_fingerprint_gets_nowhere)
{
    TempDir d;
    std::uint16_t port = free_port ();
    std::string fp;
    auto r = make_router (d, port, fp);
    auto bad_token = make_caller (120, port, fp, "not-a-token");
    auto bad_peer = make_caller (121, port, "SHA256:" + std::string (64, '0'), bob_token);
    r->start (); bad_token->start (); bad_peer->start ();
    DN_ASSERT (!wait_until ([&] { return !adjacencies (*r).empty (); },
                            std::chrono::seconds (5)));
    DN_ASSERT (on_node (*r, [&] { return r->routing ()->circuits ().empty (); }));
    bad_peer->stop (); bad_token->stop (); r->stop ();
}

// ------------------------------------------------ a user's LAN, routed

namespace {

routing::Adjacency *hop (Node &n, Nodeid dest)
{
    auto *r = dynamic_cast<routing::L1Router *> (n.routing ());
    return r ? r->next_hop (dest) : nullptr;
}

bool hop_is (Node &n, Nodeid dest, Nodeid via)
{
    return on_node (n, [&] {
        routing::Adjacency *a = hop (n, dest);
        return a && a->nodeid () == via;
    });
}

}   // namespace

// The backbone, an area router in area 1, takes a user's level 1 router of
// area 16 by its token, and routes to the nodes behind it that the user was
// given; the router takes the backbone as its way out of the area.
DN_TEST (multls, a_users_router_from_another_area_is_routed_for)
{
    TempDir d;
    std::uint16_t https = free_port (), lan = free_port ();
    {
        std::ofstream f (d.path / "web-users");
        f << "BOSS system $y$x\n"
          << "ANNA user $y$x 16.1-16.10 token=0123:"
          << tls::sha256_hex (bob_token) << "\n";
    }
    std::string cert, key, why;
    why = tls::identity ("", "", d.str (), "HUB", cert, key);
    DN_ASSERT (why.empty ());
    std::string fp = tls::key_fingerprint (cert, why);
    auto hub = std::make_unique<Node> (keep (Config::from_string (
        "routing 1.1 --type l2router\nnode 1.1 HUB\n"
        "http --https-port " + std::to_string (https) + " --state " + d.str () + "\n"
        "circuit mul Multinet 127.0.0.1::server --tls --t3 2\n")));
    // ANNA's router, 16.1, with two machines behind it on circuits of their
    // own: 16.2, which is hers, and 16.50, which is not.
    auto pi = std::make_unique<Node> (keep (Config::from_string (
        "routing 16.1 --type l1router\nnode 16.1 MYPI\n"
        "circuit hub Multinet 127.0.0.1:" + std::to_string (https)
        + ":connect --tls --tls-peer " + fp + " --token " + bob_token + " --t3 2\n"
        "circuit lan Multinet 127.0.0.1:" + std::to_string (lan) + ":server --t3 2\n")));
    auto vax = std::make_unique<Node> (keep (Config::from_string (
        "routing 16.2 --type endnode\nnode 16.2 VAX1\n"
        "circuit pi Multinet 127.0.0.1:" + std::to_string (lan) + ":connect --t3 2\n")));
    auto other = std::make_unique<Node> (keep (Config::from_string (
        "routing 16.50 --type endnode\nnode 16.50 OTHER\n"
        "circuit pi Multinet 127.0.0.1:" + std::to_string (lan) + ":connect --t3 2\n")));
    hub->start (); pi->start (); vax->start (); other->start ();

    const Nodeid hub_id (1, 1), pi_id (16, 1), vax_id (16, 2), other_id (16, 50);
    // The router leaves the area by the backbone.
    DN_ASSERT (wait_until ([&] { return hop_is (*pi, hub_id, hub_id); }));
    // The backbone reaches the router, and the machine of ANNA's behind it.
    DN_ASSERT (wait_until ([&] { return hop_is (*hub, pi_id, pi_id); }));
    DN_ASSERT (wait_until ([&] { return hop_is (*hub, vax_id, pi_id); }));
    // Not the one she was not given, though the router reaches it.
    DN_ASSERT (wait_until ([&] { return hop_is (*pi, other_id, other_id); }));
    DN_ASSERT (on_node (*hub, [&] { return hop (*hub, other_id) == nullptr; }));
    // The backbone stands in as area 16's router for the rest of the network.
    DN_ASSERT (on_node (*hub, [&] {
        auto *l2 = dynamic_cast<routing::L2Router *> (hub->routing ());
        return l2 && l2->area_reachable (16);
    }));
    other->stop (); vax->stop (); pi->stop (); hub->stop ();
}

// A backbone with --routers-only takes routers and turns endnodes away.
DN_TEST (multls, a_routers_only_backbone_turns_endnodes_away)
{
    std::uint16_t port = free_port ();
    auto hub = std::make_unique<Node> (keep (Config::from_string (
        "routing 1.1 --type l2router --routers-only\nnode 1.1 HUB\n"
        "circuit mul Multinet 127.0.0.1:" + std::to_string (port) + ":server --t3 2\n")));
    auto rtr = std::make_unique<Node> (keep (Config::from_string (
        "routing 1.2 --type l1router\nnode 1.2 RTR\n"
        "circuit hub Multinet 127.0.0.1:" + std::to_string (port) + ":connect --t3 2\n")));
    auto end = std::make_unique<Node> (keep (Config::from_string (
        "routing 1.3 --type endnode\nnode 1.3 END\n"
        "circuit hub Multinet 127.0.0.1:" + std::to_string (port) + ":connect --t3 2\n")));
    hub->start (); rtr->start (); end->start ();
    DN_ASSERT (wait_until ([&] { return adjacencies (*hub).count (2) == 1; }));
    DN_ASSERT (!wait_until ([&] { return adjacencies (*hub).count (3) == 1; },
                            std::chrono::seconds (4)));
    end->stop (); rtr->stop (); hub->stop ();
    // And only a router may say it.
    DN_ASSERT_THROWS (std::runtime_error,
                      Config::from_string ("routing 1.4 --type endnode --routers-only\n"));
}
