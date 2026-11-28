// DECDHCP: tokens, handing out addresses, the bootstrap quarantine, and a
// new node getting its address end to end.

#include "harness.h"

#include "decnet/common/socket.h"
#include "decnet/config.h"
#include "decnet/dhcp.h"
#include "decnet/liveconfig.h"
#include "decnet/node.h"
#include "decnet/routing/l1router.h"
#include "decnet/routing/routing.h"
#include "decnet/session/session.h"

#include <atomic>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <future>
#include <sstream>
#include <thread>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <unistd.h>

using namespace decnet;
namespace fs = std::filesystem;

namespace {

bool contains (const std::string &hay, const std::string &needle)
{
    return hay.find (needle) != std::string::npos;
}

std::string slurp (const fs::path &p)
{
    std::ifstream f (p);
    std::stringstream s;
    s << f.rdbuf ();
    return s.str ();
}

struct TempDir {
    fs::path path;
    TempDir ()
    {
        path = fs::temp_directory_path ()
             / ("dndhcp-" + std::to_string (::getpid ()) + "-"
                + std::to_string (std::chrono::steady_clock::now ()
                                      .time_since_epoch ().count ()));
        fs::create_directories (path);
    }
    ~TempDir () { std::error_code ec; fs::remove_all (path, ec); }
    std::string str () const { return path.string (); }
};

std::uint16_t free_port ()
{
    SourceAddress any ("127.0.0.1", 0);
    Socket s = any.create_server ();
    sockaddr_storage sa {};
    socklen_t len = sizeof sa;
    ::getsockname (s.fd (), reinterpret_cast<sockaddr *> (&sa), &len);
    return ntohs (reinterpret_cast<sockaddr_in *> (&sa)->sin_port);
}

template <typename P>
bool wait_until (P pred, std::chrono::milliseconds timeout = std::chrono::seconds (20))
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

// A router, 1.1, handing out 1.150 to 1.159, where 1.150 and 1.151 are
// already named.
std::string server_conf (const std::string &dir, const std::string &extra = "")
{
    return "routing 1.1 --type l1router\nnode 1.1 RTR\nnode 1.150 TAKEN\nnode 1.151 ALSO\n"
           "http --https-port 1 --state " + dir + "\n"
           "dhcp --pool 1.150-1.159\n" + extra;
}

}   // namespace

// ---------------------------------------------------------------- config

DN_TEST (dhcp, config_for_both_ends)
{
    Config s = Config::from_string ("dhcp --pool 29.150-29.159 --bootstrap-area 62\n");
    DN_ASSERT (s.dhcp_server ());
    DN_ASSERT_EQ (s.dhcp_pools ().front ().first, Nodeid::parse ("29.150"));
    DN_ASSERT_EQ (s.dhcp_bootstrap_area (), 62u);
    DN_ASSERT_THROWS (std::runtime_error, Config::from_string ("dhcp --pool 29.159-29.150\n"));
    DN_ASSERT_THROWS (std::runtime_error, Config::from_string ("dhcp --pool 29.1-30.5\n"));

    TempDir d;
    std::string client =
        "routing dhcp --type endnode\nnode 29.150 SERVER\n"
        "http --state " + d.str () + "\n"
        "dhcp --server 29.150 --name NEWBIE --token 3-ABCDEF\n";
    Config c = Config::from_string (client);
    c.finish_dhcp_client ();
    DN_ASSERT (c.dhcp_bootstrapping ());
    DN_ASSERT_EQ (c.routing ()->id.area (), 63u);
    DN_ASSERT (c.routing ()->id.tid () >= 1 && c.routing ()->id.tid () <= 1023);

    // With an address stored, that is the node from then on.
    std::ofstream (d.path / "dhcp-address") << "29.152 NEWBIE\n";
    Config again = Config::from_string (client);
    again.finish_dhcp_client ();
    DN_ASSERT (!again.dhcp_bootstrapping ());
    DN_ASSERT_EQ (again.routing ()->id, Nodeid::parse ("29.152"));
}

// ---------------------------------------------------------------- tokens

namespace {
const std::vector<std::pair<Nodeid, Nodeid>> range {
    { Nodeid::parse ("1.150"), Nodeid::parse ("1.159") } };
Nodeid A (const char *s) { return Nodeid::parse (s); }
}

DN_TEST (dhcp, tokens_are_kept_hashed)
{
    TempDir d;
    std::string path = (d.path / "dhcp-tokens").string ();
    std::string token, why;
    {
        DhcpTokens t (path);
        token = t.create ("Alice", A ("1.152"), A ("1.154"), range, why);
        DN_ASSERT (why.empty ());
        DN_ASSERT (contains (token, "-"));
        DN_ASSERT (t.check (token) != nullptr);
        DN_ASSERT (t.check (token + "X") == nullptr);
        DN_ASSERT (t.check ("99-ABCDEF0123456789") == nullptr);
        t.create ("", A ("1.155"), A ("1.156"), range, why);
        DN_ASSERT (!why.empty ());                      // must say who for
        why.clear ();
        // Pools: inside the range, not overlapping another token's.
        t.create ("Bob", A ("1.140"), A ("1.151"), range, why);
        DN_ASSERT (contains (why, "inside the range"));
        why.clear ();
        t.create ("Bob", A ("1.154"), A ("1.156"), range, why);
        DN_ASSERT (contains (why, "overlaps token 1"));
        why.clear ();
        t.create ("Bob", A ("1.156"), A ("1.155"), range, why);
        DN_ASSERT (!why.empty ());                      // low to high
        why.clear ();
        DN_ASSERT (!t.create ("Bob", A ("1.155"), A ("1.156"), range, why).empty ());
        DN_ASSERT (why.empty ());
    }
    DhcpTokens again (path);
    DN_ASSERT_EQ (again.all ().size (), 2u);
    DN_ASSERT_EQ (again.all ().front ().owner, std::string ("Alice"));
    DN_ASSERT_EQ (again.all ().front ().first, A ("1.152"));
    DN_ASSERT_EQ (again.all ().front ().last, A ("1.154"));
    DN_ASSERT (again.check (token) != nullptr);
    // The secret is not in the file.
    DN_ASSERT (!contains (slurp (path), token.substr (token.find ('-') + 1)));
    DN_ASSERT_EQ (again.revoke (again.all ().front ().id), std::string ());
    DN_ASSERT (again.check (token) == nullptr);
}

// --------------------------------------------------------------- server

DN_TEST (dhcp, each_token_gives_from_its_own_pool)
{
    TempDir d;
    Config c = Config::from_string (server_conf (d.str ()));
    Node n (c);
    LiveConfig live (&n);
    DhcpTokens tokens ((d.path / "dhcp-tokens").string ());
    DhcpServer srv (&n, &live, &tokens);
    std::string why;
    // Alice's pool starts on an address already named: it is skipped.
    std::string alice = tokens.create ("Alice", A ("1.151"), A ("1.153"), srv.allowed (), why);
    std::string bob = tokens.create ("Bob", A ("1.156"), A ("1.157"), srv.allowed (), why);
    DN_ASSERT (why.empty ());
    Nodeid boot = A ("63.77");

    // Not from a bootstrap address: no.
    DN_ASSERT (contains (srv.request (A ("1.5"), "REQUEST NEWBIE " + alice), "ERR"));
    DN_ASSERT (contains (srv.request (boot, "REQUEST NEWBIE 1-WRONG"), "not valid"));
    DN_ASSERT (contains (srv.request (boot, "hello"), "ERR"));

    // Each from its own pool, one address per name.
    DN_ASSERT_EQ (srv.request (boot, "REQUEST NEWBIE " + alice), std::string ("OK 1.152 NEWBIE"));
    DN_ASSERT_EQ (srv.request (boot, "REQUEST BOBNOD " + bob), std::string ("OK 1.156 BOBNOD"));
    DN_ASSERT_EQ (srv.request (boot, "REQUEST SECOND " + alice), std::string ("OK 1.153 SECOND"));
    DN_ASSERT_EQ (n.nicenode (A ("1.152")).name, std::string ("NEWBIE"));
    DN_ASSERT (contains (slurp (d.path / "web.conf"), "node 1.153 SECOND"));
    // Asking again with a name it gave: the same answer.
    DN_ASSERT_EQ (srv.request (A ("63.900"), "REQUEST newbie " + alice),
                  std::string ("OK 1.152 NEWBIE"));
    // Alice's pool is used up; Bob's is not, and is not Alice's to use.
    DN_ASSERT (contains (srv.request (boot, "REQUEST THIRD " + alice), "no address is free"));
    DN_ASSERT_EQ (srv.request (boot, "REQUEST BOBTWO " + bob), std::string ("OK 1.157 BOBTWO"));
    DN_ASSERT (contains (srv.request (boot, "REQUEST BOBTRI " + bob), "no address is free"));
    // A name that is another node's: no.
    std::string carol = tokens.create ("Carol", A ("1.158"), A ("1.159"), srv.allowed (), why);
    DN_ASSERT (contains (srv.request (boot, "REQUEST TAKEN " + carol), "ERR"));
    // What the range has left outside the pools: 1.154 and 1.155.
    DN_ASSERT_EQ (srv.free_addresses ().size (), 4u);   // 1.154, 1.155, 1.158, 1.159
}

// ----------------------------------------------------------- end to end

DN_TEST (dhcp, a_new_node_gets_its_address)
{
    TempDir sd, cd;
    std::uint16_t port = free_port ();
    Config sc = Config::from_string (server_conf (sd.str (),
        "circuit mul Multinet 127.0.0.1:" + std::to_string (port) + ":server --t3 2\n"));
    Node server (sc);
    server.start ();
    // The tokens live with the web configuration; make one as the page would.
    std::string why;
    std::string tok;
    {
        DhcpTokens t (sd.str () + "/dhcp-tokens");
        tok = t.create ("Alice", A ("1.152"), A ("1.154"), range, why);
    }
    // The server read its tokens at start; let it read them again.
    server.stop ();
    Node server2 (sc);
    server2.start ();

    Config cc = Config::from_string (
        "routing dhcp --type endnode\nnode 1.1 RTR\n"
        "http --state " + cd.str () + "\n"
        "dhcp --server 1.1 --name NEWBIE --token " + tok + "\n"
        "circuit mul-0 Multinet 127.0.0.1:" + std::to_string (port) + ":connect --t3 2\n");
    cc.finish_dhcp_client ();
    Nodeid boot = cc.routing ()->id;
    DN_ASSERT_EQ (boot.area (), 63u);
    Node client (cc);
    std::atomic<bool> restarted { false };
    client.set_restart_hook ([&] { restarted = true; });
    client.start ();

    // While it asks, it is quarantined on the server: up, but no route.
    DN_ASSERT (wait_until ([&] {
        return on_node (server2, [&] { return server2.routing ()->quarantined (boot) != nullptr; }); }));
    auto *l1 = dynamic_cast<routing::L1Router *> (server2.routing ());
    DN_ASSERT (!on_node (server2, [&] { return l1->reachable (boot.tid ()); }));

    DN_ASSERT (wait_until ([&] { return restarted.load (); }));
    DN_ASSERT_EQ (slurp (cd.path / "dhcp-address"), std::string ("1.152 NEWBIE\n"));
    DN_ASSERT_EQ (on_node (server2, [&] { return server2.nicenode (Nodeid::parse ("1.152")).name; }),
                  std::string ("NEWBIE"));

    // Restarted, it is 1.152 for good.
    Config again = Config::from_string (
        "routing dhcp --type endnode\nnode 1.1 RTR\n"
        "http --state " + cd.str () + "\n"
        "dhcp --server 1.1 --name NEWBIE --token " + tok + "\n");
    again.finish_dhcp_client ();
    DN_ASSERT_EQ (again.routing ()->id, Nodeid::parse ("1.152"));

    client.stop ();
    server2.stop ();
}

DN_TEST (dhcp, a_bootstrap_node_may_only_ask)
{
    // A node on a bootstrap address may reach DECDHCP and nothing else.
    // This one has a bad token, so it stays on its bootstrap address; it
    // then tries MIRROR, which must be refused.
    TempDir sd, cd;
    std::uint16_t port = free_port ();
    Config sc = Config::from_string (server_conf (sd.str (),
        "circuit mul Multinet 127.0.0.1:" + std::to_string (port) + ":server --t3 2\n"));
    Node server (sc);
    server.start ();
    Config cc = Config::from_string (
        "routing dhcp --type endnode\nnode 1.1 RTR\n"
        "http --state " + cd.str () + "\n"
        "dhcp --server 1.1 --name PROBE --token 1-NOTAREALTOKEN00\n"
        "circuit mul-0 Multinet 127.0.0.1:" + std::to_string (port) + ":connect --t3 2\n");
    cc.finish_dhcp_client ();
    Nodeid boot = cc.routing ()->id;
    Node probe (cc);
    probe.set_restart_hook ([] {});
    probe.start ();
    DN_ASSERT (wait_until ([&] {
        return on_node (server, [&] { return server.routing ()->quarantined (boot) != nullptr; }); }));

    // MIRROR, object 25: refused.
    struct Result { std::atomic<int> state { 0 }; };     // 1 accepted, 2 refused
    auto res = std::make_shared<Result> ();
    class Try : public session::Application {
    public:
        explicit Try (std::shared_ptr<Result> r) : r_ (std::move (r)) {}
        void connect_received (session::SessionConnection &, ByteView) override { r_->state = 1; }
        void data_received (session::SessionConnection &, ByteView) override {}
        void disconnected (session::SessionConnection &, unsigned) override
        { if (r_->state == 0) r_->state = 2; }
    private:
        std::shared_ptr<Result> r_;
    };
    on_node (probe, [&] {
        probe.session ()->connect (Nodeid::parse ("1.1"), session::EndUser::number (25),
                                   session::EndUser::named ("PROBE"), {},
                                   std::make_unique<Try> (res));
        return 0;
    });
    DN_ASSERT (wait_until ([&] { return res->state.load () != 0; }));
    DN_ASSERT_EQ (res->state.load (), 2);
    // And it got no address.
    DN_ASSERT (!fs::exists (cd.path / "dhcp-address"));
    probe.stop ();
    server.stop ();
}

// -------------------------------------------------------------- the page

#include "decnet/http/server.h"

DN_TEST (dhcp, tokens_are_made_on_the_config_page)
{
    TempDir d;
    Config c = Config::from_string (server_conf (d.str ()));
    Node n (c);
    http::Server s (&n, 0, 1);
    auto req = [] (const std::string &m, const std::string &path, const std::string &body,
                   const std::string &cookie) {
        http::Request r;
        r.method = m; r.path = path; r.body = body; r.secure = true;
        r.peer = "127.0.0.1:4000"; r.headers["host"] = "rtr:8443";
        if (!cookie.empty ()) r.headers["cookie"] = "dnsession=" + cookie;
        return r;
    };
    http::Response made = s.serve (req ("POST", "/config/setup",
        "name=boss&password=correct+horse&password2=correct+horse", {}));
    std::string cookie;
    for (const auto &[k, v] : made.headers)
        if (k == "Set-Cookie") cookie = v.substr (10, v.find (';') - 10);
    std::string page = s.serve (req ("GET", "/config/dhcp", {}, cookie)).body;
    DN_ASSERT (contains (page, "1.152, 1.153"));        // free: not 1.150, 1.151
    auto at = page.find ("name=\"csrf\" value=\"") + 19;
    std::string csrf = page.substr (at, page.find ('"', at) - at);

    s.serve (req ("POST", "/config/dhcp",
                  "action=create&owner=Alice&first=1.152&last=1.154&csrf=" + csrf, cookie));
    std::string shown = s.serve (req ("GET", "/config/dhcp", {}, cookie)).body;
    DN_ASSERT (contains (shown, "Token for Alice: 1-"));
    DN_ASSERT (contains (shown, "not used yet"));
    // Once only.
    DN_ASSERT (!contains (s.serve (req ("GET", "/config/dhcp", {}, cookie)).body, "Token for Alice"));

    s.serve (req ("POST", "/config/dhcp", "action=revoke&id=1&csrf=" + csrf, cookie));
    DN_ASSERT (contains (s.serve (req ("GET", "/config/dhcp", {}, cookie)).body, "none yet"));
}

DN_TEST (dhcp, area_63_is_never_advertised)
{
    // Even on an area router, the kind that tells other areas what it can
    // reach, a bootstrap node is in no table: neither its address nor its
    // area is advertised.
    TempDir sd, cd;
    std::uint16_t port = free_port ();
    Config sc = Config::from_string (
        "routing 1.1 --type l2router\nnode 1.1 RTR\n"
        "http --https-port 1 --state " + sd.str () + "\n"
        "dhcp --pool 1.150-1.159\n"
        "circuit mul Multinet 127.0.0.1:" + std::to_string (port) + ":server --t3 2\n");
    Node server (sc);
    server.start ();
    Config cc = Config::from_string (
        "routing dhcp --type endnode\nnode 1.1 RTR\n"
        "http --state " + cd.str () + "\n"
        "dhcp --server 1.1 --name QUIET --token 1-NOTAREALTOKEN00\n"
        "circuit mul-0 Multinet 127.0.0.1:" + std::to_string (port) + ":connect --t3 2\n");
    cc.finish_dhcp_client ();
    Nodeid boot = cc.routing ()->id;
    Node client (cc);
    client.set_restart_hook ([] {});
    client.start ();
    DN_ASSERT (wait_until ([&] {
        return on_node (server, [&] { return server.routing ()->quarantined (boot) != nullptr; }); }));

    auto *l2 = dynamic_cast<routing::L2Router *> (server.routing ());
    DN_ASSERT (l2 != nullptr);
    on_node (server, [&] {
        DN_ASSERT (!l2->area_reachable (63));
        DN_ASSERT (!l2->area_reachable (boot.area ()));
        // Nothing for area 63 in what it would send other area routers,
        // nor for the bootstrap node's number in its own area's table.
        DN_ASSERT_EQ (l2->area_hops (63), routing::INFHOPS);
        DN_ASSERT (!l2->reachable (boot.tid ()));
        return 0;
    });
    client.stop ();
    server.stop ();
}

DN_TEST (dhcp, a_new_node_on_ethernet_gets_its_address)
{
    // The same over a LAN, as a VMS or RSX machine on the Ethernet would
    // come: an endnode hello from area 63, quarantined on the LAN circuit.
    TempDir sd, cd;
    std::uint16_t pa = free_port (), pb = free_port ();
    Config sc = Config::from_string (server_conf (sd.str (),
        "circuit eth-0 Ethernet udp:" + std::to_string (pa) + ":127.0.0.1:"
        + std::to_string (pb) + " --t3 2\n"));
    std::string why, tok;
    {
        DhcpTokens t (sd.str () + "/dhcp-tokens");
        tok = t.create ("Erin", A ("1.155"), A ("1.156"), range, why);
    }
    Node server (sc);
    server.start ();

    Config cc = Config::from_string (
        "routing dhcp --type endnode\nnode 1.1 RTR\n"
        "http --state " + cd.str () + "\n"
        "dhcp --server 1.1 --name LANNOD --token " + tok + "\n"
        "circuit eth-0 Ethernet udp:" + std::to_string (pb) + ":127.0.0.1:"
        + std::to_string (pa) + " --t3 2\n");
    cc.finish_dhcp_client ();
    Nodeid boot = cc.routing ()->id;
    Node client (cc);
    std::atomic<bool> restarted { false };
    client.set_restart_hook ([&] { restarted = true; });
    client.start ();

    DN_ASSERT (wait_until ([&] {
        return on_node (server, [&] { return server.routing ()->quarantined (boot) != nullptr; }); }));
    auto *l1 = dynamic_cast<routing::L1Router *> (server.routing ());
    DN_ASSERT (!on_node (server, [&] { return l1->reachable (boot.tid ()); }));
    DN_ASSERT (wait_until ([&] { return restarted.load (); }));
    DN_ASSERT_EQ (slurp (cd.path / "dhcp-address"), std::string ("1.155 LANNOD\n"));
    client.stop ();
    server.stop ();
}
