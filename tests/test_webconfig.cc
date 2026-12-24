// The web configuration: the overlay, accounts and sessions, the pages'
// gates (HTTPS, login, form tokens, roles), live changes, and HTTPS itself.

#include "harness.h"

#include "decnet/common/socket.h"
#include "decnet/areaplan.h"
#include "decnet/config.h"
#include "decnet/dap/fal_users.h"
#include "decnet/http/auth.h"
#include "decnet/http/server.h"
#include "decnet/liveconfig.h"
#include "decnet/mop/autoconfig.h"
#include "decnet/mop/mop.h"
#include "decnet/routing/lan.h"
#include "decnet/node.h"
#include "decnet/routing/routing.h"

#include <cctype>
#include <chrono>
#include <cstdio>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <future>
#include <sstream>
#include <thread>

#ifdef DN_HAVE_OPENSSL
#include <openssl/ssl.h>
#endif
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

using namespace decnet;
using namespace decnet::http;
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

// A state directory for one test, removed afterwards.
struct TempDir {
    fs::path path;
    TempDir ()
    {
        path = fs::temp_directory_path ()
             / ("dnweb-" + std::to_string (::getpid ()) + "-"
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

// A router with web configuration over HTTPS, state in dir.
std::string router_conf (const std::string &dir, const std::string &extra = "")
{
    return "routing 1.1 --type l1router\nnode 1.1 RTR\nnode 1.5 OLDNAM\n"
           "http --https-port 1 --state " + dir + "\n" + extra;
}

Request req (const std::string &method, const std::string &path,
             const std::string &body = {}, const std::string &cookie = {},
             const std::string &peer = "127.0.0.1:40000")
{
    Request r;
    r.method = method;
    r.path = path;
    r.body = body;
    r.peer = peer;
    r.secure = true;
    r.headers["host"] = "rtr.example:8443";
    if (!cookie.empty ()) r.headers["cookie"] = "dnsession=" + cookie;
    return r;
}

std::string header_of (const Response &r, const std::string &name)
{
    for (const auto &[k, v] : r.headers) if (k == name) return v;
    return {};
}

// The session token a Set-Cookie carries.
std::string token_of (const Response &r)
{
    std::string c = header_of (r, "Set-Cookie");
    auto eq = c.find ('='), semi = c.find (';');
    return (eq == std::string::npos) ? std::string () : c.substr (eq + 1, semi - eq - 1);
}

// The form token on a page.
std::string csrf_of (const std::string &body)
{
    auto at = body.find ("name=\"csrf\" value=\"");
    if (at == std::string::npos) return {};
    at += 19;
    return body.substr (at, body.find ('"', at) - at);
}

// Make the first admin from home and return its session.
std::string setup_admin (Server &s)
{
    Response r = s.serve (req ("POST", "/config/setup",
                               "name=boss&password=correct+horse&password2=correct+horse"));
    return token_of (r);
}

}   // namespace

// --------------------------------------------------------------- overlay

DN_TEST (web, overlay_renames_without_losing_the_rest)
{
    TempDir d;
    std::ofstream (d.path / "web.conf")
        << "node 1.5 NEWNAM\nnode 1.9 OLDNAM\nremove node 1.7\n"
           "circuit mul-1 Multinet 10.0.0.2:700:connect --cost 7\n"
           "remove circuit mul-2\n";
    Config c = Config::from_string (
        "routing 1.1 --type l1router\nnode 1.1 RTR\n"
        "node 1.5 OLDNAM --inbound-verification secret\nnode 1.7 GONE\n"
        "circuit mul-1 Multinet 10.0.0.1:700:connect\n"
        "circuit mul-2 Multinet 10.0.0.3:700:connect\n");
    c.load_overlay ((d.path / "web.conf").string ());

    std::map<std::uint16_t, NodeConfig> by;
    for (const NodeConfig &n : c.nodes ()) by[n.id.value ()] = n;
    DN_ASSERT_EQ (by[Nodeid::parse ("1.5").value ()].name, std::string ("NEWNAM"));
    // The verification string stays.
    DN_ASSERT_EQ (by[Nodeid::parse ("1.5").value ()].inbound_verification,
                  std::string ("secret"));
    DN_ASSERT_EQ (by[Nodeid::parse ("1.9").value ()].name, std::string ("OLDNAM"));
    DN_ASSERT (by[Nodeid::parse ("1.7").value ()].name.empty ());

    DN_ASSERT_EQ (c.circuits ().size (), 1u);
    DN_ASSERT_EQ (c.circuits ().front ().device, std::string ("10.0.0.2:700:connect"));
    DN_ASSERT_EQ (c.circuits ().front ().cost, 7u);
}

DN_TEST (web, the_overlay_takes_only_what_the_web_writes)
{
    TempDir d;
    std::ofstream (d.path / "web.conf") << "routing 9.9 --type l2router\n";
    Config c = Config::from_string ("routing 1.1 --type endnode\nnode 1.1 A\n");
    DN_ASSERT_THROWS (std::runtime_error, c.load_overlay ((d.path / "web.conf").string ()));
    // And no overlay at all is fine.
    c.load_overlay ((d.path / "nothing.conf").string ());
}

DN_TEST (web, a_circuit_name_twice_is_an_error_but_servers_may_share)
{
    DN_ASSERT_THROWS (std::runtime_error, Config::from_string (
        "circuit mul-1 Multinet a:1:connect\ncircuit mul-1 Multinet b:1:connect\n"));
    Config ok = Config::from_string (
        "circuit mul Multinet :7200:server\ncircuit mul Multinet :7201:server\n");
    DN_ASSERT_EQ (ok.circuits ().size (), 2u);
}

DN_TEST (web, shares_with_a_users_file_also_read_the_webs)
{
    Config c = Config::from_string (
        "http --https-port 1 --state /srv/st\n"
        "object --number 17 --name FAL --file dnfal --argument /srv/x "
        "--argument users=/etc/fal.users\n"
        "object --name OPEN --file dnfal --argument /srv/y\n");
    c.finish_web ();
    const auto &objs = c.objects ();
    DN_ASSERT_EQ (objs[0].arguments.back (), std::string ("users=/srv/st/fal-web.users"));
    // A share anyone may use gets no users file: that would shut them out.
    DN_ASSERT_EQ (objs[1].arguments.size (), 1u);
}

DN_TEST (web, users_files_merge_and_the_first_wins)
{
    TempDir d;
    std::ofstream (d.path / "a") << "RICHARD - richard rw\n";
    std::ofstream (d.path / "b") << "RICHARD - other ro\nGUEST - pub ro\n";
    auto u = dap::FalUsers::load_all ({ (d.path / "a").string (), (d.path / "b").string (),
                                        (d.path / "missing").string () }, "/srv");
    DN_ASSERT_EQ (u.users ().size (), 2u);
    DN_ASSERT (u.users ()[0].writable);         // RICHARD from the first file
    DN_ASSERT_EQ (u.users ()[1].name, std::string ("GUEST"));
}

// ------------------------------------------------------------- accounts

DN_TEST (web, accounts_are_kept_and_the_last_system_account_stays)
{
    TempDir d;
    std::string path = (d.path / "web-users").string ();
    {
        WebAccounts a (path);
        DN_ASSERT (a.empty ());
        DN_ASSERT_EQ (a.add ("boss", "short", Role::system),
                      std::string ("a password is at least 8 characters"));
        DN_ASSERT (a.add ("boss", "long enough", Role::system).empty ());
        DN_ASSERT (a.add ("eve", "watching you", Role::user).empty ());
        DN_ASSERT (!a.add ("BOSS", "long enough", Role::system).empty ());   // twice
        DN_ASSERT (!a.remove ("boss").empty ());                // last system
        DN_ASSERT (!a.set_role ("boss", Role::user).empty ());
    }
    WebAccounts again (path);                   // read back from the file
    DN_ASSERT_EQ (again.all ().size (), 2u);
    DN_ASSERT (again.check ("Boss", "long enough").has_value ());
    DN_ASSERT (!again.check ("boss", "wrong").has_value ());
    DN_ASSERT (!again.check ("nobody", "long enough").has_value ());
    DN_ASSERT (!contains (slurp (path), "long enough"));       // hashed
    DN_ASSERT_EQ ((fs::status (path).permissions () & fs::perms::others_read),
                  fs::perms::none);
}

DN_TEST (web, allocations_are_areas_or_ranges)
{
    std::string why;
    Allocation z = parse_allocation (Role::zone, "2, 1 1", why);
    DN_ASSERT (why.empty ());
    DN_ASSERT_EQ (z.areas.size (), 2u);
    DN_ASSERT_EQ (z.areas[0], 1u);
    parse_allocation (Role::zone, "64", why);
    DN_ASSERT (!why.empty ());
    parse_allocation (Role::zone, "1.5", why);
    DN_ASSERT (!why.empty ());

    Allocation u = parse_allocation (Role::user, "1.300-310, 1.100-1.200,1.5", why);
    DN_ASSERT (why.empty ());
    DN_ASSERT_EQ (u.ranges.size (), 3u);
    WebAccount bob { "BOB", Role::user, "x", {}, u.ranges, {}, {} };
    DN_ASSERT_EQ (bob.allocation (), std::string ("1.5,1.100-1.200,1.300-1.310"));
    DN_ASSERT (bob.covers (Nodeid::parse ("1.150")));
    DN_ASSERT (bob.covers (Nodeid::parse ("1.5")));
    DN_ASSERT (!bob.covers (Nodeid::parse ("1.201")));
    DN_ASSERT (!bob.covers (Nodeid::parse ("2.150")));
    for (const char *bad : { "1.100-2.200", "1.200-1.100", "1.100-1.200,1.150-1.160",
                             "100-200", "1.100-1024", "1.x", "0.5" }) {
        parse_allocation (Role::user, bad, why);
        DN_ASSERT (!why.empty ());
    }
    // A system account has none, and covers everything.
    DN_ASSERT (parse_allocation (Role::system, "anything", why).ranges.empty ());
    DN_ASSERT (why.empty ());

    WebAccount zed { "ZED", Role::zone, "x", { 1 }, {}, {}, {} };
    DN_ASSERT (zed.covers (Nodeid::parse ("1.900")));
    DN_ASSERT (!zed.covers (Nodeid::parse ("2.1")));
    DN_ASSERT (zed.manages (bob));
    WebAccount far { "FAR", Role::user, "x", {}, { { Nodeid::parse ("2.1"), Nodeid::parse ("2.9") } }, {}, {} };
    DN_ASSERT (!zed.manages (far));
    WebAccount none { "NONE", Role::user, "x", {}, {}, {}, {} };
    DN_ASSERT (!zed.manages (none));        // no range: nobody's zone
    WebAccount boss { "BOSS", Role::system, "x", {}, {}, {}, {} };
    DN_ASSERT (!zed.manages (boss));
    DN_ASSERT (boss.manages (far) && boss.manages (zed));
    DN_ASSERT (!bob.manages (bob));
}

DN_TEST (web, accounts_keep_their_allocation)
{
    TempDir d;
    std::string path = (d.path / "web-users").string ();
    std::string why;
    {
        WebAccounts a (path);
        DN_ASSERT (a.add ("boss", "long enough", Role::system).empty ());
        // A zone admin needs an area.
        DN_ASSERT (!a.add ("zed", "long enough", Role::zone).empty ());
        DN_ASSERT (a.add ("zed", "long enough", Role::zone,
                          parse_allocation (Role::zone, "1,2", why)).empty ());
        DN_ASSERT (a.add ("bob", "long enough", Role::user,
                          parse_allocation (Role::user, "1.100-1.200", why)).empty ());
        // Users' ranges do not overlap.
        std::string clash = a.add ("eve", "long enough", Role::user,
                                   parse_allocation (Role::user, "1.150-1.250", why));
        DN_ASSERT (contains (clash, "BOB"));
        DN_ASSERT (a.add ("eve", "long enough", Role::user,
                          parse_allocation (Role::user, "1.201-1.250", why)).empty ());
        DN_ASSERT (!a.set_role ("eve", Role::user,
                                parse_allocation (Role::user, "1.200", why)).empty ());
        // Its own range never clashes with itself.
        DN_ASSERT (a.set_role ("bob", Role::user,
                               parse_allocation (Role::user, "1.100-1.199", why)).empty ());
    }
    WebAccounts again (path);
    DN_ASSERT_EQ (again.find ("zed")->role, Role::zone);
    DN_ASSERT_EQ (again.find ("zed")->allocation (), std::string ("1,2"));
    DN_ASSERT_EQ (again.find ("bob")->allocation (), std::string ("1.100-1.199"));
    DN_ASSERT_EQ (again.systems (), 1u);

    // A file from before the three roles.
    std::ofstream (d.path / "old-users")
        << "# name role hash\nRICHARD admin $y$abc\nALICE viewer $y$def\n";
    WebAccounts old ((d.path / "old-users").string ());
    DN_ASSERT_EQ (old.find ("richard")->role, Role::system);
    DN_ASSERT_EQ (old.find ("alice")->role, Role::user);
    DN_ASSERT (old.find ("alice")->ranges.empty ());
}

DN_TEST (web, home_network_check)
{
    DN_ASSERT (on_home_network ("127.0.0.1:5000", {}));
    DN_ASSERT (on_home_network ("::1:5000", {}));
    DN_ASSERT (on_home_network ("::ffff:192.168.10.7:5000", { "192.168.10.0/24" }));
    DN_ASSERT (!on_home_network ("192.168.11.7:5000", { "192.168.10.0/24" }));
    DN_ASSERT (!on_home_network ("203.0.113.9:5000", { "10.0.0.0/8" }));
}

// Through a Cloudflare tunnel cloudflared connects from the loopback and
// names the visitor in CF-Connecting-IP: believed from there, and only
// there, so a visitor is never taken for the node itself.
DN_TEST (web, the_visitor_behind_a_cloudflare_tunnel)
{
    DN_ASSERT_EQ (client_address ("127.0.0.1:5000", "203.0.113.9"),
                  std::string ("203.0.113.9:5000"));
    DN_ASSERT_EQ (client_address ("::1:5000", "2001:db8::7"), std::string ("2001:db8::7:5000"));
    DN_ASSERT_EQ (client_address ("::ffff:127.0.0.1:5000", "198.51.100.4 "),
                  std::string ("198.51.100.4:5000"));
    DN_ASSERT (!on_home_network (client_address ("127.0.0.1:5000", "203.0.113.9"),
                                 { "192.168.10.0/24" }));
    // From anywhere else, or not an address: ignored.
    DN_ASSERT_EQ (client_address ("192.168.10.7:5000", "127.0.0.1"),
                  std::string ("192.168.10.7:5000"));
    DN_ASSERT_EQ (client_address ("127.0.0.1:5000", ""), std::string ("127.0.0.1:5000"));
    DN_ASSERT_EQ (client_address ("127.0.0.1:5000", "evil\r\nX: y"),
                  std::string ("127.0.0.1:5000"));
    DN_ASSERT_EQ (client_address ("127.0.0.1:5000", "203.0.113.9, 10.0.0.1"),
                  std::string ("127.0.0.1:5000"));
}

// ---------------------------------------------------------------- gates

DN_TEST (web, configuration_is_only_over_https)
{
    TempDir d;
    Config c = Config::from_string (router_conf (d.str ()));
    Node n (c);
    Server s (&n, 0, 1);
    Request r = req ("GET", "/config");
    r.secure = false;
    Response got = s.serve (r);
    DN_ASSERT_EQ (got.status, 303);
    DN_ASSERT_EQ (header_of (got, "Location"), std::string ("https://rtr.example:1/config"));
}

DN_TEST (web, every_page_needs_a_sign_in)
{
    TempDir d;
    Config c = Config::from_string (router_conf (d.str ()));
    Node n (c);
    Server s (&n, 0, 1);

    // Plain HTTP only ever points at HTTPS, query and all.
    Request plain = req ("GET", "/nodes");
    plain.query = "info=counters";
    plain.secure = false;
    Response got = s.serve (plain);
    DN_ASSERT_EQ (got.status, 303);
    DN_ASSERT_EQ (header_of (got, "Location"),
                  std::string ("https://rtr.example:1/nodes?info=counters"));
    DN_ASSERT (!contains (got.body, "OLDNAM"));

    // No account yet: the first admin comes first.
    DN_ASSERT_EQ (header_of (s.serve (req ("GET", "/")), "Location"),
                  std::string ("/config/setup"));
    std::string boss = setup_admin (s);

    // Without a session, the login, which remembers where it was going.
    Request asked = req ("GET", "/nodes");
    asked.query = "info=counters";
    got = s.serve (asked);
    DN_ASSERT_EQ (got.status, 303);
    DN_ASSERT_EQ (header_of (got, "Location"),
                  std::string ("/login?next=/nodes%3Finfo%3Dcounters"));
    DN_ASSERT_EQ (header_of (s.serve (req ("GET", "/files")), "Location"),
                  std::string ("/login?next=/files"));
    DN_ASSERT_EQ (header_of (s.serve (req ("GET", "/")), "Location"),
                  std::string ("/login"));
    DN_ASSERT_EQ (header_of (s.serve (req ("GET", "/nosuchthing")), "Location"),
                  std::string ("/login?next=/nosuchthing"));
    // A session that is not one is no better.
    DN_ASSERT_EQ (s.serve (req ("GET", "/nodes", {}, "forged")).status, 303);

    // The login page shows no way round it.
    Request lp = req ("GET", "/login");
    lp.query = "next=/nodes%3Finfo%3Dcounters";
    Response login = s.serve (lp);
    DN_ASSERT_EQ (login.status, 200);
    DN_ASSERT (!contains (login.body, "href=\"/nodes\""));
    DN_ASSERT (contains (login.body, "name=\"next\" value=\"/nodes?info=counters\""));

    // Signing in goes where it was going.
    Response in = s.serve (req ("POST", "/login",
                                "name=boss&password=correct+horse&next=%2Fnodes%3Finfo%3Dcounters",
                                {}, "192.0.2.9:1"));
    DN_ASSERT_EQ (in.status, 303);
    DN_ASSERT_EQ (header_of (in, "Location"), std::string ("/nodes?info=counters"));
    // But never to another site.
    for (const char *evil : { "%2F%2Fevil.example%2F", "https%3A%2F%2Fevil.example%2F",
                              "%2F%5Cevil.example", "%2Fx%0D%0ASet-Cookie%3A+a%3Db" }) {
        Response r = s.serve (req ("POST", "/login",
                                   std::string ("name=boss&password=correct+horse&next=") + evil,
                                   {}, "192.0.2.9:2"));
        DN_ASSERT_EQ (header_of (r, "Location"), std::string ("/"));
    }

    // Signed in, the pages are there.
    Response page = s.serve (req ("GET", "/nodes", {}, token_of (in)));
    DN_ASSERT_EQ (page.status, 200);
    DN_ASSERT (contains (page.body, "OLDNAM"));
    DN_ASSERT_EQ (s.serve (req ("GET", "/", {}, boss)).status, 200);

    // Every page's header says who is in, and offers the way out.
    for (const char *where : { "/", "/nodes", "/files", "/config", "/nosuchthing" }) {
        std::string body = s.serve (req ("GET", where, {}, boss)).body;
        DN_ASSERT (contains (body, "action=\"/logout\""));
        DN_ASSERT (contains (body, "<span class=\"acct\">BOSS</span>"));
        DN_ASSERT (contains (body, "href=\"/config/password\">Your password</a>"));
    }
    // Not on the sign-in page, where nobody is in.
    DN_ASSERT (!contains (login.body, "/logout"));

    // Signing out, with the form from a monitoring page, ends that.
    std::string csrf = csrf_of (s.serve (req ("GET", "/nodes", {}, boss)).body);
    DN_ASSERT (!csrf.empty ());
    Response out = s.serve (req ("POST", "/logout", "action=logout&csrf=" + csrf, boss));
    DN_ASSERT_EQ (header_of (out, "Location"), std::string ("/login"));
    DN_ASSERT_EQ (header_of (s.serve (req ("GET", "/", {}, boss)), "Location"),
                  std::string ("/login"));
}

DN_TEST (web, https_by_default_and_off_only_when_asked)
{
    Config on = Config::from_string ("http --http-port 8102\n");
    DN_ASSERT_EQ (on.https_port (), Config::default_https_port);
    DN_ASSERT (on.web_config ());
    // A later line without the option does not undo one that had it.
    Config off = Config::from_string ("http --http-port 8102 --https-port 0\n"
                                      "http --setup-from 10.0.0.0/8 --http-port 8102\n");
    DN_ASSERT_EQ (off.https_port (), 0u);
    // A line only for the state directory asks for no pages at all.
    Config st = Config::from_string ("http --state /tmp/x\n");
    DN_ASSERT_EQ (st.https_port (), 0u);
    DN_ASSERT_EQ (st.http_port (), 0u);
}

DN_TEST (web, without_https_the_pages_are_open)
{
    // --https-port 0: nowhere to sign in, so nothing asks.
    Config c = Config::from_string ("routing 1.1 --type l1router\nnode 1.1 RTR\n"
                                    "http --http-port 8102 --https-port 0\n");
    Node n (c);
    Server s (&n, 0);
    Request r = req ("GET", "/");
    r.secure = false;
    DN_ASSERT_EQ (s.serve (r).status, 200);
}

DN_TEST (web, the_first_admin_is_made_only_from_home)
{
    TempDir d;
    Config c = Config::from_string (router_conf (d.str (), "http --setup-from 10.1.0.0/16\n"));
    Node n (c);
    Server s (&n, 0, 1);

    // Everything leads to the setup page while there is no account.
    DN_ASSERT_EQ (header_of (s.serve (req ("GET", "/config/nodes")), "Location"),
                  std::string ("/config/setup"));
    // Not from elsewhere.
    Response away = s.serve (req ("GET", "/config/setup", {}, {}, "203.0.113.5:9999"));
    DN_ASSERT_EQ (away.status, 403);
    DN_ASSERT_EQ (s.serve (req ("POST", "/config/setup",
                               "name=x&password=12345678&password2=12345678", {},
                               "203.0.113.5:9999")).status, 403);
    // From home, yes, and it signs you in.
    DN_ASSERT_EQ (s.serve (req ("GET", "/config/setup", {}, {}, "10.1.2.3:9999")).status, 200);
    Response made = s.serve (req ("POST", "/config/setup",
                                  "name=boss&password=correct+horse&password2=correct+horse",
                                  {}, "10.1.2.3:9999"));
    DN_ASSERT_EQ (made.status, 303);
    std::string tok = token_of (made);
    DN_ASSERT (!tok.empty ());
    DN_ASSERT (contains (header_of (made, "Set-Cookie"), "HttpOnly"));
    DN_ASSERT (contains (header_of (made, "Set-Cookie"), "Secure"));
    DN_ASSERT (contains (header_of (made, "Set-Cookie"), "SameSite=Strict"));
    DN_ASSERT_EQ (s.serve (req ("GET", "/config", {}, tok)).status, 200);
    // And the setup page has gone.
    DN_ASSERT_EQ (header_of (s.serve (req ("GET", "/config/setup", {}, tok)), "Location"),
                  std::string ("/config"));
}

DN_TEST (web, a_change_needs_the_form_token_and_this_site)
{
    TempDir d;
    Config c = Config::from_string (router_conf (d.str ()));
    Node n (c);
    Server s (&n, 0, 1);
    std::string tok = setup_admin (s);
    std::string csrf = csrf_of (s.serve (req ("GET", "/config/nodes", {}, tok)).body);
    DN_ASSERT (!csrf.empty ());

    // No token: refused.
    DN_ASSERT_EQ (s.serve (req ("POST", "/config/nodes",
                               "action=set&address=1.5&name=FRED", tok)).status, 403);
    // From another site: refused.
    Request evil = req ("POST", "/config/nodes",
                        "action=set&address=1.5&name=FRED&csrf=" + csrf, tok);
    evil.headers["origin"] = "https://evil.example";
    DN_ASSERT_EQ (s.serve (evil).status, 403);
    // Not signed in: to the login page.
    DN_ASSERT_EQ (header_of (s.serve (req ("GET", "/config")), "Location"),
                  std::string ("/login?next=/config"));

    // With both, it is done: at once, and saved.
    Request good = req ("POST", "/config/nodes",
                        "action=set&address=1.5&name=FRED&csrf=" + csrf, tok);
    good.headers["origin"] = "https://rtr.example:8443";
    Response r = s.serve (good);
    DN_ASSERT_EQ (r.status, 303);
    DN_ASSERT_EQ (n.nicenode (Nodeid::parse ("1.5")).name, std::string ("FRED"));
    DN_ASSERT (contains (slurp (d.path / "web.conf"), "node 1.5 FRED"));
    // The page says so, once.
    std::string after = s.serve (req ("GET", "/config/nodes", {}, tok)).body;
    DN_ASSERT (contains (after, "is now named"));
    DN_ASSERT (!contains (s.serve (req ("GET", "/config/nodes", {}, tok)).body, "is now named"));

    // And it survives a restart: the overlay goes over the main file.
    Config again = Config::from_string (router_conf (d.str ()));
    again.load_overlay ((d.path / "web.conf").string ());
    Node n2 (again);
    DN_ASSERT_EQ (n2.nicenode (Nodeid::parse ("1.5")).name, std::string ("FRED"));
}

DN_TEST (web, a_user_with_no_range_may_look_but_not_change)
{
    TempDir d;
    Config c = Config::from_string (router_conf (d.str ()));
    Node n (c);
    Server s (&n, 0, 1);
    std::string boss = setup_admin (s);
    std::string csrf = csrf_of (s.serve (req ("GET", "/accounts", {}, boss)).body);
    s.serve (req ("POST", "/accounts",
                  "action=add&name=eve&password=watching+you&role=viewer&csrf=" + csrf, boss));

    Response in = s.serve (req ("POST", "/login", "name=eve&password=watching+you"));
    std::string eve = token_of (in);
    DN_ASSERT (!eve.empty ());
    Response page = s.serve (req ("GET", "/config/nodes", {}, eve));
    DN_ASSERT_EQ (page.status, 200);
    DN_ASSERT (contains (page.body, "you can look but not change names"));
    std::string ecsrf = csrf_of (page.body);
    s.serve (req ("POST", "/config/nodes", "action=set&address=1.5&name=EVE&csrf=" + ecsrf, eve));
    DN_ASSERT_EQ (n.nicenode (Nodeid::parse ("1.5")).name, std::string ("OLDNAM"));
    // Accounts are not even listed for a user.
    Response acc = s.serve (req ("GET", "/accounts", {}, eve));
    DN_ASSERT_EQ (acc.status, 303);
    DN_ASSERT (contains (s.serve (req ("GET", "/config", {}, eve)).body,
                         "only a zone admin or system account can see that"));
}

#ifdef DN_HAVE_OPENSSL
DN_TEST (web, each_account_has_a_multinet_token)
{
    TempDir d;
    std::string path = (d.path / "web-users").string ();
    std::string why, token, token2;
    {
        WebAccounts a (path);
        DN_ASSERT (a.add ("boss", "long enough", Role::system).empty ());
        DN_ASSERT (a.add ("bob", "long enough", Role::user,
                          parse_allocation (Role::user, "1.100-1.200", why), &token).empty ());
        DN_ASSERT_EQ (token.size (), 32u);
        DN_ASSERT (a.by_token (token) && a.by_token (token)->name == "BOB");
        DN_ASSERT (!a.by_token ("nothing like it"));
        DN_ASSERT (!a.by_token (""));
    }
    // The file keeps the token's hash, not the token, and reads it back.
    std::string file = slurp (path);
    DN_ASSERT (!contains (file, token));
    DN_ASSERT (contains (file, "token=" + token.substr (0, 4) + ":"));
    WebAccounts again (path);
    DN_ASSERT (again.by_token (token) && again.by_token (token)->name == "BOB");
    DN_ASSERT_EQ (again.find ("bob")->allocation (), std::string ("1.100-1.200"));
    // A new one, and the old one is no more.
    DN_ASSERT (again.new_token ("bob", token2).empty ());
    DN_ASSERT (token2 != token);
    DN_ASSERT (!again.by_token (token));
    DN_ASSERT (again.by_token (token2));

    // A line from before tokens loads, with none.
    {
        std::ofstream f (path);
        f << "OLD user $y$x 1.5\n";
    }
    WebAccounts old (path);
    DN_ASSERT (old.find ("old") && old.find ("old")->token_hash.empty ());
    DN_ASSERT_EQ (old.find ("old")->allocation (), std::string ("1.5"));
}

DN_TEST (web, the_token_is_shown_once_when_made)
{
    TempDir d;
    Config c = Config::from_string (router_conf (d.str ()));
    Node n (c);
    Server s (&n, 0, 1);
    std::string boss = setup_admin (s);
    auto post = [&] (const std::string &tok, const std::string &path, const std::string &body) {
        std::string csrf = csrf_of (s.serve (req ("GET", path, {}, tok)).body);
        s.serve (req ("POST", path, body + "&csrf=" + csrf, tok));
        return s.serve (req ("GET", path, {}, tok)).body;
    };
    std::string page = post (boss, "/accounts",
        "action=add&name=bob&password=long+enough&role=user&allocation=1.100-200");
    DN_ASSERT (contains (page, "Its Multinet token, shown only now: "));
    // Only once: the next look shows its first characters.
    page = s.serve (req ("GET", "/accounts", {}, boss)).body;
    DN_ASSERT (!contains (page, "shown only now"));
    DN_ASSERT (contains (page, "New token"));
    page = post (boss, "/accounts", "action=token&name=bob");
    DN_ASSERT (contains (page, "A new Multinet token for BOB, shown only now: "));

    // A user makes its own, from the circuits page, and nobody else's.
    std::string bob = token_of (s.serve (req ("POST", "/login",
                                              "name=bob&password=long+enough")));
    DN_ASSERT (!bob.empty ());
    page = post (bob, "/config/circuits", "action=token");
    DN_ASSERT (contains (page, "Connection line made for BOB"));
    DN_ASSERT (contains (page, "--token "));
    page = post (bob, "/config/circuits", "action=token&account=boss");
    DN_ASSERT (contains (page, "you cannot make a connection line for BOSS"));
    DN_ASSERT (!contains (page, "circuit HUB Multinet rtr"));
    // Whoever looks after bob can make his.
    page = post (boss, "/config/circuits", "action=token&account=bob");
    DN_ASSERT (contains (page, "Connection line made for BOB"));
    // The password page is no longer a tab.
    DN_ASSERT (!contains (page, ">Password</a>"));
}

// Through a Cloudflare tunnel the line calls the public name by WebSocket,
// with no fingerprint: the certificate there is Cloudflare's.
DN_TEST (web, through_a_tunnel_the_line_is_by_websocket)
{
    TempDir d;
    Config c = Config::from_string (router_conf (d.str (), "circuit tls Multinet :server --tls\n"));
    Node n (c);
    Server s (&n, 0, 1);
    std::string boss = setup_admin (s);
    auto tunnel = [] (Request r) {
        r.tunnel = true;
        r.headers["host"] = "decnet.example.org";
        return r;
    };
    const std::string path = "/config/circuits";
    std::string page = s.serve (tunnel (req ("GET", path, {}, boss))).body;
    DN_ASSERT (contains (page, "came through a Cloudflare tunnel"));
    s.serve (tunnel (req ("POST", path, "action=token&csrf=" + csrf_of (page), boss)));
    page = s.serve (tunnel (req ("GET", path, {}, boss))).body;
    DN_ASSERT (contains (page, "circuit HUB Multinet decnet.example.org:443:connect "
                               "--tls --websocket --token "));
    // The line works as it is.
    auto at = page.find ("circuit HUB Multinet ");
    std::string line = page.substr (at, page.find ('<', at) - at);
    DN_ASSERT (!contains (line, "--tls-peer"));
    DN_ASSERT (Config::from_string ("routing 1.5 --type endnode\nnode 1.5 E\n" + line)
                   .circuits ().front ().websocket);
}

// With the token, the whole line for the other node, once: pasted into
// that node's Circuits page it is a circuit.
DN_TEST (web, a_new_token_shows_the_line_to_paste)
{
    TempDir d;
    Config c = Config::from_string (router_conf (d.str ()));
    Node n (c);
    Server s (&n, 0, 1);
    std::string boss = setup_admin (s);
    auto post = [&] (const std::string &tok, const std::string &path, const std::string &body) {
        std::string csrf = csrf_of (s.serve (req ("GET", path, {}, tok)).body);
        s.serve (req ("POST", path, body + "&csrf=" + csrf, tok));
        return s.serve (req ("GET", path, {}, tok)).body;
    };
    std::string page = post (boss, "/config/circuits", "action=token");
    const std::string head = "circuit HUB Multinet ";
    auto at = page.find (head);
    DN_ASSERT (at != std::string::npos);
    std::string line = page.substr (at, page.find ('<', at) - at);
    DN_ASSERT (contains (line, ":connect --tls --tls-peer SHA256:"));
    auto tk = line.find ("--token ");
    DN_ASSERT (tk != std::string::npos);
    std::string token = line.substr (tk + 8);
    DN_ASSERT_EQ (token.size (), std::size_t (32));
    // Once.
    page = s.serve (req ("GET", "/config/circuits", {}, boss)).body;
    DN_ASSERT (!contains (page, token));

    // Pasted, broken over lines as a shell would have it, it is a circuit;
    // the circuits list does not show the token.
    std::string pasted = "circuit HUB Multinet 127.0.0.1:1:connect --tls \\\r\n"
                         "  --tls-peer SHA256:" + std::string (64, 'a') + " --token " + token;
    std::string enc;
    for (char ch : pasted) {
        if (std::isalnum (static_cast<unsigned char> (ch)) || ch == '-' || ch == '.') enc += ch;
        else { char b[4]; std::snprintf (b, sizeof b, "%%%02X", static_cast<unsigned char> (ch)); enc += b; }
    }
    page = post (boss, "/config/circuits", "action=paste&line=" + enc);
    DN_ASSERT (contains (page, "Circuit added."));
    DN_ASSERT (contains (page, "HUB"));
    DN_ASSERT (!contains (page, token));
}

// The numbering plan: headings, commas in names, and bad lines left out.
DN_TEST (web, the_area_plan_is_read)
{
    AreaPlan p ("/nonexistent/areas.csv");
    DN_ASSERT_EQ (p.problems ().size (), std::size_t (1));
    p.parse ("COUNTRY_OR_REGION,RANGE\r\n# a comment\r\n\r\nGermany,16.1-16.1023\r\n"
             "\"Land, Far\",17.1-17.500\r\nSpare,53.1-63.1023,closed\r\n"
             "Clash,16.5-16.9\r\nNonsense\r\nBack,18.9-18.1\r\n");
    DN_ASSERT_EQ (p.regions ().size (), std::size_t (3));
    DN_ASSERT_EQ (p.problems ().size (), std::size_t (3));
    DN_ASSERT_EQ (p.names (16), std::string ("Germany"));
    DN_ASSERT_EQ (p.names (17), std::string ("Land, Far"));
    DN_ASSERT_EQ (p.names (60), std::string ("Spare"));
    DN_ASSERT (p.names (20).empty ());
    DN_ASSERT (p.find ("16.1-16.1023")->open && !p.find ("53.1-63.1023")->open);
}

// An invite that leaves the region to whoever uses it: they are asked, and
// given the first free addresses there.
DN_TEST (web, an_invite_asks_for_the_region)
{
    TempDir d;
    { std::ofstream f (d.str () + "/areas.csv");
      f << "Germany,16.1-16.1023\nSmall,17.1-17.5\nSpare,18.1-18.1023,closed\n"; }
    Config c = Config::from_string (router_conf (d.str ()) + "\nareas @" + d.str ()
                                    + "/areas.csv\nnode 16.3 TAKEN\n");
    Node n (c);
    Server s (&n, 0, 1);
    std::string boss = setup_admin (s);
    auto invite = [&] {
        std::string csrf = csrf_of (s.serve (req ("GET", "/accounts", {}, boss)).body);
        s.serve (req ("POST", "/accounts", "action=invite&role=user&count=10&csrf=" + csrf, boss));
        std::string page = s.serve (req ("GET", "/accounts", {}, boss)).body;
        auto at = page.find ("/invite?c=");
        DN_ASSERT (at != std::string::npos);
        return page.substr (at + 10, 32);
    };
    auto join = [&] (const std::string &code, const std::string &name, const std::string &region) {
        return s.serve (req ("POST", "/invite", "code=" + code + "&name=" + name + "&region="
                             + region + "&password=long+enough&password2=long+enough")).status;
    };
    std::string code = invite ();
    Request get = req ("GET", "/invite");
    get.query = "c=" + code;
    std::string page = s.serve (get).body;
    DN_ASSERT (contains (page, "What region are you in?") && contains (page, "Germany"));
    DN_ASSERT (!contains (page, "Spare"));
    DN_ASSERT_EQ (join (code, "anna", ""), 200);                // asked again
    DN_ASSERT_EQ (join (code, "anna", "18.1-18.1023"), 200);    // closed
    DN_ASSERT_EQ (join (code, "anna", "17.1-17.5"), 200);       // no room
    DN_ASSERT_EQ (join (code, "anna", "16.1-16.1023"), 303);
    DN_ASSERT_EQ (join (invite (), "bert", "16.1-16.1023"), 303);
    page = s.serve (req ("GET", "/accounts", {}, boss)).body;
    DN_ASSERT (contains (page, "16.4-16.13") && contains (page, "16.14-16.23"));
    // Every region is on the areas page, with nobody there yet.
    page = s.serve (req ("GET", "/areas", {}, boss)).body;
    DN_ASSERT (contains (page, "Small") && contains (page, "nobody yet"));
}

// "Add a connection": the answers make the circuit line, and wrong ones are
// explained.  An endnode keeps to one circuit.
// A server line in the main file is no circuit of the routing layer, but
// the page must know it: or it says Off, and adds another at every click.
DN_TEST (web, a_tls_server_in_the_main_file_is_shown)
{
    const std::string turn_on = "action=add&name=TLS&type=Multinet&device=%3Aserver"
                                "&options=--tls";
    for (bool there : { true, false }) {
        TempDir d;
        const std::string main = d.str () + "/node.conf";
        {
            std::ofstream f (main);
            f << "routing 1.1 --type l1router\nnode 1.1 HUB\n"
                 "http --https-port 8443 --write-config --state " << d.str () << "\n";
            if (there) f << "circuit tls Multinet :server --tls --cost 3\n";
        }
        auto lines = [&] {
            std::ifstream f (main);
            int n = 0;
            for (std::string l; std::getline (f, l);)
                if (contains (l, ":server")) ++n;
            return n;
        };
        Config c = Config::from_file (main);
        Node n (c);
        Server s (&n, 0, 8443);
        const std::string tok = setup_admin (s), path = "/config/circuits";
        std::string page = s.serve (req ("GET", path, {}, tok)).body;
        DN_ASSERT_EQ (contains (page, "Create connection line"), there);
        DN_ASSERT_EQ (contains (page, "Take incoming connections"), !there);
        DN_ASSERT_EQ (contains (page, "<td>TLS</td>"), there);
        for (int i = 0; i < 2; ++i) {
            s.serve (req ("POST", path, turn_on + "&csrf=" + csrf_of (page), tok));
            page = s.serve (req ("GET", path, {}, tok)).body;
            DN_ASSERT (contains (page, "Create connection line"));
            DN_ASSERT_EQ (lines (), 1);
        }
        DN_ASSERT (contains (page, "already: circuit TLS"));
    }
}

DN_TEST (web, adding_a_connection_by_what_it_is)
{
    auto poster = [] (Server &s, const std::string &tok) {
        return [&s, tok] (const std::string &body) {
            const std::string path = "/config/circuits";
            std::string csrf = csrf_of (s.serve (req ("GET", path, {}, tok)).body);
            s.serve (req ("POST", path, body + "&csrf=" + csrf, tok));
            return s.serve (req ("GET", path, {}, tok)).body;
        };
    };
    {
        TempDir d;
        Config c = Config::from_string (router_conf (d.str ()));
        Node n (c);
        Server s (&n, 0, 8443);
        auto post = poster (s, setup_admin (s));
        std::string page = post ("action=add&kind=multinet-out&host=127.0.0.1&port=1&cost=5");
        DN_ASSERT (contains (page, "Multinet 127.0.0.1:1:connect --cost 5"));
        DN_ASSERT (contains (page, "<td>MUL-0</td>"));
        page = post ("action=add&kind=multinet-out&host=127.0.0.1&port=2");
        DN_ASSERT (contains (page, "<td>MUL-1</td>"));
        DN_ASSERT (contains (post ("action=add&kind=multinet-out&host=2001:db8::1&port=1"),
                             "does not take an IPv6 address"));
        DN_ASSERT (contains (post ("action=add&kind=multinet-out&host=hub:700&port=700"),
                             "put the port in its own field"));
        DN_ASSERT (contains (post ("action=add&kind=multinet-in&port=8443"),
                             "port 8443 is used by these web pages"));
        DN_ASSERT (contains (post ("action=add&kind=multinet-in&port=0"), "must be a number"));
        DN_ASSERT (contains (post ("action=add&kind=ethernet&interface="),
                             "choose the network interface"));
    }
    TempDir d;
    Config c = Config::from_string ("routing 1.2 --type endnode\nnode 1.2 EN\n"
                                    "circuit M-0 Multinet 127.0.0.1:1:connect\n"
                                    "http --https-port 1 --state " + d.str () + "\n");
    Node n (c);
    Server s (&n, 0, 1);
    auto post = poster (s, setup_admin (s));
    DN_ASSERT (contains (post ("action=add&kind=multinet-out&host=127.0.0.1&port=2"),
                         "which has one connection"));
    post ("action=remove&name=M-0");
    DN_ASSERT (contains (post ("action=add&kind=multinet-in&port=7000"),
                         "only a router can take connections"));
    DN_ASSERT (contains (post ("action=add&kind=multinet-out&host=127.0.0.1&port=2"),
                         "Circuit added."));
}

// A TLS server line added on the web gets the HTTPS port when it is read
// back at the next start, as one in the main file does.
DN_TEST (web, a_tls_server_from_the_web_starts_again)
{
    TempDir d;
    const std::string overlay = d.str () + "/web.conf";
    { std::ofstream f (overlay); f << "circuit TLS Multinet :server --tls\n"; }
    Config c = Config::from_string (router_conf (d.str ()));
    c.load_overlay (overlay);
    DN_ASSERT_EQ (c.circuits ().size (), std::size_t (1));
    DN_ASSERT_EQ (c.circuits ()[0].device, std::string (":1:server"));
}

// Accounts are made by invite: the role and allocation are decided by who
// makes it, and whoever has the link chooses a name and password, once.
DN_TEST (web, an_invite_makes_the_account_it_says)
{
    TempDir d;
    Config c = Config::from_string (router_conf (d.str ()));
    Node n (c);
    auto s = std::make_unique<Server> (&n, 0, 1);
    std::string boss = setup_admin (*s);
    auto post = [&] (const std::string &tok, const std::string &path, const std::string &body) {
        std::string csrf = csrf_of (s->serve (req ("GET", path, {}, tok)).body);
        s->serve (req ("POST", path, body + "&csrf=" + csrf, tok));
        return s->serve (req ("GET", path, {}, tok)).body;
    };
    // The link, from the page the invite was made on.
    auto link_of = [] (const std::string &page) {
        const std::string head = "https://rtr.example:8443/invite?c=";
        auto at = page.find (head);
        return at == std::string::npos ? std::string ()
                                       : page.substr (at + head.size (), 32);
    };

    // A zone admin for area 1, by invite.
    std::string page = post (boss, "/accounts", "action=invite&role=zone&allocation=1&name=zed");
    DN_ASSERT (contains (page, "Invite made."));
    std::string zcode = link_of (page);
    DN_ASSERT_EQ (zcode.size (), std::size_t (32));
    // Once: the next look lists it, by its first characters only.
    page = s->serve (req ("GET", "/accounts", {}, boss)).body;
    DN_ASSERT (!contains (page, zcode));
    DN_ASSERT (contains (page, zcode.substr (0, 4) + "\xe2\x80\xa6"));

    // Anyone with the link, signed in or not, sees what it gives, the name
    // filled in.
    Response r = s->serve (req ("GET", "/invite", {}, {}));
    DN_ASSERT_EQ (r.status, 404);
    Request get = req ("GET", "/invite");
    get.query = "c=" + zcode;
    r = s->serve (get);
    DN_ASSERT_EQ (r.status, 200);
    DN_ASSERT (contains (r.body, "BOSS has invited you"));
    DN_ASSERT (contains (r.body, "<b>Zone admin</b> for area <b>1</b>"));
    DN_ASSERT (contains (r.body, "value=\"ZED\""));
    // The sign-in page takes the link or the code too, for someone who has
    // it but not the page: the whole link pasted, as the browser sends it,
    // or the code with spaces round it.
    r = s->serve (req ("GET", "/login"));
    DN_ASSERT (contains (r.body, "Have an invite?"));
    DN_ASSERT (contains (r.body, "action=\"/invite\""));
    get.query = "c=https%3A%2F%2Frtr.example%3A8443%2Finvite%3Fc%3D" + zcode;
    r = s->serve (get);
    DN_ASSERT_EQ (r.status, 200);
    DN_ASSERT (contains (r.body, "BOSS has invited you"));
    DN_ASSERT (contains (r.body, "name=\"code\" value=\"" + zcode + "\""));
    get.query = "c=+" + zcode + "+";
    DN_ASSERT_EQ (s->serve (get).status, 200);
    // Passwords that differ, or too short, leave the invite as it was.
    r = s->serve (req ("POST", "/invite", "code=" + zcode + "&name=zed&password=long+enough&password2=other"));
    DN_ASSERT (contains (r.body, "not the same"));
    r = s->serve (req ("POST", "/invite", "code=" + zcode + "&name=zed&password=short&password2=short"));
    DN_ASSERT (contains (r.body, "at least 8"));
    // Taken up, under a name of its own choosing: signed in, with the role.
    r = s->serve (req ("POST", "/invite",
                       "code=" + zcode + "&name=zelda&password=long+enough&password2=long+enough"));
    DN_ASSERT_EQ (header_of (r, "Location"), std::string ("/config"));
    std::string zelda = token_of (r);
    DN_ASSERT (!zelda.empty ());
    page = s->serve (req ("GET", "/config", {}, zelda)).body;
    DN_ASSERT (contains (page, "Welcome, ZELDA."));
    DN_ASSERT (contains (page, "Its Multinet token, shown only now: "));
    DN_ASSERT (contains (page, "Zone admin \xc2\xb7 1"));
    // Once.
    r = s->serve (req ("POST", "/invite",
                       "code=" + zcode + "&name=again&password=long+enough&password2=long+enough"));
    DN_ASSERT_EQ (r.status, 404);
    DN_ASSERT (!contains (s->serve (req ("GET", "/accounts", {}, boss)).body, "AGAIN"));

    // The zone admin invites users in its area only; the range is held for
    // the invite, so no account or other invite may have it meanwhile.
    page = post (zelda, "/accounts", "action=invite&role=user&allocation=2.1-9");
    DN_ASSERT (contains (page, "outside your areas"));
    page = post (zelda, "/accounts", "action=invite&role=zone&allocation=1");
    DN_ASSERT (contains (page, "only users"));
    page = post (zelda, "/accounts", "action=invite&role=user&allocation=1.100-199");
    DN_ASSERT (contains (page, "Invite made."));
    std::string ucode = link_of (page);
    // The expiry is chosen from the form's few, and said.
    DN_ASSERT (contains (page, "name=\"expires\""));
    DN_ASSERT (contains (post (zelda, "/accounts",
        "action=invite&role=user&allocation=1.20-29&expires=99y"), "no such expiry"));
    page = post (zelda, "/accounts", "action=invite&role=user&allocation=1.30-39&expires=1h");
    DN_ASSERT (contains (page, "Invite made.  It works until "));
    // As saved: an hour from now.
    {
        WebAccounts saved (d.str () + "/web-users");
        const long long now = static_cast<long long> (std::time (nullptr));
        bool found = false;
        for (const Invite &v : saved.invites ())
            if (v.allocation () == "1.30-1.39") {
                found = true;
                DN_ASSERT (v.expires > now + 3500 && v.expires <= now + 3600);
            } else {
                DN_ASSERT (v.expires > now + 7 * 24 * 3600 - 100);
            }
        DN_ASSERT (found);
    }
    DN_ASSERT (contains (post (boss, "/accounts", "action=invite&role=user&allocation=1.150-160"),
                         "held for an invite ZELDA made"));
    DN_ASSERT (contains (post (boss, "/accounts",
        "action=add&name=cuckoo&password=long+enough&role=user&allocation=1.150"),
        "held for an invite"));

    // Invites last over a restart.
    s.reset ();
    s = std::make_unique<Server> (&n, 0, 1);
    get.query = "c=" + ucode;
    r = s->serve (get);
    DN_ASSERT (contains (r.body, "<b>User</b> for <b>1.100-1.199</b>"));
    DN_ASSERT (contains (r.body, "ZELDA has invited you"));

    // Cancelled, it is gone, and its range free.
    boss = token_of (s->serve (req ("POST", "/login", "name=boss&password=correct+horse")));
    page = s->serve (req ("GET", "/accounts", {}, boss)).body;
    auto at = page.find ("name=\"invite\" value=\"");
    DN_ASSERT (at != std::string::npos);
    std::string hash = page.substr (at + 21, 64);
    page = post (boss, "/accounts", "action=cancel&invite=" + hash);
    DN_ASSERT (contains (page, "Invite cancelled."));
    DN_ASSERT_EQ (s->serve (get).status, 404);
    DN_ASSERT (contains (post (boss, "/accounts", "action=invite&role=user&allocation=1.150-160"),
                         "Invite made."));

    // Wrong codes, again and again, are held back.
    int refused = 0;
    for (int i = 0; i < 8; ++i) {
        Request bad = req ("GET", "/invite", {}, {}, "198.51.100.7:5000");
        bad.query = "c=" + std::string (32, 'f');
        if (s->serve (bad).status == 429) ++refused;
    }
    DN_ASSERT (refused > 0);
}
#endif

#ifdef DN_WITH_MOPAUTO
// The MOP tab: anyone sees MOP AUTOCONFIG; only a system account changes it.
DN_TEST (web, the_mop_tab_sets_up_autoconfig)
{
    TempDir d;
    Config c = Config::from_string (router_conf (d.str (),
        "circuit eth-0 Ethernet udp:" + std::to_string (free_port ()) + ":127.0.0.1:"
        + std::to_string (free_port ()) + " --mop\n"));
    Node n (c);
    Server s (&n, 0, 1);
    std::string boss = setup_admin (s);
    auto post = [&] (const std::string &tok, const std::string &body) {
        std::string csrf = csrf_of (s.serve (req ("GET", "/config/mop", {}, tok)).body);
        s.serve (req ("POST", "/config/mop", body + "&csrf=" + csrf, tok));
        return s.serve (req ("GET", "/config/mop", {}, tok)).body;
    };
    std::string page = s.serve (req ("GET", "/config/mop", {}, boss)).body;
    DN_ASSERT (contains (page, ">Boot (MOP)</a>"));
    DN_ASSERT (contains (page, "Disabled"));
    DN_ASSERT (contains (page, "Answering on ETH-0"));

    page = post (boss, "action=settings&range=1.160-199&lease_kind=for&amount=3&unit=hours");
    DN_ASSERT (contains (page, "AUTOCONFIG settings saved."));
    mop::AutoConfig *ac = n.mop ()->autoconfig ();
    DN_ASSERT (ac->settings ().first == Nodeid::parse ("1.160"));
    DN_ASSERT (ac->settings ().last == Nodeid::parse ("1.199"));
    DN_ASSERT_EQ (ac->settings ().lease, 3 * 3600LL);
    DN_ASSERT (contains (page, "value=\"3\""));
    DN_ASSERT (contains (post (boss, "action=settings&range=1.199-1.160&lease_kind=never"),
                         "low to high"));
    page = post (boss, "action=settings&range=1.160-1.199&lease_kind=never");
    DN_ASSERT_EQ (ac->settings ().lease, 0LL);
    page = post (boss, "action=toggle");
    DN_ASSERT (contains (page, "AUTOCONFIG is on."));
    DN_ASSERT (ac->settings ().enabled);
    DN_ASSERT (contains (page, "40 of 40 free"));

    // A lease, listed, and released.
    std::string why;
    DN_ASSERT (ac->allocate (Macaddr::parse ("08-00-2b-01-02-03"), std::nullopt, why));
    page = s.serve (req ("GET", "/config/mop", {}, boss)).body;
    DN_ASSERT (contains (page, "1.160") && contains (page, "08-00-2b-01-02-03"));
    page = post (boss, "action=release&mac=08-00-2b-01-02-03");
    DN_ASSERT (contains (page, "Lease released."));
    DN_ASSERT (ac->leases ().empty ());

    // A user looks, but may not change it.
    std::string csrf = csrf_of (s.serve (req ("GET", "/accounts", {}, boss)).body);
    s.serve (req ("POST", "/accounts", "action=add&name=bob&password=long+enough&role=user"
                  "&allocation=1.100-1.150&csrf=" + csrf, boss));
    std::string bob = token_of (s.serve (req ("POST", "/login", "name=bob&password=long+enough",
                                              {}, "127.0.0.1:9")));
    page = s.serve (req ("GET", "/config/mop", {}, bob)).body;
    DN_ASSERT (contains (page, "AUTOCONFIG") && !contains (page, "Release</button>"));
    DN_ASSERT (contains (post (bob, "action=toggle"), "only a system account"));
    DN_ASSERT (ac->settings ().enabled);
}
#endif

DN_TEST (web, zone_admins_and_users_change_only_their_allocation)
{
    TempDir d;
    Config c = Config::from_string (router_conf (d.str (), "node 2.5 FARNOD\n"));
    Node n (c);
    Server s (&n, 0, 1);
    std::string boss = setup_admin (s);
    auto post = [&] (const std::string &tok, const std::string &path, const std::string &body) {
        std::string csrf = csrf_of (s.serve (req ("GET", path, {}, tok)).body);
        s.serve (req ("POST", path, body + "&csrf=" + csrf, tok));
        // The outcome is on the page it goes back to.
        return s.serve (req ("GET", path, {}, tok)).body;
    };
    auto login = [&] (const std::string &name, int port) {
        return token_of (s.serve (req ("POST", "/login", "name=" + name + "&password=long+enough",
                                       {}, "127.0.0.1:" + std::to_string (port))));
    };
    auto name_of = [&] (const char *a) { return n.nicenode (Nodeid::parse (a)).name; };

    // The system account makes a zone admin for area 1.
    DN_ASSERT (contains (post (boss, "/accounts",
        "action=add&name=zed&password=long+enough&role=zone&allocation=1"), "Account ZED added"));
    std::string zed = login ("zed", 1);
    DN_ASSERT (!zed.empty ());
    // The header says who and what.
    DN_ASSERT (contains (s.serve (req ("GET", "/", {}, zed)).body, "Zone admin \xc2\xb7 1"));

    // Names in area 1, not elsewhere, and not this node's own.
    post (zed, "/config/nodes", "action=set&address=1.5&name=ZEDNOD");
    DN_ASSERT_EQ (name_of ("1.5"), std::string ("ZEDNOD"));
    DN_ASSERT (contains (post (zed, "/config/nodes", "action=set&address=2.5&name=MINE"),
                         "2.5 is outside your allocation"));
    DN_ASSERT_EQ (name_of ("2.5"), std::string ("FARNOD"));
    DN_ASSERT (contains (post (zed, "/config/nodes", "action=set&address=1.1&name=NEWRTR"),
                         "needs a system account"));
    // Nor the rest of the node.
    DN_ASSERT (contains (post (zed, "/config/circuits", "action=remove&name=MUL-1"),
                         "only a system account can change that"));

    // Users in area 1 only, and only users.
    DN_ASSERT (contains (post (zed, "/accounts",
        "action=add&name=bob&password=long+enough&role=user&allocation=1.100-200"),
        "Account BOB added"));
    DN_ASSERT (contains (post (zed, "/accounts",
        "action=add&name=far&password=long+enough&role=user&allocation=2.100-200"),
        "outside your areas"));
    DN_ASSERT (contains (post (zed, "/accounts",
        "action=add&name=zz&password=long+enough&role=zone&allocation=1"),
        "only users"));
    DN_ASSERT (contains (post (zed, "/accounts",
        "action=add&name=nul&password=long+enough&role=user&allocation="),
        "give the user a range"));
    std::string all = s.serve (req ("GET", "/accounts", {}, boss)).body;
    DN_ASSERT (!contains (all, "FAR<") && !contains (all, "ZZ<") && !contains (all, "NUL<"));
    // Not the system account, nor itself.
    DN_ASSERT (contains (post (zed, "/accounts", "action=reset&name=boss&password=pwned+you"),
                         "only a system account can change BOSS"));
    DN_ASSERT (contains (post (zed, "/accounts", "action=role&name=zed&role=zone&allocation=1,2"),
                         "may make only users"));
    DN_ASSERT (contains (post (zed, "/accounts", "action=role&name=zed&role=user&allocation=1.1-1.9"),
                         "only a system account can change ZED"));
    DN_ASSERT_EQ (s.serve (req ("GET", "/", {}, zed)).status, 200);    // still a zone admin
    // Its page lists its users, not the system account, under its area,
    // with a form to add another there.
    std::string zpage = s.serve (req ("GET", "/accounts", {}, zed)).body;
    DN_ASSERT (contains (zpage, "BOB"));
    DN_ASSERT (!contains (zpage, "BOSS"));
    DN_ASSERT (contains (zpage, "Invite a user in area 1"));
    DN_ASSERT (!contains (zpage, "Invite a user in area 2"));
    DN_ASSERT (contains (zpage, "1.100-1.200"));
    // And Accounts in the account menu to get there, for it and the system account.
    DN_ASSERT (contains (zpage, "<a href=\"/accounts\">Accounts</a>"));
    DN_ASSERT (contains (s.serve (req ("GET", "/nodes", {}, boss)).body, "href=\"/accounts\""));
    // The system account sees every area, and the system accounts.
    std::string spage = s.serve (req ("GET", "/accounts", {}, boss)).body;
    DN_ASSERT (contains (spage, "Invite a user in area 1"));
    DN_ASSERT (contains (spage, ">System</h2>"));
    // The old address still gets there.
    DN_ASSERT_EQ (header_of (s.serve (req ("GET", "/config/accounts", {}, zed)), "Location"),
                  std::string ("/accounts"));
    // It moves its user's range about inside its areas, not out of them.
    DN_ASSERT (contains (post (zed, "/accounts",
        "action=role&name=bob&role=user&allocation=1.100-1.300"), "Account changed"));
    DN_ASSERT (contains (post (zed, "/accounts",
        "action=role&name=bob&role=user&allocation=2.1-2.9"), "outside your areas"));

    // The user: names in its range.
    std::string bob = login ("bob", 2);
    DN_ASSERT (!bob.empty ());
    post (bob, "/config/nodes", "action=set&address=1.150&name=BOBNOD");
    DN_ASSERT_EQ (name_of ("1.150"), std::string ("BOBNOD"));
    DN_ASSERT (contains (post (bob, "/config/nodes", "action=remove&address=1.5"),
                         "1.5 is outside your allocation"));
    DN_ASSERT_EQ (name_of ("1.5"), std::string ("ZEDNOD"));
    // A name does not move to it from a node outside.
    DN_ASSERT (contains (post (bob, "/config/nodes", "action=set&address=1.151&name=zednod"),
                         "ZEDNOD is the name of 1.5"));
    DN_ASSERT_EQ (name_of ("1.5"), std::string ("ZEDNOD"));
    // Its own may move inside its range.
    post (bob, "/config/nodes", "action=set&address=1.151&name=BOBNOD");
    DN_ASSERT_EQ (name_of ("1.151"), std::string ("BOBNOD"));
    // Only its own names have a remove button.
    std::string bpage = s.serve (req ("GET", "/config/nodes", {}, bob)).body;
    DN_ASSERT (contains (bpage, "value=\"1.151\""));
    DN_ASSERT (!contains (bpage, "value=\"1.5\""));
    // No accounts page for a user, nor a tab for one.
    DN_ASSERT_EQ (s.serve (req ("GET", "/accounts", {}, bob)).status, 303);
    DN_ASSERT (!contains (s.serve (req ("GET", "/nodes", {}, bob)).body, "href=\"/accounts\""));
    // Its name in the header leads to its password.
    DN_ASSERT (contains (bpage, "href=\"/config/password\""));
    // But every monitoring page.
    DN_ASSERT_EQ (s.serve (req ("GET", "/nodes", {}, bob)).status, 200);

    // A zone admin can take its user away.
    DN_ASSERT (contains (post (zed, "/accounts", "action=remove&name=bob"), "Account removed"));
    DN_ASSERT_EQ (header_of (s.serve (req ("GET", "/", {}, bob)), "Location"), std::string ("/login"));
}

DN_TEST (web, failed_logins_are_slowed)
{
    TempDir d;
    Config c = Config::from_string (router_conf (d.str ()));
    Node n (c);
    Server s (&n, 0, 1);
    setup_admin (s);
    // Each attempt from a new port, as a browser makes them.
    for (int i = 0; i < 5; ++i)
        DN_ASSERT_EQ (s.serve (req ("POST", "/login", "name=boss&password=guess",
                                    {}, "192.0.2.1:" + std::to_string (40000 + i))).status, 200);
    // Locked out now, even with the right password.
    DN_ASSERT_EQ (s.serve (req ("POST", "/login", "name=boss&password=correct+horse",
                                {}, "192.0.2.1:41000")).status, 429);
    // Nor in another case.
    DN_ASSERT_EQ (s.serve (req ("POST", "/login", "name=BOSS&password=correct+horse",
                                {}, "192.0.2.1:41001")).status, 429);
    // The same account from somewhere else is not.
    DN_ASSERT_EQ (s.serve (req ("POST", "/login", "name=boss&password=correct+horse",
                                {}, "192.0.2.2:1")).status, 303);
}

// Many people may share an address (CGNAT): one of them guessing at one
// account locks nobody else out, not even from that address.
DN_TEST (web, a_shared_address_is_never_locked_out)
{
    TempDir d;
    Config c = Config::from_string (router_conf (d.str ()));
    Node n (c);
    Server s (&n, 0, 1);
    std::string boss = setup_admin (s);
    std::string csrf = csrf_of (s.serve (req ("GET", "/accounts", {}, boss)).body);
    s.serve (req ("POST", "/accounts",
                  "action=add&name=bob&password=long+enough&role=user&allocation=1.100-200&csrf="
                  + csrf, boss));
    for (int i = 0; i < 6; ++i)
        s.serve (req ("POST", "/login", "name=boss&password=guess",
                      {}, "100.64.0.1:" + std::to_string (40000 + i)));
    DN_ASSERT_EQ (s.serve (req ("POST", "/login", "name=boss&password=correct+horse",
                                {}, "100.64.0.1:41000")).status, 429);
    // Bob, behind the same address, signs in.
    DN_ASSERT_EQ (s.serve (req ("POST", "/login", "name=bob&password=long+enough",
                                {}, "100.64.0.1:41001")).status, 303);
}

// ---------------------------------------------------------- share users

DN_TEST (web, share_users_are_added_for_the_next_connection)
{
    TempDir d;
    fs::create_directories (d.path / "share" / "pub");
    std::ofstream (d.path / "fal.users") << "RICHARD - . rw\n";
    std::string conf = router_conf (d.str (),
        "object --number 17 --name FAL --file dnfal --argument "
        + (d.path / "share").string () + " --argument users="
        + (d.path / "fal.users").string () + "\n");
    Config c = Config::from_string (conf);
    c.finish_web ();
    Node n (c);
    Server s (&n, 0, 1);
    std::string tok = setup_admin (s);
    std::string csrf = csrf_of (s.serve (req ("GET", "/config/shares", {}, tok)).body);

    // A name the share's own file has: refused.
    s.serve (req ("POST", "/config/shares",
                  "action=add&object=FAL&name=richard&password=pw1&directory=pub&access=ro&csrf="
                  + csrf, tok));
    DN_ASSERT (!fs::exists (d.path / "fal-web.users"));
    s.serve (req ("POST", "/config/shares",
                  "action=add&object=FAL&name=guest&password=hello+there&directory=pub"
                  "&access=ro&csrf=" + csrf, tok));
    std::string file = slurp (d.path / "fal-web.users");
    DN_ASSERT (contains (file, "GUEST"));
    DN_ASSERT (!contains (file, "hello there"));

    // dnfal reads them both and lets GUEST in with that password.
    auto users = dap::FalUsers::load_all ({ (d.path / "fal.users").string (),
                                            (d.path / "fal-web.users").string () },
                                          (d.path / "share").string ());
    DN_ASSERT (users.authenticate ("GUEST", "hello there").has_value ());
    DN_ASSERT (!users.authenticate ("GUEST", "wrong").has_value ());
    // And the Files page lists GUEST, without the hash.
    std::string files = s.serve (req ("GET", "/files", {}, tok)).body;
    DN_ASSERT (contains (files, "GUEST"));

    s.serve (req ("POST", "/config/shares", "action=remove&name=guest&csrf=" + csrf, tok));
    DN_ASSERT (!contains (slurp (d.path / "fal-web.users"), "GUEST"));
}

// -------------------------------------------------------- live circuits

DN_TEST (web, a_multinet_circuit_is_added_and_removed_live)
{
    TempDir d;
    std::uint16_t port = free_port ();
    Config rc = Config::from_string (router_conf (d.str ()));
    Node r (rc);
    r.start ();
    auto live = std::make_shared<std::unique_ptr<LiveConfig>> ();
    on_node (r, [&] { *live = std::make_unique<LiveConfig> (&r); return 0; });

    std::string why = on_node (r, [&] {
        return (*live)->add_circuit ("mul-4 Multinet 127.0.0.1:" + std::to_string (port)
                                     + ":listen --t3 2");
    });
    DN_ASSERT_EQ (why, std::string ());
    DN_ASSERT (contains (slurp (d.path / "web.conf"), "circuit MUL-4 Multinet"));

    Config ec = Config::from_string (
        "routing 1.5 --type endnode\nnode 1.5 END\nnode 1.1 RTR\n"
        "circuit mul-0 Multinet 127.0.0.1:" + std::to_string (port) + ":connect --t3 2\n");
    Node e (ec);
    e.start ();
    DN_ASSERT (wait_until ([&] {
        return on_node (r, [&] { return r.routing ()->adjacency_count (); }) == 1; }));

    why = on_node (r, [&] { return (*live)->remove_circuit ("MUL-4"); });
    DN_ASSERT_EQ (why, std::string ());
    DN_ASSERT_EQ (on_node (r, [&] { return r.routing ()->circuits ().size (); }), 0u);
    DN_ASSERT_EQ (on_node (r, [&] { return r.routing ()->adjacency_count (); }), 0u);
    DN_ASSERT (!contains (slurp (d.path / "web.conf"), "MUL-4"));

    // The port is free again: the same circuit can come straight back.
    why = on_node (r, [&] {
        return (*live)->add_circuit ("mul-4 Multinet 127.0.0.1:" + std::to_string (port)
                                     + ":listen --t3 2");
    });
    DN_ASSERT_EQ (why, std::string ());
    DN_ASSERT (wait_until ([&] {
        return on_node (r, [&] { return r.routing ()->adjacency_count (); }) == 1; }));

    // Long enough for the removed one to be freed: nothing may still use it.
    std::this_thread::sleep_for (std::chrono::seconds (6));
    DN_ASSERT_EQ (on_node (r, [&] { return r.routing ()->adjacency_count (); }), 1u);

    e.stop ();
    on_node (r, [&] { live->reset (); return 0; });
    r.stop ();
}

DN_TEST (web, an_ethernet_circuit_is_added_and_removed_live)
{
    TempDir d;
    std::uint16_t pa = free_port (), pb = free_port ();
    Config rc = Config::from_string (router_conf (d.str ()));
    Node r (rc);
    r.start ();
    auto live = std::make_shared<std::unique_ptr<LiveConfig>> ();
    on_node (r, [&] { *live = std::make_unique<LiveConfig> (&r); return 0; });

    // A LAN over UDP, with MOP on it.
    std::string why = on_node (r, [&] {
        return (*live)->add_circuit ("eth-9 Ethernet udp:" + std::to_string (pa)
                                     + ":127.0.0.1:" + std::to_string (pb)
                                     + " --t3 2 --mop");
    });
    DN_ASSERT_EQ (why, std::string ());
    DN_ASSERT (on_node (r, [&] { return r.routing ()->lan_circuit ("ETH-9") != nullptr; }));
    DN_ASSERT (on_node (r, [&] { return r.mop ()->circuit ("ETH-9") != nullptr; }));
    DN_ASSERT (on_node (r, [&] { return (*live)->pending ().empty (); }));

    Config ec = Config::from_string (
        "routing 1.5 --type endnode\nnode 1.5 END\nnode 1.1 RTR\n"
        "circuit eth-0 Ethernet udp:" + std::to_string (pb) + ":127.0.0.1:"
        + std::to_string (pa) + " --t3 2\n");
    Node e (ec);
    e.start ();
    DN_ASSERT (wait_until ([&] {
        return on_node (r, [&] { return r.routing ()->adjacency_count (); }) == 1; }));

    why = on_node (r, [&] { return (*live)->remove_circuit ("eth-9"); });
    DN_ASSERT_EQ (why, std::string ());
    DN_ASSERT (on_node (r, [&] { return r.routing ()->lan_circuit ("ETH-9") == nullptr; }));
    DN_ASSERT (on_node (r, [&] { return r.mop ()->circuit ("ETH-9") == nullptr; }));
    DN_ASSERT_EQ (on_node (r, [&] { return r.routing ()->adjacency_count (); }), 0u);
    // The endnode keeps sending hellos into the void; past the time the
    // removed circuit is freed, nothing may still use it.
    std::this_thread::sleep_for (std::chrono::seconds (6));
    DN_ASSERT_EQ (on_node (r, [&] { return r.routing ()->adjacency_count (); }), 0u);

    // And it comes straight back on the same ports.
    why = on_node (r, [&] {
        return (*live)->add_circuit ("eth-9 Ethernet udp:" + std::to_string (pa)
                                     + ":127.0.0.1:" + std::to_string (pb) + " --t3 2");
    });
    DN_ASSERT_EQ (why, std::string ());
    DN_ASSERT (wait_until ([&] {
        return on_node (r, [&] { return r.routing ()->adjacency_count (); }) == 1; }));

    e.stop ();
    on_node (r, [&] { live->reset (); return 0; });
    r.stop ();
}

DN_TEST (web, a_multinet_server_line_is_added_and_removed_live)
{
    TempDir d;
    std::uint16_t port = free_port ();
    Config rc = Config::from_string (router_conf (d.str ()));
    Node r (rc);
    r.start ();
    auto live = std::make_shared<std::unique_ptr<LiveConfig>> ();
    on_node (r, [&] { *live = std::make_unique<LiveConfig> (&r); return 0; });

    std::string why = on_node (r, [&] {
        return (*live)->add_circuit ("mul Multinet 127.0.0.1:" + std::to_string (port)
                                     + ":server --t3 2");
    });
    DN_ASSERT_EQ (why, std::string ());

    Config ec = Config::from_string (
        "routing 1.5 --type endnode\nnode 1.5 END\nnode 1.1 RTR\n"
        "circuit mul-0 Multinet 127.0.0.1:" + std::to_string (port) + ":connect --t3 2\n");
    Node e (ec);
    e.start ();
    DN_ASSERT (wait_until ([&] {
        return on_node (r, [&] { return r.routing ()->adjacency_count (); }) == 1; }));
    DN_ASSERT_EQ (on_node (r, [&] { return r.routing ()->circuits ().size (); }), 1u);

    // Removing the line takes its connections with it.
    why = on_node (r, [&] { return (*live)->remove_circuit ("mul"); });
    DN_ASSERT_EQ (why, std::string ());
    DN_ASSERT_EQ (on_node (r, [&] { return r.routing ()->circuits ().size (); }), 0u);
    DN_ASSERT_EQ (on_node (r, [&] { return r.routing ()->adjacency_count (); }), 0u);
    std::this_thread::sleep_for (std::chrono::seconds (6));
    DN_ASSERT_EQ (on_node (r, [&] { return r.routing ()->circuits ().size (); }), 0u);

    e.stop ();
    on_node (r, [&] { live->reset (); return 0; });
    r.stop ();
}

DN_TEST (web, changes_can_go_into_the_main_file)
{
    TempDir d;
    fs::path main = d.path / "main.conf";
    std::ofstream (main)
        << "# my node\nrouting 1.1 --type l1router\nnode 1.1 RTR\n"
           "node 1.5 OLDNAM   # the one by the door\n"
           "node 1.6 KEEP --inbound-verification secret\n"
           "circuit mul-1 Multinet 127.0.0.1:1:connect   # to nowhere\n"
           "http --https-port 1 --write-config --state " + d.str () + "\n";
    // An overlay from before --write-config: it moves into the main file.
    std::ofstream (d.path / "web.conf") << "node 1.7 FROMOV\n";
    Config c = Config::from_file (main.string ());
    Node n (c);
    LiveConfig live (&n);
    DN_ASSERT (live.writes_main ());
    DN_ASSERT (!fs::exists (d.path / "web.conf"));
    DN_ASSERT (contains (slurp (main), "node 1.7 FROMOV"));

    DN_ASSERT_EQ (live.set_node_name ("1.5", "NEWNAM"), std::string ());
    DN_ASSERT_EQ (live.remove_node_name ("1.6"), std::string ());
    DN_ASSERT_EQ (live.add_circuit ("mul-2 Multinet 127.0.0.1:2:connect --cost 3"),
                  std::string ());
    DN_ASSERT_EQ (live.remove_circuit ("MUL-1"), std::string ());

    std::string text = slurp (main);
    // Edited where it was, the comment kept.
    DN_ASSERT (contains (text, "node 1.5 NEWNAM   # the one by the door"));
    // Only the name taken out: the verification string stays.
    DN_ASSERT (contains (text, "node 1.6 --inbound-verification secret"));
    DN_ASSERT (contains (text, "# Added on the web configuration pages."));
    DN_ASSERT (contains (text, "circuit MUL-2 Multinet 127.0.0.1:2:connect --cost 3"));
    DN_ASSERT (contains (text, ": circuit mul-1 Multinet 127.0.0.1:1:connect"));
    DN_ASSERT (contains (text, "# my node"));
    // The version before the last change is kept.
    DN_ASSERT (fs::exists (d.path / "main.conf.prev"));

    // And it reads back as the node now is.
    Config again = Config::from_file (main.string ());
    DN_ASSERT_EQ (again.circuits ().size (), 1u);
    DN_ASSERT_EQ (again.circuits ().front ().name, std::string ("MUL-2"));
}

DN_TEST (web, an_unwritable_main_file_falls_back_to_the_overlay)
{
    TempDir d;
    fs::path main = d.path / "main.conf";
    std::ofstream (main) << "routing 1.1 --type l1router\nnode 1.1 RTR\n"
                            "http --https-port 1 --write-config --state " + d.str () + "\n";
    fs::permissions (main, fs::perms::owner_read | fs::perms::group_read);
    Config c = Config::from_file (main.string ());
    Node n (c);
    LiveConfig live (&n);
    if (::geteuid () == 0) return;      // root may write anything
    DN_ASSERT (!live.writes_main ());
    DN_ASSERT (contains (live.why_not_main (), "may not write"));
    DN_ASSERT_EQ (live.set_node_name ("1.5", "FRED"), std::string ());
    DN_ASSERT (contains (slurp (d.path / "web.conf"), "node 1.5 FRED"));
}

// ----------------------------------------------------------------- https

#ifdef DN_HAVE_OPENSSL
DN_TEST (web, the_pages_are_served_over_tls)
{
    TempDir d;
    std::uint16_t port = free_port ();
    Config c = Config::from_string (
        "routing 1.1 --type endnode\nnode 1.1 NODEA\n"
        "circuit mul-0 Multinet 127.0.0.1:1:connect\n"
        "http --https-port " + std::to_string (port) + " --state " + d.str () + "\n");
    Node n (c);
    n.start ();
    DN_ASSERT (fs::exists (d.path / "https-cert.pem"));
    DN_ASSERT ((fs::status (d.path / "https-key.pem").permissions () & fs::perms::group_read)
               == fs::perms::none);

    SSL_CTX *ctx = SSL_CTX_new (TLS_client_method ());
    int fd = ::socket (AF_INET, SOCK_STREAM, 0);
    sockaddr_in a {};
    a.sin_family = AF_INET;
    a.sin_port = htons (port);
    a.sin_addr.s_addr = htonl (INADDR_LOOPBACK);
    std::string got;
    if (::connect (fd, reinterpret_cast<sockaddr *> (&a), sizeof a) == 0) {
        SSL *ssl = SSL_new (ctx);
        SSL_set_fd (ssl, fd);
        if (SSL_connect (ssl) == 1) {
            // No account yet, so the page to make the first admin: the
            // overview would only send the browser there.
            std::string get = "GET /config/setup HTTP/1.1\r\nHost: localhost\r\n\r\n";
            SSL_write (ssl, get.data (), static_cast<int> (get.size ()));
            char buf[4096];
            int k;
            while ((k = SSL_read (ssl, buf, sizeof buf)) > 0) got.append (buf, k);
        }
        SSL_free (ssl);
    }
    ::close (fd);
    SSL_CTX_free (ctx);
    n.stop ();
    DN_ASSERT (contains (got, "HTTP/1.1 200 OK"));
    DN_ASSERT (contains (got, "Strict-Transport-Security"));
    DN_ASSERT (contains (got, "NODEA"));
}
#endif

// ---------------------------------------------------------- setup wizard

namespace {
// The name a configuration gives its own address.
std::string n2_name (const Config &c)
{
    for (const auto &nc : c.nodes ()) if (nc.id == c.routing ()->id) return nc.name;
    return {};
}
}   // namespace

DN_TEST (web, the_setup_file_counts_only_without_a_routing_line)
{
    TempDir d;
    fs::path main = d.path / "main.conf";
    std::ofstream (main) << "http --https-port 1 --state " + d.str () + "\n";
    Config bare = Config::from_file (main.string ());
    DN_ASSERT (bare.needs_setup ());
    DN_ASSERT (!bare.set_up_on_web ());

    std::ofstream (d.path / "setup.conf")
        << "# chosen\nrouting 1.10 --type l1router\nnode 1.10 TAPSRV\n"
           "circuit TAP-0 Ethernet tap:decnet0 --mop\n";
    Config set = Config::from_file (main.string ());
    DN_ASSERT (!set.needs_setup ());
    DN_ASSERT (set.set_up_on_web ());
    DN_ASSERT (set.routing ()->id == Nodeid (1, 10));
    DN_ASSERT_EQ (set.circuits ().size (), 1u);

    // A main file with an address of its own never reads it.
    std::ofstream (main) << "routing 1.1\nnode 1.1 MINE\n"
                            "http --https-port 1 --state " + d.str () + "\n";
    Config own = Config::from_file (main.string ());
    DN_ASSERT (own.routing ()->id == Nodeid (1, 1));
    DN_ASSERT (own.circuits ().empty ());
    DN_ASSERT (!own.set_up_on_web ());

    // And it holds only what the wizard writes.
    std::ofstream (main) << "http --https-port 1 --state " + d.str () + "\n";
    std::ofstream (d.path / "setup.conf") << "routing 1.10\napi /tmp/x.sock\n";
    bool threw = false;
    try { Config::from_file (main.string ()); } catch (const std::exception &) { threw = true; }
    DN_ASSERT (threw);
}

DN_TEST (web, a_node_with_no_address_is_set_up_by_the_wizard)
{
    TempDir d;
    fs::path main = d.path / "main.conf";
    std::ofstream (main) << "http --https-port 1 --state " + d.str () + "\n";
    Config c = Config::from_file (main.string ());
    Node n (c);
    bool restarted = false;
    n.set_restart_hook ([&] { restarted = true; });
    Server s (&n, 0, 1);

    // The first account goes on to the wizard, and so does every setting.
    Response made = s.serve (req ("POST", "/config/setup",
                                  "name=boss&password=correct+horse&password2=correct+horse"));
    DN_ASSERT_EQ (header_of (made, "Location"), std::string ("/config/wizard"));
    std::string boss = token_of (made);
    DN_ASSERT_EQ (header_of (s.serve (req ("GET", "/config/circuits", {}, boss)), "Location"),
                  std::string ("/config/wizard"));
    DN_ASSERT_EQ (s.serve (req ("GET", "/config/password", {}, boss)).status, 200);
    DN_ASSERT (contains (s.serve (req ("GET", "/", {}, boss)).body, "href=\"/config/wizard\""));

    std::string page = s.serve (req ("GET", "/config/wizard", {}, boss)).body;
    DN_ASSERT (contains (page, "Local server for simulators (TAP)"));
    DN_ASSERT (contains (page, "Endnode on this LAN"));
    const std::string csrf = "&csrf=" + csrf_of (page);
    auto post = [&] (const std::string &body) {
        return s.serve (req ("POST", "/config/wizard", "action=setup&" + body + csrf, boss));
    };

    // Answers that will not do are said so, and nothing is written.
    DN_ASSERT (contains (post ("kind=tap&address=1.2000&name=TAPSRV&tap=decnet0").body,
                         "give the address as AREA.NODE"));
    DN_ASSERT (contains (post ("kind=tap&address=1.10&name=%21%21&tap=decnet0").body,
                         "up to 6 letters and digits"));
    DN_ASSERT (contains (post ("kind=tap&address=1.10&name=TAPSRV&tap=a+b").body,
                         "TAP device"));
    DN_ASSERT (contains (post ("kind=tap&address=1.10&name=TAPSRV&tap=decnet0"
                               "&uplink=circuit+HUB+Ethernet+x").body,
                         "circuit NAME Multinet"));
    DN_ASSERT (contains (post ("kind=lan&address=1.10&name=TAPSRV&interface=nosuch0").body,
                         "wired interfaces"));
#ifdef DN_WITH_MOPAUTO
    DN_ASSERT (contains (post ("kind=tap&address=1.10&name=TAPSRV&tap=decnet0"
                               "&range=2.11-2.19").body, "this node&#39;s area"));
    DN_ASSERT (contains (post ("kind=tap&address=1.10&name=TAPSRV&tap=decnet0"
                               "&range=1.5-1.19").body, "own address is in the range"));
#endif
    DN_ASSERT (!fs::exists (d.path / "setup.conf"));
    DN_ASSERT (!restarted);

    // A TAP server with a hub to call, and addresses for the simulators.
    Response done = post ("kind=tap&address=1.10&name=tapsrv&tap=decnet0&range=1.11-1.19"
                          "&uplink=circuit+HUB+Multinet+hub.example.org%3A443%3Aconnect"
                          "+--tls+--websocket+--token+abc");
    DN_ASSERT_EQ (done.status, 200);
    DN_ASSERT (contains (done.body, "This node is now 1.10 TAPSRV"));
    DN_ASSERT (restarted);
    std::string text = slurp (d.path / "setup.conf");
    DN_ASSERT (contains (text, "routing 1.10 --type l1router\n"));
    DN_ASSERT (contains (text, "node 1.10 TAPSRV\n"));
    DN_ASSERT (contains (text, "circuit TAP-0 Ethernet tap:decnet0 --mop\n"));
    DN_ASSERT (contains (text, "circuit HUB Multinet hub.example.org:443:connect --tls "
                               "--websocket --token abc\n"));
    // The token: for decnetd only.
    DN_ASSERT_EQ (fs::status (d.path / "setup.conf").permissions () & fs::perms::all,
                  fs::perms::owner_read | fs::perms::owner_write);
#ifdef DN_WITH_MOPAUTO
    DN_ASSERT (contains (slurp (d.path / "mop-autoconfig"), "settings enabled 1.11-1.19"));
#endif

    // After the restart it is that node, and the wizard has gone.
    Config again = Config::from_file (main.string ());
    DN_ASSERT (again.routing ()->id == Nodeid (1, 10));
    DN_ASSERT_EQ (n2_name (again), std::string ("TAPSRV"));
    DN_ASSERT_EQ (again.circuits ().size (), 2u);
    Node n2 (again);
    Server s2 (&n2, 0, 1);
    Response in = s2.serve (req ("POST", "/login", "name=boss&password=correct+horse"));
    std::string tok = token_of (in);
    DN_ASSERT_EQ (header_of (s2.serve (req ("GET", "/config/wizard", {}, tok)), "Location"),
                  std::string ("/config"));
    DN_ASSERT (!contains (s2.serve (req ("GET", "/", {}, tok)).body, "no DECnet address yet"));
}
