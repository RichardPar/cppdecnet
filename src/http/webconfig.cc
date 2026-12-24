// src/http/webconfig.cc -- the web configuration pages, and the sign-in
// in front of every page.
//
// /login, /logout, /invite, /accounts and everything under /config.
// Served only over HTTPS; a plain HTTP request is sent there.  Every page,
// the monitoring pages too (sign_in_gate), needs a signed-in account,
// except the login page, an invite's page (for whoever has its code) and,
// while there is no account at all, the page that makes the first admin,
// which only a browser on the home network gets.
//
// Forms are plain HTML posts, no scripts.  Each carries the session's form
// token, and a post whose Origin is another site is refused, so a page
// elsewhere cannot make a signed-in browser change things.  Everyone may
// look.  A system account may change anything; a zone admin the names in
// its areas and the users there; a user the names in its ranges (see
// auth.h).  Anyone may change their own password.

#include "decnet/http/server.h"

#include "decnet/areaplan.h"
#include "decnet/common/logging.h"
#include "decnet/config.h"
#include "decnet/dap/fal_users.h"
#include "decnet/datalink/datalink.h"
#include "decnet/http/auth.h"
#include "decnet/http/tls.h"
#include "decnet/liveconfig.h"
#include "decnet/dhcp.h"         // empty without DN_WITH_DECDHCP
#include "decnet/mop/autoconfig.h"  // empty without DN_WITH_MOPAUTO
#include "decnet/mop/mop.h"
#include "decnet/node.h"
#include "decnet/routing/lan.h"
#include "decnet/routing/ptp.h"
#include "decnet/routing/routing.h"

#include "pages.h"

#ifndef _WIN32
#include <unistd.h>
#endif

#include <algorithm>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <set>
#include <sstream>

namespace decnet::http {

using namespace detail;

namespace {

constexpr const char *cookie_name = "dnsession";

struct Section {
    const char *slug;
    const char *title;
    Role        least;          // to see it
};

constexpr Section sections[] = {
    { "",         "General",   Role::user },
    { "nodes",    "Node names", Role::user },
    { "circuits", "Connections", Role::user },
    { "shares",   "File shares", Role::user },
#ifdef DN_WITH_DECDHCP
    { "dhcp",     "DECDHCP",   Role::user },
#endif
#ifdef DN_WITH_MOPAUTO
    { "mop",      "Boot (MOP)", Role::user },
#endif
    // Not a tab: the name in the header and the Accounts page lead there.
    { "password", "Your password", Role::user },
};

// The Host header, if it is a plain host[:port], without the port.
std::string host_of (const Request &req)
{
    std::string h = req.header ("host");
    for (char c : h)
        if (!std::isalnum (static_cast<unsigned char> (c))
            && c != '.' && c != '-' && c != ':' && c != '[' && c != ']')
            return "localhost";
    if (h.empty ()) return "localhost";
    if (h.front () == '[') {
        auto e = h.find (']');
        return e == std::string::npos ? "localhost" : h.substr (0, e + 1);
    }
    if (auto c = h.find (':'); c != std::string::npos) h.erase (c);
    return h;
}

std::string session_cookie (const std::string &token, bool clear = false)
{
    if (clear)
        return std::string (cookie_name) + "=; Path=/; HttpOnly; Secure; "
               "SameSite=Strict; Max-Age=0";
    return std::string (cookie_name) + "=" + token + "; Path=/; HttpOnly; "
           "Secure; SameSite=Strict; Max-Age=43200";
}

std::string hidden_csrf (const Session *s)
{
    return s ? "<input type=\"hidden\" name=\"csrf\" value=\"" + s->csrf + "\">"
             : std::string ();
}

// A form posting to action, with the token and a hidden "action" field.
std::string form_open (const std::string &target, const std::string &action,
                       const Session *s, const char *cls = "row")
{
    return "<form method=\"post\" action=\"" + escape (target) + "\" class=\""
         + cls + "\">" + hidden_csrf (s)
         + "<input type=\"hidden\" name=\"action\" value=\"" + escape (action) + "\">";
}

std::string input (const char *name, const char *label, const char *type = "text",
                   const std::string &value = {}, const char *extra = "")
{
    std::string h = "<label><span>";
    h += label;
    h += "</span><input type=\"";
    h += type;
    h += "\" name=\"";
    h += name;
    h += "\"";
    if (!value.empty ()) h += " value=\"" + escape (value) + "\"";
    h += " ";
    h += extra;
    h += "></label>";
    return h;
}

std::string notice (const std::string &note, const std::string &error)
{
    std::string h;
    if (!error.empty ())
        h += "<div class=\"flash bad\">" + escape (error) + "</div>\n";
    if (!note.empty ())
        h += "<div class=\"flash ok\">" + escape (note) + "</div>\n";
    return h;
}

// The Multinet over TLS circuit line a token was just made for, once: a
// box to select and copy (the pages have no scripts, so no Copy button).
std::string connect_box (Session *s)
{
    if (!s || s->connect_line.empty ()) return {};
    std::string line = std::move (s->connect_line);
    s->connect_line.clear ();
    return "<div class=\"flash ok\"><p>The other node's circuit line, ready to copy.  "
           "Paste it into that node's Circuits page (Add a connection, Another cppdecnet "
           "node), or "
           "into its configuration file as it is.  It holds the token, so keep it "
           "secret; it is not shown again.</p>"
           "<textarea class=\"mono copy\" rows=\"3\" readonly spellcheck=\"false\" "
           "aria-label=\"Circuit line\">" + escape (line) + "</textarea></div>\n";
}

// The address this site was reached at, host and port, as the browser
// asked for it (behind a tunnel, the public name, with no port): for a link
// to send to someone else.
std::string site_of (const Request &req)
{
    std::string h = req.header ("host");
    for (char c : h)
        if (!std::isalnum (static_cast<unsigned char> (c))
            && c != '.' && c != '-' && c != ':' && c != '[' && c != ']')
            return "localhost";
    return h.empty () ? std::string ("localhost") : h;
}

// An invite's code from what was typed on the sign-in page: the code, or
// the whole link it came in (…/invite?c=CODE), with stray spaces.
std::string invite_code (std::string s)
{
    auto blank = [] (unsigned char ch) { return std::isspace (ch) != 0; };
    while (!s.empty () && blank (s.back ())) s.pop_back ();
    std::size_t b = 0;
    while (b < s.size () && blank (s[b])) ++b;
    s.erase (0, b);
    if (auto q = s.find ('?'); q != std::string::npos) {
        for (std::size_t at = q + 1; at < s.size ();) {
            std::size_t end = s.find_first_of ("&#", at);
            if (end == std::string::npos) end = s.size ();
            if (s.compare (at, 2, "c=") == 0) return s.substr (at + 2, end - at - 2);
            at = end + 1;
        }
    }
    return s;
}

// The link to an invite just made, once, to copy and send.
std::string invite_box (Session *s)
{
    if (!s || s->invite_link.empty ()) return {};
    std::string link = std::move (s->invite_link);
    s->invite_link.clear ();
    return "<div class=\"flash ok\"><p>The invite link, ready to copy and send.  "
           "Whoever opens it chooses an account name and password, and gets the "
           "role and allocation it says, once.  It works until it expires, is used "
           "or is cancelled below; it is not shown again.</p>"
           "<textarea class=\"mono copy\" rows=\"2\" readonly spellcheck=\"false\" "
           "aria-label=\"Invite link\">" + escape (link) + "</textarea></div>\n";
}

// A time as a date for the pages: "17 Dec 2026 21:30 UTC".
std::string when_text (long long t)
{
    std::time_t tt = static_cast<std::time_t> (t);
    std::tm tm {};
#ifdef _WIN32
    gmtime_s (&tm, &tt);
#else
    gmtime_r (&tt, &tm);
#endif
    char buf[40];
    std::strftime (buf, sizeof buf, "%d %b %Y %H:%M UTC", &tm);
    return buf;
}

// How long an invite lasts: the choices on the forms, in seconds.
struct Lifetime { const char *value; const char *title; long long seconds; };
constexpr Lifetime lifetimes[] = {
    { "1h",  "1 hour",  3600 },
    { "1d",  "1 day",   24 * 3600 },
    { "3d",  "3 days",  3 * 24 * 3600 },
    { "7d",  "7 days",  7 * 24 * 3600 },
    { "30d", "30 days", 30 * 24 * 3600 },
};

std::string expiry_select ()
{
    std::string h = "<label><span>Expires after</span><select name=\"expires\">";
    for (const Lifetime &l : lifetimes) {
        h += "<option value=\"";
        h += l.value;
        h += "\"";
        if (l.seconds == WebAccounts::invite_life) h += " selected";
        h += ">";
        h += l.title;
        h += "</option>";
    }
    return h + "</select></label>";
}

// The lifetime a form chose, in seconds; 0 if none of them.  Nothing
// chosen is the usual seven days.
long long chosen_lifetime (const std::string &v)
{
    if (v.empty ()) return WebAccounts::invite_life;
    for (const Lifetime &l : lifetimes)
        if (v == l.value) return l.seconds;
    return 0;
}

// What an account with this role and allocation may do, in a sentence.
std::string what_role_gives (const WebAccount &a)
{
    switch (a.role) {
    case Role::system:
        return "a <b>System</b> account: it may change everything on this node, "
               "and every account";
    case Role::zone:
        return "a <b>Zone admin</b> for area" + std::string (a.areas.size () == 1 ? " " : "s ")
             + "<b>" + escape (a.allocation ()) + "</b>: it may name the nodes there, "
               "and invite and look after the users there";
    case Role::user:
        return "a <b>User</b> for <b>" + escape (a.allocation ()) + "</b>: it may name "
               "the nodes in that range, and connect a cppdecnet node of its own, with "
               "an address there, to this one by Multinet over TLS";
    }
    return {};
}

// Whose areas an account's allocation is in, by the numbering plan:
// " Area 29 is United Kingdom."  Empty for those not in it.
std::string whose_areas (const AreaPlan *plan, const WebAccount &a)
{
    if (!plan) return {};
    std::set<unsigned> in (a.areas.begin (), a.areas.end ());
    for (const AddressRange &r : a.ranges) in.insert (r.first.area ());
    std::string out;
    for (unsigned n : in)
        if (std::string who = plan->names (n); !who.empty ())
            out += " Area " + std::to_string (n) + " is " + escape (who) + ".";
    return out;
}

// What was typed as an allocation, in a region of the plan: a user's
// ranges may leave the area out (100-199), and a zone admin's may be left
// out altogether, for all of the region's areas.  Empty and why set if it
// cannot be.
std::string in_region (const Region &r, Role role, const std::string &typed,
                       std::string &why)
{
    if (role == Role::system) return typed;
    if (typed.find_first_not_of (" \t,") == std::string::npos) {
        if (role == Role::user) return {};      // the server finds some
        std::string all;
        for (unsigned a = r.first.area (); a <= r.last.area (); ++a) {
            if (!r.has_all_of (a)) {
                why = r.name + " has only part of area " + std::to_string (a)
                    + ", and a zone admin has whole areas";
                return {};
            }
            all += (all.empty () ? "" : ",") + std::to_string (a);
        }
        return all;
    }
    if (role == Role::zone || !r.one_area ()) return typed;
    std::string out, item;
    auto done = [&] {
        if (!item.empty () && item.substr (0, item.find ('-')).find ('.') == std::string::npos)
            item = std::to_string (r.first.area ()) + "." + item;
        out += item;
        item.clear ();
    };
    for (char c : typed) {
        if (c == ',' || std::isspace (static_cast<unsigned char> (c))) { done (); out += c; }
        else item += c;
    }
    done ();
    return out;
}

// Is all of alloc in the region?  Empty, or why not.
std::string outside_region (const Region &r, const Allocation &alloc)
{
    for (unsigned a : alloc.areas)
        if (!r.has_all_of (a))
            return "area " + std::to_string (a) + " is not in " + r.name + ", " + r.range ();
    for (const AddressRange &x : alloc.ranges)
        if (!r.contains (x.first, x.last))
            return x.str () + " is not in " + r.name + ", " + r.range ();
    return {};
}

// The names of this computer's wired Ethernet interfaces and bridges, which
// can carry DECnet's addresses (Wi-Fi does not).  Empty where that cannot be
// told, or without pcap.
std::vector<std::string> ethernet_interfaces ()
{
    std::vector<std::string> out;
#if DN_HAVE_PCAP
    namespace fs = std::filesystem;
    std::error_code ec;
    for (fs::directory_iterator it ("/sys/class/net", ec), end; !ec && it != end;
         it.increment (ec)) {
        const std::string n = it->path ().filename ().string ();
        bool skip = n == "lo";
        for (const char *pre : { "veth", "docker", "virbr", "podman", "cni", "tun", "wg" })
            if (n.rfind (pre, 0) == 0) skip = true;
        std::error_code e2;
        if (skip || fs::exists (it->path () / "wireless", e2)) continue;
        std::ifstream f (it->path () / "type");
        int type = 0;
        if (f >> type && type == 1) out.push_back (n);
    }
    std::sort (out.begin (), out.end ());
#endif
    return out;
}

// The circuit line for what the "Add a connection" forms ask, without its
// name: empty and why set if an answer will not do.  web_ports are taken by
// these pages.
std::string connection_line (const Request &req, const std::set<unsigned> &web_ports,
                             std::string &why)
{
    const std::string kind = req.form ("kind");
    auto field = [&] (const char *name) {
        std::string v = req.form (name);
        const auto a = v.find_first_not_of (" \t\r\n");
        return a == std::string::npos ? std::string ()
                                      : v.substr (a, v.find_last_not_of (" \t\r\n") - a + 1);
    };
    auto number = [&] (const char *name, const char *what, unsigned lo, unsigned hi,
                       const char *otherwise) {
        const std::string v = field (name).empty () ? otherwise : field (name);
        const bool digits = !v.empty () && v.size () <= 8
                         && v.find_first_not_of ("0123456789") == std::string::npos;
        if (!digits || std::stoul (v) < lo || std::stoul (v) > hi)
            if (why.empty ())
                why = std::string (what) + " must be a number, " + std::to_string (lo) + " to "
                    + std::to_string (hi);
        return v;
    };
    auto host = [&] {
        std::string v = field ("host");
        for (char c : v)
            if (!std::isalnum (static_cast<unsigned char> (c))
                && c != '.' && c != '-' && c != ':' && c != '[' && c != ']' && c != '_')
                v.clear ();
        if (v.empty () && why.empty ())
            why = "give the other node's internet address or host name, as "
                  "hub.example.org or 192.0.2.7";
        // host:port typed in the one field.
        if (std::count (v.begin (), v.end (), ':') == 1 && why.empty ())
            why = "put the port in its own field, not after the address";
        if (std::count (v.begin (), v.end (), ':') > 1 && v[0] != '[') v = "[" + v + "]";
        return v;
    };

    std::string line;
    if (kind == "multinet-out") {
        const std::string h = host ();
        if (h.find ('[') != std::string::npos && why.empty ())
            why = "a Multinet connection does not take an IPv6 address: give the node's "
                  "host name";
        line = "Multinet " + h + ":" + number ("port", "The port", 1, 65535, "700") + ":connect";
    } else if (kind == "multinet-in") {
        const std::string p = number ("port", "The port", 1, 65535, "700");
        if (why.empty () && web_ports.count (static_cast<unsigned> (std::stoul (p))))
            why = "port " + p + " is used by these web pages.  Nodes calling by TLS share it "
                  "already: for those use Incoming connection.  For older nodes choose "
                  "another port";
        line = "Multinet :" + p + ":server";
    } else if (kind == "ethernet") {
        const std::string i = field ("interface");
        if (i.empty () || i.find_first_of (" \t:") != std::string::npos)
            why = "choose the network interface";
        line = "Ethernet pcap:" + i;
    } else if (kind == "vxlan-join") {
        const std::string h = host ();
        line = "Ethernet vxlan:" + h + ":" + number ("port", "The port", 1, 65535, "4789")
             + ":" + number ("vni", "The network number", 1, 16777215, "1");
    } else if (kind == "vxlan-host") {
        line = "Ethernet vxlan:" + number ("port", "The port", 1, 65535, "4789")
             + ":" + number ("vni", "The network number", 1, 16777215, "1");
        std::string allow;
        for (char c : field ("allow")) {
            if (std::isspace (static_cast<unsigned char> (c))) c = ',';
            if (c == ',' && (allow.empty () || allow.back () == ',')) continue;
            if (!std::isalnum (static_cast<unsigned char> (c)) && c != ',' && c != '.'
                && c != ':' && c != '/' && why.empty ())
                why = "the computers allowed are addresses, as 192.0.2.7, 192.0.2.8";
            allow += c;
        }
        while (!allow.empty () && allow.back () == ',') allow.pop_back ();
        if (!allow.empty ()) line += " --allow " + allow;
    } else {
        why = "choose what to connect";
    }
    if (line.rfind ("Ethernet", 0) == 0 && !req.form ("mop").empty ()) line += " --mop";
    if (!field ("cost").empty ())
        line += " --cost " + number ("cost", "The cost", 1, 25, "");
    return why.empty () ? line : std::string ();
}

// A circuit line as shown on the page: the value of --token hidden.
std::string hide_token (std::string line)
{
    const std::string opt = "--token";
    for (std::size_t at = line.find (opt); at != std::string::npos;
         at = line.find (opt, at + opt.size ())) {
        std::size_t v = line.find_first_not_of (" \t=", at + opt.size ());
        if (v == std::string::npos || v == at + opt.size ()) continue;
        std::size_t e = line.find_first_of (" \t", v);
        if (e == std::string::npos) e = line.size ();
        line.replace (v, e - v, e - v > 4 ? line.substr (v, 4) + "\xe2\x80\xa6"
                                          : std::string ("\xe2\x80\xa6"));
    }
    return line;
}

// A circuit line pasted in: one line, without a leading "circuit", however
// it was broken (a "\" at a line's end continues it, as in a shell).
std::string pasted_line (const std::string &text)
{
    std::string out;
    for (std::size_t i = 0; i < text.size (); ++i) {
        char c = text[i];
        if (c == '\\') {
            std::size_t j = text.find_first_not_of (" \t", i + 1);
            if (j == std::string::npos || text[j] == '\r' || text[j] == '\n') c = ' ';
        }
        if (c == '\r' || c == '\n' || c == '\t') c = ' ';
        if (c == ' ' && (out.empty () || out.back () == ' ')) continue;
        out += c;
    }
    while (!out.empty () && out.back () == ' ') out.pop_back ();
    if (out.size () > 8 && out.compare (0, 8, "circuit ") == 0) out.erase (0, 8);
    return out;
}

// Where to go after signing in: a page of this site, from the login
// form's "next" field.  Anything else (another site, "//host", a header
// smuggled in) goes to the overview.
std::string after_login (const std::string &next)
{
    if (next.size () < 2 || next[0] != '/' || next[1] == '/'
        || next[1] == '\\')
        return "/";
    for (char c : next)
        if (static_cast<unsigned char> (c) < 0x20 || c == 0x7f || c == '\\')
            return "/";
    if (next == "/login" || next == "/logout" || next.rfind ("/login?", 0) == 0)
        return "/";
    return next;
}

// Escape s for a query string.
std::string url_encode (const std::string &s)
{
    static const char hex[] = "0123456789ABCDEF";
    std::string out;
    for (char ch : s) {
        auto c = static_cast<unsigned char> (ch);
        if (std::isalnum (c) || c == '-' || c == '_' || c == '.' || c == '~'
            || c == '/') {
            out += static_cast<char> (c);
        } else {
            out += '%';
            out += hex[c >> 4];
            out += hex[c & 15];
        }
    }
    return out;
}

// s without the spaces round it.
std::string trim (const std::string &s)
{
    auto a = s.find_first_not_of (" \t");
    if (a == std::string::npos) return {};
    return s.substr (a, s.find_last_not_of (" \t") - a + 1);
}

// The path and query the request asked for.
std::string target_of (const Request &req)
{
    return req.query.empty () ? req.path : req.path + "?" + req.query;
}

// Subdirectories of root, one level down, for the share user form.
std::vector<std::string> share_dirs (const std::string &root)
{
    std::vector<std::string> out { "." };
    std::error_code ec;
    for (std::filesystem::directory_iterator it (root, ec), end; !ec && it != end;
         it.increment (ec)) {
        std::error_code e2;
        if (it->is_directory (e2))
            out.push_back (it->path ().filename ().string ());
        if (out.size () > 200) break;
    }
    std::sort (out.begin () + 1, out.end ());
    return out;
}

}   // namespace

// --------------------------------------------------------------- gating

bool Server::can_set_up (const Request &req) const
{
    return accounts_ && accounts_->empty ()
        && on_home_network (req.peer, node_->config ().setup_from ());
}

std::string Server::may_name (const WebAccount &who, Nodeid id) const
{
    if (who.role == Role::system) return {};
    if (node_ && id == node_->nicenode ().id)
        return "this node's own name needs a system account";
    if (!who.covers (id)) return id.str () + " is outside your allocation";
    return {};
}

Session *Server::signed_in (const Request &req)
{
    if (!sessions_ || !accounts_) return nullptr;
    Session *s = sessions_->find (req.cookie (cookie_name));
    // An account that has gone, or changed role, takes its session with it.
    if (s) {
        const WebAccount *a = accounts_->find (s->user);
        if (!a) { sessions_->close (s->token); s = nullptr; }
        else { s->role = a->role; s->allocation = a->allocation (); }
    }
    return s;
}

std::optional<Response> Server::sign_in_gate (const Request &req, Session *&who)
{
    who = nullptr;
    // No HTTPS configured: nowhere to sign in safely, so the pages are
    // open, as --https-port 0 asks.
    if (!https_port_) return std::nullopt;

    const std::string head = site_head (node_, nullptr, false);
    if (!tls_ || !accounts_ || !sessions_) {
        // HTTPS was asked for and is not working: show nothing rather than
        // fall back to pages anyone could read.
        Response r;
        r.status = 503;
        r.body = message_page ("Unavailable", tls_available ()
            ? "HTTPS could not be started, so the pages, which need a "
              "sign-in, are not served; see the log"
            : "this decnetd was built without OpenSSL, so it cannot offer "
              "the sign-in the pages need; build it with OpenSSL, or give "
              "the http line --https-port 0 to serve them to anyone", head);
        return r;
    }
    if (!req.secure)
        return Response::redirect ("https://" + host_of (req) + ":"
                                   + std::to_string (https_port_)
                                   + target_of (req));
    if (accounts_->empty ()) return Response::redirect ("/config/setup");
    if ((who = signed_in (req))) return std::nullopt;
    std::string to = "/login";
    if (target_of (req) != "/") to += "?next=" + url_encode (target_of (req));
    return Response::redirect (to);
}

Response Server::config (const Request &req)
{
    // The accounts were a configuration section, and are a page of their
    // own now: old links still get there.
    if (req.path == "/config/accounts") {
        if (req.method != "POST") return Response::redirect ("/accounts");
        Request moved = req;
        moved.path = "/accounts";
        return config (moved);
    }
    const std::string head = site_head (node_, "config");
    if (!node_ || !node_->config ().web_config ())
        return Response { 404, "text/html; charset=utf-8",
                          message_page ("Not found", "web configuration is not "
                                        "set up: it needs http --https-port",
                                        head), {} };
    if (!tls_ || !live_) {
        Response r;
        r.status = 500;
        r.body = message_page ("Configuration", tls_available ()
            ? "HTTPS could not be started; see the log"
            : "this decnetd was built without OpenSSL, so it cannot serve "
              "the configuration pages", head);
        return r;
    }
    if (!req.secure) {
        // Never over plain HTTP: the password and the session would cross
        // the network in the clear.
        std::string to = "https://" + host_of (req) + ":"
                       + std::to_string (https_port_) + target_of (req);
        return Response::redirect (to);
    }

    const bool post = req.method == "POST";
    if (post) {
        // Refuse a post a page on another site made the browser send.
        std::string origin = req.header ("origin");
        if (!origin.empty () && origin != "null") {
            std::string want = "https://" + req.header ("host");
            if (origin != want) {
                DN_WARN ("web configuration: post from {} refused (origin {})",
                         req.peer, origin);
                Response r;
                r.status = 403;
                r.body = message_page ("Refused", "that form came from another "
                                       "site", head);
                return r;
            }
        }
    }

    // No account yet: only the first admin can be made, from home.
    if (accounts_->empty ()) {
        if (req.path != "/config/setup")
            return Response::redirect ("/config/setup");
        if (!can_set_up (req)) {
            Response r;
            r.status = 403;
            r.body = message_page ("Configuration", "there is no system account "
                "yet; the first one can be made only from a browser on this "
                "node's home network", head);
            return r;
        }
        if (!post) return setup_page (req);
        std::string name = req.form ("name"), pw = req.form ("password");
        if (pw != req.form ("password2"))
            return setup_page (req, "the two passwords are not the same");
        if (std::string why = accounts_->add (name, pw, Role::system); !why.empty ())
            return setup_page (req, why);
        DN_WARN ("web configuration: first system account {} made from {}",
                 name, req.peer);
        const Session &s = sessions_->open (*accounts_->find (name));
        Response r = Response::redirect (node_->config ().needs_setup ()
                                         ? "/config/wizard" : "/config");
        r.headers.push_back ({ "Set-Cookie", session_cookie (s.token) });
        return r;
    }

    if (req.path == "/invite") return invite (req);

    Session *s = signed_in (req);

    if (req.path == "/login") {
        const std::string next = after_login (post ? req.form ("next")
                                                   : req.param ("next"));
        if (s) return Response::redirect (next);
        if (!post) return login_page (req);
        // By address and account: a browser uses a new port for every
        // connection, and many people may share an address.
        std::string addr = req.peer;
        if (auto c = addr.rfind (':'); c != std::string::npos) addr.erase (c);
        const std::string account = req.form ("name");
        if (!throttle_->allowed (addr, account)) {
            Response r = login_page (req, "too many failed logins; try again "
                                          "in a few minutes");
            r.status = 429;
            return r;
        }
        auto who = accounts_->check (req.form ("name"), req.form ("password"));
        if (!who) {
            throttle_->failed (addr, account);
            DN_INFO ("web configuration: failed login for \"{}\" from {}",
                     req.form ("name"), req.peer);
            return login_page (req, "that name and password are not right");
        }
        throttle_->succeeded (addr, account);
        DN_INFO ("web configuration: {} signed in from {}", who->name, req.peer);
        const Session &ns = sessions_->open (*who);
        Response r = Response::redirect (next);
        r.headers.push_back ({ "Set-Cookie", session_cookie (ns.token) });
        return r;
    }

    if (!s) return Response::redirect ("/login?next=" + url_encode (target_of (req)));

    if (post && !same_secret (req.form ("csrf"), s->csrf)) {
        Response r;
        r.status = 403;
        r.body = message_page ("Refused", "that form has expired; go back, "
                               "reload the page and try again", head);
        return r;
    }

    if (req.path == "/logout") {
        if (!post) return Response::redirect ("/config");
        DN_INFO ("web configuration: {} signed out", s->user);
        sessions_->close (s->token);
        Response r = Response::redirect ("/login");
        r.headers.push_back ({ "Set-Cookie", session_cookie ({}, true) });
        return r;
    }
    if (req.path == "/config/setup") return Response::redirect ("/config");

    // No address yet: the system account sets the node up first.  The
    // other settings wait, but not the password or the accounts.
    if (node_->config ().needs_setup () && s->role == Role::system) {
        if (req.path == "/config/wizard")
            return post ? wizard_post (req, s) : wizard_page (req, s);
        if (req.path == "/config" || (req.path.rfind ("/config/", 0) == 0
                                      && req.path != "/config/password"))
            return Response::redirect ("/config/wizard");
    } else if (req.path == "/config/wizard") {
        return Response::redirect ("/config");
    }

    if (post) return config_post (req, s);

    std::string note = std::move (s->note), error = std::move (s->error);
    s->note.clear ();
    s->error.clear ();
    if (req.path == "/accounts") return accounts_page (req, s, note, error);
    return config_page (req, s, note, error);
}

// ---------------------------------------------------- login and setup

Response Server::login_page (const Request &req, const std::string &error)
{
    const std::string next = after_login (req.method == "POST" ? req.form ("next")
                                                             : req.param ("next"));
    std::string b = "<div class=\"narrow\"><h1>Sign in</h1>\n" + notice ({}, error)
        + "<div class=\"card pad\"><form method=\"post\" action=\"/login\" "
          "class=\"stack\">"
        + "<input type=\"hidden\" name=\"next\" value=\"" + escape (next) + "\">"
        + input ("name", "Account", "text", req.form ("name"),
                 "autocomplete=\"username\" autofocus required")
        + input ("password", "Password", "password", {},
                 "autocomplete=\"current-password\" required")
        + "<button class=\"btn\">Sign in</button></form></div>\n"
          // For someone sent an invite who has the code but not the page.
          "<div class=\"card pad\"><h2>Have an invite?</h2>"
          "<p class=\"none small\">Paste the invite link, or just its code, to "
          "make your account.</p>"
          "<form method=\"get\" action=\"/invite\" class=\"stack\">"
        + input ("c", "Invite link or code", "text", {},
                 "autocomplete=\"off\" spellcheck=\"false\" required")
        + "<button class=\"btn\">Use the invite</button></form></div></div>\n";
    Response r;
    r.body = page (node_->name () + " \xc2\xb7 Sign in",
                   site_head (node_, nullptr, false), b);
    return r;
}

Response Server::setup_page (const Request &req, const std::string &error)
{
    std::string b = "<div class=\"narrow\"><h1>First system account</h1>\n"
        + notice ({}, error)
        + "<div class=\"card pad\"><p>There is no account for the configuration "
          "pages yet.  Make the first system account now: it may change "
          "everything, and add zone admins and users.  This page is offered only while there is no account, and "
          "only to a browser on this node's home network.</p>"
          "<form method=\"post\" action=\"/config/setup\" class=\"stack\">"
        + input ("name", "Account name", "text", req.form ("name"),
                 "autocomplete=\"username\" autofocus required")
        + input ("password", "Password (8 or more characters)", "password", {},
                 "autocomplete=\"new-password\" required")
        + input ("password2", "Password again", "password", {},
                 "autocomplete=\"new-password\" required")
        + "<button class=\"btn\">Make the account</button></form></div></div>\n";
    Response r;
    r.body = page ((node_->config ().needs_setup () ? std::string ("New node")
                                                    : node_->name ()) + " \xc2\xb7 Setup",
                   site_head (node_, nullptr, false), b);
    return r;
}

// -------------------------------------------------------- setup wizard
//
// A node installed with only an http line (as the .deb does) has no DECnet
// address.  Once its first system account is made it is set up here: what
// kind of node, its address and name, and its connection.  The answers go
// in <state>/setup.conf, which decnetd reads at the restart that follows
// whenever the main file has no routing line of its own.

namespace {

// A node name from this computer's host name, as a suggestion.
std::string name_from_host ()
{
    char buf[256] = {};
#ifndef _WIN32
    if (::gethostname (buf, sizeof buf - 1) != 0) buf[0] = 0;
#endif
    std::string n;
    for (const char *p = buf; *p && *p != '.' && n.size () < 6; ++p)
        if (std::isalnum (static_cast<unsigned char> (*p)))
            n += static_cast<char> (std::toupper (static_cast<unsigned char> (*p)));
    bool letter = false;
    for (char c : n) if (std::isalpha (static_cast<unsigned char> (c))) letter = true;
    return letter ? n : std::string ("NODE");
}

// A network interface name as Linux allows it, safe in a config line.
bool good_ifname (const std::string &n)
{
    if (n.empty () || n.size () > 15 || n[0] == '-' || n == "." || n == "..")
        return false;
    for (char c : n)
        if (!std::isalnum (static_cast<unsigned char> (c)) && c != '-' && c != '_'
            && c != '.')
            return false;
    return true;
}

}   // namespace

Response Server::wizard_page (const Request &req, Session *s, const std::string &error)
{
    const bool post = req.method == "POST";
    const std::string kind = post ? req.form ("kind") : std::string ();
    auto field = [&] (const char *k, const std::string &dflt) {
        return post ? req.form (k) : dflt;
    };
    auto who = [&] (const char *k) {
        return input ("address", "DECnet address", "text", field ("address", {}),
                      "placeholder=\"29.160\" required pattern=\"[0-9]{1,2}\\.[0-9]{1,4}\"")
             + input ("name", "Node name (up to 6 letters and digits)", "text",
                      field ("name", name_from_host ()), "maxlength=\"6\" required")
             + "<input type=\"hidden\" name=\"kind\" value=\"" + k + "\">";
    };
    auto open = [&] (const char *k, const char *title, const char *about) {
        return std::string ("<details class=\"choice\" name=\"kind\"")
             + (kind == k ? " open" : "") + "><summary><b>" + title + "</b><span>"
             + about + "</span></summary>"
             + form_open ("/config/wizard", "setup", s, "stack") + who (k);
    };
    const std::string done = "<button class=\"btn\">Set up and restart</button></form>";
    auto hint = [] (const std::string &t) {
        return "<p class=\"none small\">" + t + "</p></details>";
    };

    std::string ifs;
    const std::string chosen = field ("interface", {});
    for (const std::string &i : ethernet_interfaces ())
        ifs += "<option value=\"" + escape (i) + "\"" + (i == chosen ? " selected" : "")
             + ">" + escape (i) + "</option>";
    const std::string iface = ifs.empty ()
        ? input ("interface", "Network interface", "text", chosen, "placeholder=\"eth0\" required")
        : "<label><span>Network interface</span><select name=\"interface\" required>"
          + ifs + "</select></label>";

    std::string b = "<div class=\"narrow\"><h1>Set up this node</h1>\n" + notice ({}, error)
        + "<div class=\"card pad\"><p>This node has no DECnet address yet, so it is not on "
          "any network.  Choose what it is to be.  Whoever runs the network you join gives "
          "you its address: area 1 to 63 and node 1 to 1023, as 29.160.  Everything can be "
          "changed later under Settings.</p></div>\n"
          "<section class=\"card wide\">"

        + open ("tap", "Local server for simulators (TAP)",
                "SIMH VAXes and PDP-11s on this computer, with a link out to a hub if you like")
        + input ("tap", "TAP device", "text", field ("tap", "decnet0"),
                 "maxlength=\"15\" required")
#ifdef DN_WITH_MOPAUTO
        + input ("range", "Addresses for the simulators (optional)", "text",
                 field ("range", {}), "placeholder=\"29.161-29.169\"")
#endif
        + "<label><span>Link to a hub (optional): paste the line its owner gave you</span>"
          "<textarea name=\"uplink\" class=\"mono\" rows=\"3\" spellcheck=\"false\" "
          "placeholder=\"circuit HUB Multinet hub.example.org:443:connect --tls ...\">"
        + escape (field ("uplink", {})) + "</textarea></label>" + done
        + hint ("This node becomes a level 1 router on a TAP device of its own, which it "
                "makes.  Attach each simulator to that device: in SIMH, <code>attach xq "
                "decnet0</code> (SIMH needs the rights to capture packets for that).  "
#ifdef DN_WITH_MOPAUTO
                "With a range, a simulator that asks by MOP gets its address from it.  "
#endif
                "Without a hub line the simulators have a DECnet of their own; add a link "
                "later on the Connections page.")

        + open ("lan", "Endnode on this LAN",
                "One computer on the DECnet that is already on its Ethernet")
        + iface + done
        + hint ("Choose the wired interface the DECnet machines are on: Wi-Fi does not "
                "carry DECnet.  To reach anything beyond its own machines, that LAN needs "
                "a DECnet router.")
        + "</section></div>\n";
    Response r;
    if (!error.empty ()) r.status = 400;
    r.body = page ("New node \xc2\xb7 Set up", site_head (node_, "config", true, s), b);
    return r;
}

Response Server::wizard_post (const Request &req, Session *s)
{
    const Config &cfg = node_->config ();
    const std::string kind = req.form ("kind");
    if (kind != "tap" && kind != "lan") return wizard_page (req, s, "choose what this node is to be");

    Nodeid addr;
    std::string name;
    try {
        addr = Nodeid::parse (trim (req.form ("address")));
    } catch (...) {}
    if (!addr || addr.area () < 1 || addr.tid () < 1)
        return wizard_page (req, s, "give the address as AREA.NODE, as 29.160: area 1 to "
                                    "63, node 1 to 1023");
    try {
        name = nodename (trim (req.form ("name")));
    } catch (...) {}
    if (name.empty ())
        return wizard_page (req, s, "give the name as up to 6 letters and digits, with "
                                    "at least one letter");

    std::string text = "# setup.conf -- what the setup wizard on the web pages chose.\n"
                       "#\n"
                       "# decnetd reads this only while " + cfg.main_path () + "\n"
                       "# has no routing line.  Delete it and restart decnetd to set the\n"
                       "# node up again.\n\n";
    std::string range;
    if (kind == "tap") {
        const std::string tap = trim (req.form ("tap"));
        if (!good_ifname (tap))
            return wizard_page (req, s, "the TAP device's name is up to 15 letters, digits, "
                                        "- _ and .");
        text += "routing " + addr.str () + " --type l1router\n";
        text += "node " + addr.str () + " " + name + "\nnode @neighbours\n\n";
        text += "circuit TAP-0 Ethernet tap:" + tap + " --mop\n";
        const std::string up = pasted_line (req.form ("uplink"));
        if (!up.empty ()) {
            std::vector<std::string> w;
            try { w = split_config_line (up); } catch (...) {}
            if (up.find ('#') != std::string::npos || w.size () < 3 || w[1] != "Multinet")
                return wizard_page (req, s, "the hub's line starts \"circuit NAME Multinet\": "
                                            "paste all of it, as its owner gave it");
            text += "circuit " + up + "\n";
        }
#ifdef DN_WITH_MOPAUTO
        if (std::string r = trim (req.form ("range")); !r.empty ()) {
            Nodeid first, last;
            if (std::string why = mop::AutoConfig::parse_range (r, first, last); !why.empty ())
                return wizard_page (req, s, why);
            if (first.area () != addr.area ())
                return wizard_page (req, s, "the simulators' addresses must be in this "
                                            "node's area, " + std::to_string (addr.area ()));
            if (addr.area () == first.area () && addr.tid () >= first.tid ()
                && addr.tid () <= last.tid ())
                return wizard_page (req, s, "this node's own address is in the range");
            range = first.str () + "-" + last.str ();
        }
#endif
    } else {
        const std::string i = trim (req.form ("interface"));
        const auto known = ethernet_interfaces ();
        if (!good_ifname (i) || (!known.empty ()
                                 && std::find (known.begin (), known.end (), i) == known.end ()))
            return wizard_page (req, s, "choose one of this computer's wired interfaces");
        text += "routing " + addr.str () + " --type endnode\n";
        text += "node " + addr.str () + " " + name + "\nnode @neighbours\n\n";
        text += "circuit ETH-0 Ethernet pcap:" + i + " --mop\n";
    }

    // Will it start?  The main file and this, as decnetd will read them.
    {
        std::ifstream f (cfg.main_path ());
        std::ostringstream main;
        if (f) main << f.rdbuf ();
        try {
            Config::from_string (main.str () + "\n" + text, cfg.main_path ());
        } catch (const std::exception &e) {
            return wizard_page (req, s, std::string ("that would not start: ") + e.what ());
        }
    }

    // The hub's line has a token in it: for decnetd's user only.
    if (std::string why = write_file_atomic (cfg.setup_path (), text, 0600); !why.empty ())
        return wizard_page (req, s, why);
#ifdef DN_WITH_MOPAUTO
    const std::string mopfile = cfg.state_dir () + "/mop-autoconfig";
    if (!range.empty () && !std::filesystem::exists (mopfile))
        write_file_atomic (mopfile, "settings enabled " + range + " 604800\n", 0600);
#endif
    DN_WARN ("web configuration: {} set this node up as {} {} ({}), in {}", s->user,
             addr.str (), name, kind == "tap" ? "TAP server" : "LAN endnode",
             cfg.setup_path ());

    live_->restart ();
    std::string b = "<div class=\"narrow\"><h1>Restarting</h1>"
        "<div class=\"card pad\"><p>This node is now " + escape (addr.str () + " " + name)
        + ".  decnetd is restarting with it, which takes a few seconds; then "
          "<a href=\"/\">sign in again</a>.</p></div></div>";
    Response r;
    r.body = page (name + " \xc2\xb7 Restarting", site_head (node_, "config", false), b);
    r.headers.push_back ({ "Refresh", "8; url=/" });
    return r;
}

// ------------------------------------------------------------- invites

Response Server::invite (const Request &req)
{
    const bool post = req.method == "POST";
    const std::string code = invite_code (post ? req.form ("code") : req.param ("c"));
    const std::string head = site_head (node_, nullptr, false);
    // Codes are not guessable, but a stream of wrong ones is held back as
    // failed logins are, by address.
    std::string addr = req.peer;
    if (auto c = addr.rfind (':'); c != std::string::npos) addr.erase (c);
    const std::string key = "(invite)";
    if (!throttle_->allowed (addr, key)) {
        Response r;
        r.status = 429;
        r.body = message_page ("Invite", "too many invites that were not right; "
                               "try again in a few minutes", head);
        return r;
    }
    auto inv = accounts_->find_invite (code);
    if (!inv) {
        if (!code.empty ()) throttle_->failed (addr, key);
        Response r;
        r.status = 404;
        r.body = message_page ("Invite", "that invite is not recognised: it may have "
                               "been used, cancelled or have expired.  Ask whoever "
                               "sent it for a new one", head);
        return r;
    }
    if (!post) return invite_page (req, *inv, code);

    if (req.form ("password") != req.form ("password2"))
        return invite_page (req, *inv, code, "the two passwords are not the same");
    // The region they chose, and addresses for them there.
    Allocation chosen;
    std::string where;
    if (inv->pick) {
        if (plan_) plan_->refresh ();
        const Region *region = plan_ ? plan_->find (req.form ("region")) : nullptr;
        if (!region || !region->open)
            return invite_page (req, *inv, code, "choose your region");
        auto got = free_block (*region, inv->pick);
        if (!got)
            return invite_page (req, *inv, code, region->name + " has no room left for "
                                + std::to_string (inv->pick) + " addresses together: choose "
                                  "another region, or ask " + inv->by);
        chosen.ranges.push_back (*got);
        where = "  Your addresses are " + got->str () + ", in " + region->name + ".";
    }
    std::string name = trim (req.form ("name")), token;
    if (std::string why = accounts_->accept_invite (code, name, req.form ("password"), &token,
                                                    chosen);
        !why.empty ())
        return invite_page (req, *inv, code, why);
    throttle_->succeeded (addr, key);
    name = WebAccounts::normal (name);
    DN_INFO ("web configuration: {} joined from {}, by {}'s invite", name, req.peer, inv->by);

    // Signed in as the new account, whoever was before.
    const Session &made = sessions_->open (*accounts_->find (name));
    if (Session *ns = sessions_->find (made.token)) {
        ns->note = "Welcome, " + name + ".  Your account is ready." + where;
        if (!token.empty ()) {
            ns->note += "  Its Multinet token, shown only now: " + token + ".";
            if (tls_) ns->connect_line = connect_line (req, token);
        }
    }
    Response r = Response::redirect ("/config");
    r.headers.push_back ({ "Set-Cookie", session_cookie (made.token) });
    return r;
}

std::string Server::connect_line (const Request &r, const std::string &token) const
{
    if (!tls_ || token.empty ()) return {};
    // Cloudflare passes only HTTP and WebSockets, and has a certificate of
    // its own for the public name.
    if (r.tunnel)
        return "circuit HUB Multinet " + host_of (r) + ":443:connect --tls --websocket"
               " --token " + token;
    return "circuit HUB Multinet " + host_of (r) + ":" + std::to_string (https_port_)
         + ":connect --tls --tls-peer " + tls_->fingerprint () + " --token " + token;
}

std::optional<AddressRange> Server::free_block (const Region &r, unsigned count) const
{
    if (!count || !accounts_) return std::nullopt;
    const Config &cfg = node_->config ();
    std::set<Nodeid> known;
    for (const Nodeinfo *n : node_->known_nodes ()) known.insert (n->id);
    known.insert (node_->nicenode ().id);
    auto free = [&] (Nodeid a) {
        if (known.count (a) || !accounts_->unallocated (a)) return false;
        for (const Config::DhcpPool &p : cfg.dhcp_pools ())
            if (p.first <= a && a <= p.last) return false;
#ifdef DN_WITH_MOPAUTO
        if (node_->mop () && node_->mop ()->autoconfig ()
            && node_->mop ()->autoconfig ()->settings ().in_range (a)) return false;
#endif
        return true;
    };
    for (unsigned area = r.first.area (); area <= r.last.area (); ++area) {
        // Systems waiting for an address use this one.
        if (area == cfg.dhcp_bootstrap_area ()) continue;
        const unsigned lo = area == r.first.area () ? r.first.tid () : 1;
        const unsigned hi = area == r.last.area () ? r.last.tid () : 1023;
        unsigned run = 0;
        for (unsigned t = lo; t <= hi; ++t) {
            run = free (Nodeid (area, t)) ? run + 1 : 0;
            if (run == count)
                return AddressRange { Nodeid (area, t - count + 1), Nodeid (area, t) };
        }
    }
    return std::nullopt;
}

Response Server::invite_page (const Request &req, const Invite &inv,
                              const std::string &code, const std::string &error)
{
    const std::string node = node_->name ();
    std::string gives = what_role_gives (inv.as_account ()), regions;
    if (inv.pick) {
        gives = "a <b>User</b> with " + std::to_string (inv.pick) + " DECnet address"
              + (inv.pick == 1 ? "" : "es") + " in the region you choose: it may name the "
                "nodes there, and connect cppdecnet endnodes of its own, with those "
                "addresses, to this one by Multinet over TLS";
        if (plan_) plan_->refresh ();
        const std::string was = req.method == "POST" ? req.form ("region") : std::string ();
        regions = "<label><span>What region are you in?</span><select name=\"region\" "
                  "required><option value=\"\">Choose\xe2\x80\xa6</option>";
        if (plan_)
            for (const Region &r : plan_->regions ())
                if (r.open)
                    regions += "<option value=\"" + escape (r.range ()) + "\""
                             + (r.range () == was ? " selected" : "") + ">"
                             + escape (r.name) + "</option>";
        regions += "</select></label>";
    }
    std::string b = "<div class=\"narrow\"><h1>Join " + escape (node) + "</h1>\n"
        + notice ({}, error)
        + "<div class=\"card pad\"><p>" + escape (inv.by) + " has invited you to an "
          "account on " + escape (node) + "'s pages.  It will be "
        + gives + "."
        + whose_areas (plan_.get (), inv.as_account ()) + "</p>"
          "<p class=\"none small\">Choose a name and a password for it.  The invite "
          "works once, until " + when_text (inv.expires) + ".</p>"
          "<form method=\"post\" action=\"/invite\" class=\"stack\">"
          "<input type=\"hidden\" name=\"code\" value=\"" + escape (code) + "\">"
        + input ("name", "Account name", "text",
                 req.method == "POST" ? req.form ("name") : inv.name,
                 "autocomplete=\"username\" maxlength=\"16\" autofocus required")
        + regions
        + input ("password", "Password (8 or more characters)", "password", {},
                 "autocomplete=\"new-password\" required")
        + input ("password2", "Password again", "password", {},
                 "autocomplete=\"new-password\" required")
        + "<button class=\"btn\">Make my account</button></form></div></div>\n";
    Response r;
    r.body = page (node + " \xc2\xb7 Invite", site_head (node_, nullptr, false), b);
    return r;
}

// ---------------------------------------------------------------- pages

#ifdef DN_WITH_DECDHCP
#define HAVE_DHCP_POOL (dhcp_ != nullptr)
#else
#define HAVE_DHCP_POOL false
#endif

// The row of choices under Settings, the same on every page of it:
// the configuration sections, then Accounts for those who look after some.
static std::string settings_nav (Role role, const std::string &active, bool dhcp)
{
    std::string b = "<div class=\"seg sub\">";
    for (const Section &x : sections) {
        if (role < x.least || std::string (x.slug) == "password"
            || std::string (x.slug) == "shares") continue;
        if (std::string (x.slug) == "dhcp" && !dhcp) continue;
        b += "<a href=\"/config";
        if (*x.slug) { b += "/"; b += x.slug; }
        b += "\"";
        if (active == x.slug) b += " class=\"on\"";
        b += ">";
        b += x.title;
        b += "</a>";
    }
    return b + "</div>";
}

Response Server::config_page (const Request &req, Session *s,
                              const std::string &note, const std::string &error)
{
    std::string slug = req.path == "/config" ? "" : req.path.substr (8);
    const Section *sec = nullptr;
    for (const Section &x : sections) if (slug == x.slug) sec = &x;
    const bool shares = sec && std::string (sec->slug) == "shares";
    const std::string head = site_head (node_, shares ? "files" : "config", true, s);
    if (!sec) {
        Response r;
        r.status = 404;
        r.body = message_page ("Not found", "no such configuration page", head);
        return r;
    }
    // admin: a system account, the only one that may change what is not
    // a node's name or an account.
    const bool admin = s->role == Role::system;
    const WebAccount *acct = accounts_->find (s->user);
    const std::string here = req.path;
    if (s->role < sec->least) {
        s->error = "only a zone admin or system account can see that";
        return Response::redirect ("/config");
    }

    // The toolbar: the title and the sections.  Who is signed in, and
    // the way out, are in the header, as on every page.
    const bool password_page = std::string (sec->slug) == "password";
    std::string b = std::string ("<div class=\"toolbar\"><h1>")
        + (password_page ? "Your password" : shares ? "Files" : "Settings") + "</h1></div>\n"
        + (shares ? files_nav (true, true) : settings_nav (s->role, sec->slug, HAVE_DHCP_POOL));
    b += "\n" + notice (note, error) + connect_box (s);
    const std::string section = sec->slug;
    // What this account may change here, when that is not everything.
    const std::string scope = acct ? acct->allocation () : std::string ();
    if (!admin && section == "nodes") {
        b += "<p class=\"none\">"
           + std::string (scope.empty ()
                 ? "You have no allocation yet, so you can look but not change names; "
                   "ask a zone admin or system account for one."
                 : s->role == Role::zone
                 ? "You can change the names of nodes in area" + std::string (
                       acct->areas.size () == 1 ? " " : "s ") + escape (scope) + "."
                 : "You can change the names of nodes in " + escape (scope) + ".")
           + "</p>\n";
    } else if (!admin && section == "circuits") {
        b += "<p class=\"none\">You can make the line for a node of yours to connect "
             "here.  Other changes need a system account.</p>\n";
    } else if (!admin && section != "password") {
        b += "<p class=\"none\">You can look; changes here need a system account.</p>\n";
    }

    if (section.empty ()) {
        // ------------------------------------------------------ overview
        b += "<div class=\"grid\">\n<section class=\"card\"><div class=\"card-head\">"
             "<h2 class=\"entity\"><span class=\"kind\">Saved in</span>"
           + std::string (live_->writes_main () ? "Main configuration" : "Overlay")
           + "</h2></div><table><tr><th>Changes</th><td>" + escape (live_->saved_in ())
           + (live_->why_not_main ().empty () ? std::string ()
              : "<br><span class=\"none\">" + escape (live_->why_not_main ()) + "</span>")
           + "</td></tr>";
        if (live_->writes_main ()) {
            b += "<tr><th>Before the last change</th><td>" + escape (live_->previous_path ())
               + "</td></tr>";
        } else {
            b += "<tr><th>Node names</th><td>"
               + std::to_string (live_->node_names ().size ()) + " set, "
               + std::to_string (live_->removed_names ().size ()) + " removed</td></tr>"
                 "<tr><th>Circuits</th><td>"
               + std::to_string (live_->circuits ().size ()) + " added, "
               + std::to_string (live_->removed_circuits ().size ()) + " removed</td></tr>";
        }
        b += "<tr><th>Share users</th><td>" + escape (live_->users_path ())
           + "</td></tr><tr><th>Accounts</th><td>"
           + (s->role >= Role::zone
                ? "<a href=\"/accounts\">" + std::to_string (accounts_->all ().size ()) + "</a>"
                : std::to_string (accounts_->all ().size ()))
           + "</td></tr></table></section>\n";
        b += "<section class=\"card\"><div class=\"card-head\"><h2 class=\"entity\">"
             "<span class=\"kind\">Waiting for</span>Restart</h2>";
        b += live_->pending ().empty () ? badge ("Up to date") : badge ("Pending");
        b += "</div>";
        if (live_->pending ().empty ()) {
            b += "<p class=\"none pad\">Everything saved is already in effect: changes "
                 "apply to the running node as they are made.</p>";
        } else {
            b += "<ul class=\"pending\">";
            for (const std::string &p : live_->pending ())
                b += "<li>" + escape (p) + "</li>";
            b += "</ul>";
        }
        if (admin)
            b += "<div class=\"pad\">" + form_open (here, "restart", s, "inline")
               + "<button class=\"btn danger\">Restart decnetd</button></form>"
                 "<p class=\"none small\">Every circuit drops for a few seconds, "
                 "the links to other nodes included.</p></div>";
        b += "</section>\n</div>\n";
    } else if (section == "nodes") {
        // --------------------------------------------------------- nodes
        if (admin || (acct && !scope.empty ()))
            b += "<section class=\"card pad\"><h2 class=\"entity\">Set a name</h2>"
               + form_open (here, "set", s)
               + input ("address", "Address", "text", {}, "placeholder=\"29.151\" required")
               + input ("name", "Name", "text", {}, "placeholder=\"PNW\" maxlength=\"6\" required")
               + "<button class=\"btn\">Set</button></form>"
                 "<p class=\"none small\">A name set here wins over the configuration "
                 "file and any fetched list, and moves from any node that had it.</p>"
                 "</section>\n";
        b += "<section class=\"card wide\"><div class=\"card-head\"><h2 class=\"entity\">"
             "<span class=\"kind\">Set on the web</span>Node names</h2></div>";
        if (live_->node_names ().empty () && live_->removed_names ().empty ()) {
            b += "<p class=\"none pad\">none yet</p>";
        } else {
            b += "<table class=\"list\"><thead><tr><th>Address</th><th>Name</th>"
                 "<th></th></tr></thead><tbody>";
            for (const auto &[id, name] : live_->node_names ()) {
                std::string addr = Nodeid (id).str ();
                b += "<tr><td>" + escape (addr) + "</td><td>" + escape (name) + "</td><td>";
                if (acct && may_name (*acct, Nodeid (id)).empty ())
                    b += form_open (here, "remove", s, "inline")
                       + "<input type=\"hidden\" name=\"address\" value=\"" + escape (addr)
                       + "\"><button class=\"btn small ghost\">Remove name</button></form>";
                b += "</td></tr>";
            }
            for (std::uint16_t id : live_->removed_names ())
                b += "<tr><td>" + escape (Nodeid (id).str ())
                   + "</td><td><span class=\"none\">name removed</span></td><td></td></tr>";
            b += "</tbody></table>";
        }
        b += "</section>\n";
    } else if (section == "circuits") {
        // ------------------------------------------------------ circuits
        std::vector<std::string> names;
        if (auto *r = node_->routing ()) {
            for (const auto *c : r->circuits ()) names.push_back (c->name ());
            for (const auto *c : r->lan_circuits ()) names.push_back (c->name ());
        }
        for (const std::string &n : live_->circuit_names ())
            if (std::find (names.begin (), names.end (), n) == names.end ())
                names.push_back (n);
        std::sort (names.begin (), names.end ());

        b += "<section class=\"card wide\"><div class=\"card-head\"><h2 class=\"entity\">"
             "<span class=\"kind\">This node's</span>Circuits</h2></div>"
             "<table class=\"list\"><thead><tr><th>Name</th><th>Type and device</th>"
             "<th>From</th><th>State</th><th></th></tr></thead><tbody>";
        for (const std::string &n : names) {
            std::string origin = live_->circuit_origin (n);
            std::string how = live_->describe (n);
            // A server line has no circuit of its own, only its listener.
            bool running = node_->datalink () && (node_->datalink ()->circuit (n)
                                                  || !node_->datalink ()->servers (n).empty ());
            bool removed = live_->removed_circuits ().count (n) > 0;
            b += "<tr><td>" + escape (n) + "</td><td class=\"dir\">"
               + (!how.empty () ? escape (hide_token (how))
                  : !tls_account (node_, n).empty ()
                      ? "<span class=\"none\">a Multinet over TLS connection, account</span> "
                        + escape (tls_account (node_, n))
                      : std::string ("<span class=\"none\">a Multinet server's "
                                     "connection</span>"))
               + "</td><td>"
               + (origin.empty () ? badge ("connection") : badge (origin == "web" ? "web" : "file"))
               + "</td><td>"
               + (removed ? badge ("Removed on restart")
                          : running ? badge ("On") : badge ("On restart"))
               + "</td><td>";
            if (admin && !origin.empty () && !removed)
                b += form_open (here, "remove", s, "inline")
                   + "<input type=\"hidden\" name=\"name\" value=\"" + escape (n)
                   + "\"><button class=\"btn small danger\">Remove</button></form>";
            b += "</td></tr>";
        }
        b += "</tbody></table></section>\n";
        // Another node calling this one, by Multinet over TLS: what it
        // needs is a line, with the token of the account it is to be.
        if (acct && tls_) {
            const bool server = !live_->tls_server ().empty ();
            b += "<section class=\"card wide\"><div class=\"card-head\"><h2 class=\"entity\">"
                 "<span class=\"kind\">Multinet over TLS</span>Incoming connection</h2>"
               + (server ? badge ("On") : badge ("Off")) + "</div><div class=\"pad\">";
            if (node_->routing () && node_->routing ()->ntype () == routing::ENDNODE) {
                b += "<p>This node is an endnode, so others cannot connect to it: a router "
                     "can take them.</p>";
            } else if (!server) {
                b += "<p>Other cppdecnet nodes can call this one on the web pages' own port, "
                   + std::to_string (https_port_) + ".  It is not turned on yet.</p>";
                if (admin)
                    b += form_open (here, "add", s)
                       + "<input type=\"hidden\" name=\"name\" value=\"TLS\">"
                         "<input type=\"hidden\" name=\"type\" value=\"Multinet\">"
                         "<input type=\"hidden\" name=\"device\" value=\":server\">"
                         "<input type=\"hidden\" name=\"options\" value=\"--tls\">"
                         "<button class=\"btn\">Take incoming connections</button></form>";
                else
                    b += "<p class=\"none small\">A system account can turn them on.</p>";
            } else {
                b += form_open (here, "token", s)
                   + "<label><span>Account of the node calling</span><select name=\"account\">";
                auto option = [&] (const WebAccount &a) {
                    const std::string al = a.allocation ();
                    b += "<option value=\"" + escape (a.name) + "\">" + escape (a.name)
                       + (a.name == acct->name ? " (you)" : "")
                       + (a.role == Role::system ? ", any address"
                          : al.empty () ? ", no addresses"
                          : a.role == Role::zone ? ", area " + escape (al) : ", " + escape (al))
                       + (a.token_hint.empty () ? "" : ", has a token") + "</option>";
                };
                option (*acct);
                for (const WebAccount &a : accounts_->all ())
                    if (acct->manages (a)) option (a);
                b += "</select></label><button class=\"btn\">Create connection line</button>"
                     "</form><p class=\"none small\">You get the line to put in the other "
                     "node, shown once.  "
                   + std::string (req.tunnel
                       ? "This page came through a Cloudflare tunnel, so the line calls "
                         "by WebSocket to this name, which the tunnel passes on.  "
                       : "Behind a Cloudflare tunnel to <code>http://localhost:"
                         + std::to_string (node_->config ().http_port ())
                         + "</code>, open this page by the tunnel's name for a line "
                           "that calls through it.  ")
                   + "  That node may then use any address the account has.  "
                     "An account has one token, for all its nodes: making a line replaces "
                     "it, so nodes already using the old one need the new line the next "
                     "time they connect.</p><p class=\"none small\">This node's key "
                     "fingerprint: <code>" + escape (tls_->fingerprint ()) + "</code></p>";
            }
            b += "</div></section>\n";
        }
        if (admin && live_->full ()) {
            b += "<section class=\"card wide pad\"><h2 class=\"entity\">Add a connection</h2>"
                 "<p>This node is an endnode, so it has one connection, and it has it.  To "
                 "change it, remove the one above first.  To have more, make this node a "
                 "router: <code>--type l1router</code> on the <code>routing</code> line of "
                 "its configuration file.</p></section>\n";
        } else if (admin) {
            // One question, then only what that kind needs.
            auto open = [&] (const char *title, const char *about, const char *kind) {
                return std::string ("<details class=\"choice\" name=\"add\"><summary><b>") + title
                     + "</b><span>" + about + "</span></summary>"
                     + form_open (here, kind ? "add" : "paste", s, kind ? "row" : "stack")
                     + (kind ? std::string ("<input type=\"hidden\" name=\"kind\" value=\"")
                               + kind + "\">" : std::string ());
            };
            const std::string cost = input ("cost", "Cost (optional)", "number", {},
                                            "min=\"1\" max=\"25\" placeholder=\"usual\"");
            const std::string done = "<button class=\"btn\">Add</button></form>";
            const std::string mop = "<label class=\"tick\"><input type=\"checkbox\" name=\"mop\" "
                                    "value=\"1\" checked><span>MOP: remote consoles, and "
                                    "addresses for machines that ask</span></label>";
            auto hint = [] (const std::string &t) {
                return "<p class=\"none small\">" + t + "</p></details>";
            };

            std::string ifs;
            for (const std::string &i : ethernet_interfaces ()) {
                std::string by;
                for (const std::string &n : names)
                    if ((live_->describe (n) + " ").find ("pcap:" + i + " ") != std::string::npos)
                        by = n;
                ifs += "<option value=\"" + escape (i) + "\"" + (by.empty () ? "" : " disabled")
                     + ">" + escape (i) + (by.empty () ? "" : " (already " + escape (by) + ")")
                     + "</option>";
            }
            const std::string iface = ifs.empty ()
                ? input ("interface", "Network interface", "text", {}, "placeholder=\"eth0\" required")
                : "<label><span>Network interface</span><select name=\"interface\" required>"
                  + ifs + "</select></label>";

            b += "<section class=\"card wide\"><div class=\"card-head\"><h2 class=\"entity\">"
                 "<span class=\"kind\">New</span>Add a connection</h2><span class=\"meta\">pick "
                 "one</span></div>"

               + open ("Connect to another cppdecnet node",
                       "Over the internet, encrypted: paste the line its owner gave you", nullptr)
               + "<label><span>Paste the line</span><textarea name=\"line\" class=\"mono\" "
                 "rows=\"3\" spellcheck=\"false\" required placeholder=\"circuit HUB Multinet "
                 "hub.example.org:443:connect --tls --tls-peer SHA256:... --token ...\">"
                 "</textarea></label>" + done
               + hint ("The line has everything in it.  The other node's owner makes it under "
                       "Incoming connection on their Connections page.  To let a node call "
                       "<i>this</i> one instead, use Incoming connection above.")

               + open ("Bridge to my local network (Ethernet)",
                       "Reach the VAXes, PDP-11s and simulators on that LAN", "ethernet")
               + iface + mop + cost + done
               + hint ("Choose the interface the machines are on.  It must be wired: Wi-Fi "
                       "does not carry DECnet.")

               + open ("Call an older node (Multinet)",
                       "VMS Multinet or PyDECnet, not encrypted: this node dials out", "multinet-out")
               + input ("host", "Its address", "text", {}, "placeholder=\"hub.example.org\" required")
               + input ("port", "Port", "number", "700", "min=\"1\" max=\"65535\"") + cost + done
               + hint ("The other node must be listening for calls.")

               + open ("Take calls from older nodes (Multinet)",
                       "VMS Multinet or PyDECnet, not encrypted: they dial in", "multinet-in")
               + input ("port", "Port to listen on", "number", "700", "min=\"1\" max=\"65535\"")
               + cost + done
               + hint ("Any number of nodes can call the one port.  There is no password, so "
                       "anyone who can reach it can connect; cppdecnet nodes should use "
                       "Incoming connection instead.  Ports below 1024 may need extra rights.")

               + open ("Join a VXLAN",
                       "Extend a local LAN across your network: another computer hosts it", "vxlan-join")
               + input ("host", "Its address", "text", {}, "placeholder=\"hub.example.org\" required")
               + input ("port", "Port", "number", "4789", "min=\"1\" max=\"65535\"")
               + input ("vni", "Network number", "number", "1", "min=\"1\" max=\"16777215\"")
               + mop + cost + done
               + hint ("The network number (VNI) must match the host's.")

               + open ("Host a VXLAN",
                       "Extend a local LAN across your network: other computers join this node", "vxlan-host")
               + input ("port", "Port", "number", "4789", "min=\"1\" max=\"65535\"")
               + input ("vni", "Network number", "number", "1", "min=\"1\" max=\"16777215\"")
               + input ("allow", "Computers allowed", "text", {},
                        "placeholder=\"192.0.2.7, 192.0.2.8\"")
               + mop + cost + done
               + hint ("VXLAN has no password and is not encrypted.  Name the computers allowed, "
                       "or anyone who can reach the port joins the LAN.")

               + open ("Advanced: type a circuit line", "DDCMP, UDP, TAP and the rest", nullptr)
               + "<label><span>Circuit line</span><textarea name=\"line\" class=\"mono\" "
                 "rows=\"2\" spellcheck=\"false\" required placeholder=\"circuit DMC-0 DDCMP "
                 "tcp:7001:192.0.2.7:7002 --cost 5\"></textarea></label>" + done
               + hint ("One line, as in a configuration file; the README lists the kinds.")
               + "</section>\n";
        }
    } else if (section == "shares") {
        // -------------------------------------------------------- shares
        bool any = false;
        for (const ObjectConfig &o : node_->config ().objects ()) {
            if (!is_fal (o)) continue;
            any = true;
            FalSetup f = fal_setup (o);
            std::string title = (o.number ? std::to_string (o.number) + " " : std::string ())
                              + o.name;
            b += "<section class=\"card wide\"><div class=\"card-head\"><h2 class=\"entity\">"
                 "<span class=\"kind\">Share</span>" + escape (title) + " &middot; "
               + escape (f.root) + "</h2></div>";
            if (f.users.empty ()) {
                b += "<p class=\"none pad\">This share has no users file, so anyone may "
                     "use it and there are no users to manage.  Give its object line "
                     "a <code>--argument users=FILE</code> to manage users here.</p>"
                     "</section>\n";
                continue;
            }
            b += "<table class=\"list\"><thead><tr><th>User</th><th>Access</th>"
                 "<th>Directory</th><th>From</th><th></th></tr></thead><tbody>";
            try {
                const dap::FalUsers cfg = dap::FalUsers::load (f.users, f.root);
                for (const dap::FalUser &u : cfg.users ()) {
                    std::string dir = u.root;
                    if (dir.rfind (f.root, 0) == 0) dir = dir.substr (f.root.size ());
                    if (!dir.empty () && dir[0] == '/') dir.erase (0, 1);
                    if (dir.empty ()) dir = ".";
                    b += "<tr><td>" + escape (u.name) + "</td><td>"
                       + (u.writable ? badge ("read and write") : badge ("read only"))
                       + "</td><td>" + escape (dir) + "</td><td>" + badge ("file")
                       + "</td><td></td></tr>";
                }
            } catch (const std::exception &e) {
                b += "<tr><td colspan=\"5\" class=\"none\">cannot read "
                   + escape (f.users) + ": " + escape (e.what ()) + "</td></tr>";
            }
            for (const auto &u : live_->share_users ()) {
                b += "<tr><td>" + escape (u.name) + "</td><td>"
                   + (u.writable ? badge ("read and write") : badge ("read only"))
                   + "</td><td>" + escape (u.directory) + "</td><td>" + badge ("web")
                   + "</td><td>";
                if (admin)
                    b += form_open (here, "remove", s, "inline")
                       + "<input type=\"hidden\" name=\"name\" value=\"" + escape (u.name)
                       + "\"><button class=\"btn small danger\">Remove</button></form>";
                b += "</td></tr>";
            }
            b += "</tbody></table>";
            if (admin) {
                std::string opts;
                for (const std::string &d : share_dirs (f.root))
                    opts += "<option>" + escape (d) + "</option>";
                b += "<div class=\"pad\"><h2 class=\"entity\">Add a user</h2>"
                   + form_open (here, "add", s)
                   + "<input type=\"hidden\" name=\"object\" value=\""
                   + escape (o.name.empty () ? std::to_string (o.number) : o.name) + "\">"
                   + input ("name", "User", "text", {}, "maxlength=\"12\" required")
                   + input ("password", "Password", "password", {},
                            "autocomplete=\"new-password\" required")
                   + "<label><span>Directory</span><select name=\"directory\">" + opts
                   + "</select></label><label><span>Access</span><select name=\"access\">"
                     "<option value=\"ro\">read only</option>"
                     "<option value=\"rw\">read and write</option></select></label>"
                     "<button class=\"btn\">Add</button></form>"
                     "<p class=\"none small\">Users apply at the next connection.  The "
                     "share's own users file wins over these, so a name it has cannot be "
                     "added here.</p></div>";
            }
            b += "</section>\n";
        }
        if (!any)
            b += "<div class=\"card\"><p class=\"none pad\">This node shares no files.</p></div>";
#ifdef DN_WITH_DECDHCP
    } else if (section == "dhcp") {
        // ------------------------------------------------------- DECDHCP
        if (!dhcp_) {
            b += "<div class=\"card\"><p class=\"none pad\">DECDHCP is not set up: it "
                 "needs a <code>dhcp --pool FIRST-LAST</code> line.</p></div>\n";
        } else {
            const Config &cfg = node_->config ();
            const unsigned barea = cfg.dhcp_bootstrap_area ();
            routing::BaseRouter *rt = node_->routing ();
            const auto &toks = dhcp_->tokens ().all ();
            const Nodeid self = node_->nicenode ().id;

            // Each person's pool has a colour of its own, by token number.
            auto hue = [] (unsigned id) {
                static const int h[] = { 152, 32, 278, 350, 188, 96, 256, 200 };
                return std::to_string (h[(id + 7) % 8]);
            };
            auto token_of = [&] (Nodeid a) -> const DhcpTokens::Token * {
                for (const auto &t : toks)
                    if (a.area () == t.first.area () && a.tid () >= t.first.tid ()
                        && a.tid () <= t.last.tid ())
                        return &t;
                return nullptr;
            };
            auto given_at = [&] (Nodeid a) -> const DhcpTokens::Given * {
                for (const auto &t : toks)
                    for (const auto &g : t.given)
                        if (g.address == a) return &g;
                return nullptr;
            };
            // Up: adjacent here, on a real (not bootstrap) footing.
            auto up_on = [&] (Nodeid a) -> std::string {
                if (!rt) return {};
                routing::AdjacencyPtr adj = rt->find_adjacency (a);
                if (!adj || adj->quarantined () || !adj->circuit ()) return {};
                return adj->circuit ()->name ();
            };
            auto name_of = [&] (Nodeid a) -> std::string {
                const Nodeinfo *i = node_->find_node (a, false);
                return i ? i->name : std::string ();
            };

            // Every address in the range, and what it is.
            std::vector<Nodeid> range;
            for (const auto &p : cfg.dhcp_pools ())
                for (unsigned t = p.first.tid (); t <= p.last.tid (); ++t)
                    range.emplace_back (p.first.area (), t);
            std::set<std::uint16_t> freeset;
            for (Nodeid a : dhcp_->free_addresses ()) freeset.insert (a.value ());
            std::size_t n_given = 0, n_free = 0, n_spare = 0, n_pooled = 0;
            for (Nodeid a : range) {
                const bool pooled = token_of (a) != nullptr;
                if (pooled) ++n_pooled;
                if (given_at (a)) ++n_given;
                else if (freeset.count (a.value ())) ++(pooled ? n_free : n_spare);
            }
            std::vector<routing::AdjacencyPtr> asking;
            if (rt)
                for (const auto &[k, adj] : rt->adjacencies ())
                    if (adj && adj->quarantined ()) asking.push_back (adj);

            std::string ranges;
            for (const auto &p : cfg.dhcp_pools ())
                ranges += (ranges.empty () ? "" : ", ") + p.first.str () + "&ndash;" + p.last.str ();
            auto stat = [] (std::size_t n, const std::string &what) {
                return "<div class=\"stat\"><b>" + std::to_string (n) + "</b><span>"
                     + what + "</span></div>";
            };
            b += "<div class=\"stats\">"
               + stat (range.size (), "addresses, " + ranges)
               + stat (toks.size (), toks.size () == 1 ? "person with a pool" : "people with pools")
               + stat (n_given, "given out")
               + stat (n_free, "free in their pools")
               + stat (n_spare, "spare: in no pool yet")
               + stat (asking.size (), "asking now, from area " + std::to_string (barea))
               + "</div>\n";

            // The map: one cell per address.
            b += "<section class=\"card wide\"><div class=\"card-head\"><h2 class=\"entity\">"
                 "<span class=\"kind\">Addresses</span>" + ranges + "</h2></div>";
            if (range.size () > 512) {
                b += "<p class=\"none pad\">" + std::to_string (range.size ())
                   + " addresses: too many to draw.</p>";
            } else {
                b += "<div class=\"amap\">";
                for (Nodeid a : range) {
                    const DhcpTokens::Token *t = token_of (a);
                    const DhcpTokens::Given *g = given_at (a);
                    const std::string on = up_on (a);
                    std::string cls, label, title = a.str ();
                    if (a == self) {
                        cls = "self";
                        label = name_of (a);
                        title += " " + label + ": this node";
                    } else if (g) {
                        cls = "given";
                        label = g->node;
                        title += " " + g->node + ": given to "
                               + (g->hwaddr.empty () ? std::string ("a system") : g->hwaddr);
                    } else if (!freeset.count (a.value ())) {
                        cls = "taken";
                        label = name_of (a);
                        title += (label.empty () ? std::string () : " " + label)
                               + ": in use, not from DECDHCP";
                    } else if (t) {
                        cls = "free";
                        label = "free";
                        title += ": free";
                    } else {
                        cls = "spare";
                        title += ": spare, in no pool";
                    }
                    if (t) title += ", " + t->owner + "'s pool";
                    if (!on.empty ()) title += ", up on " + on;
                    b += "<div class=\"cell " + cls + "\"";
                    if (t) b += " style=\"--h:" + hue (t->id) + "\"";
                    b += " title=\"" + escape (title) + "\"><b>." + std::to_string (a.tid ())
                       + "</b><span>" + escape (label.empty () ? std::string ("\xC2\xA0") : label)
                       + "</span>" + (on.empty () ? "" : "<i class=\"up\"></i>") + "</div>";
                }
                b += "</div><div class=\"legend\">";
                for (const auto &t : toks)
                    b += "<span><span class=\"chip\" style=\"--h:" + hue (t.id) + "\"></span>"
                       + escape (t.owner) + "</span>";
                b += "<span><span class=\"key given\"></span>given out</span>"
                     "<span><span class=\"key free\"></span>free in a pool</span>"
                     "<span><span class=\"key spare\"></span>spare</span>"
                     "<span><span class=\"key taken\"></span>in use, not from DECDHCP</span>"
                     "<span><span class=\"key self\"></span>this node</span>"
                     "<span><i class=\"dot up\"></i>up</span></div>";
            }
            b += "</section>\n";

            // Nodes on a bootstrap address, quarantined, asking.
            if (!asking.empty ()) {
                b += "<section class=\"card wide\"><div class=\"card-head\"><h2 class=\"entity\">"
                     "<span class=\"kind\">Bootstrap</span>Asking now</h2>"
                   + badge (std::to_string (asking.size ()) + " in quarantine") + "</div>"
                     "<table class=\"list\"><thead><tr><th>Address</th><th>Circuit</th>"
                     "<th>What it may do</th></tr></thead><tbody>";
                for (const auto &adj : asking)
                    b += "<tr><td>" + escape (adj->nodeid ().str ()) + "</td><td>"
                       + escape (adj->circuit () ? adj->circuit ()->name () : std::string ())
                       + "</td><td><span class=\"none\">reach DECDHCP and FAL here; "
                         "never routed or advertised</span></td></tr>";
                b += "</tbody></table></section>\n";
            }

            // One pool, selected: its token, and how whoever it is for sets
            // up a new system with it, filled in.
            const DhcpTokens::Token *sel = nullptr;
            {
                unsigned want = 0;
                try { want = static_cast<unsigned> (std::stoul (req.param ("pool"))); }
                catch (...) {}
                for (const auto &t : toks)
                    if (t.id == want) sel = &t;
            }
            if (sel) {
                const DhcpTokens::Token &t = *sel;
                const std::string me = node_->name ();
                const std::string addr = node_->nicenode ().id.str ();
                const std::string area = std::to_string (barea);
                const std::string who = escape (t.owner);
                // The token as the steps show it: itself, for a system account.
                const bool can_see = admin && !t.token.empty ();
                const std::string tok = can_see ? escape (t.token) : std::string ("TOKEN");
                // The address the next system will get, for the examples.
                std::vector<Nodeid> nf = dhcp_->free_addresses (t);
                const std::string next = nf.empty () ? t.first.str () : nf.front ().str ();
                // This node's Multinet server port, for a cppdecnet node to dial,
                // and whether it has an Ethernet, which VMS and RSX need.
                std::string port;
                bool ether = false;
                for (const auto &c : cfg.circuits ()) {
                    if (c.type == "Ethernet") ether = true;
                    const std::string &d = c.device;
                    if (port.empty () && c.type == "Multinet" && d.size () > 7
                        && d.compare (d.size () - 7, 7, ":server") == 0) {
                        const std::string rest = d.substr (0, d.size () - 7);
                        port = rest.substr (rest.rfind (':') + 1);
                    }
                }

                b += "<section class=\"card wide\" id=\"pool\"><div class=\"card-head\">"
                     "<h2 class=\"entity\"><span class=\"kind\">Pool " + std::to_string (t.id)
                   + "</span><span class=\"chip\" style=\"--h:" + hue (t.id) + "\"></span>"
                   + who + "&#39;s pool</h2><span class=\"badge\">"
                   + escape (t.first.str () + " to " + t.last.str ()) + "</span>"
                     "<a class=\"btn small ghost\" href=\"" + here + "\">Close</a></div>"
                     "<div class=\"pad howto\">"
                     "<h3>Token</h3>";
                if (can_see)
                    b += "<pre class=\"code token\">" + tok + "</pre>";
                else if (!admin)
                    b += "<p class=\"none\">Only a system account can see the token.</p>";
                else
                    b += "<p class=\"none\">Not kept: this token was made before tokens "
                         "were kept.  Revoke it and make a new one to see it here.</p>";
                // DECnet node numbers, for a VMS node spec: area * 1024 + node.
                const std::string vmsnode = std::to_string (node_->nicenode ().id.value ());
                b += "<p>Nothing more is needed on this node: the token works now.  Send "
                     "<b>" + who + "</b> the token, or just the lines below for the system "
                     "they are setting up.  Each does the whole job by itself, rebooting as "
                     "it needs to, and the system ends up on the next free address in this "
                     "pool (now " + escape (next) + ").  Asking again, it gets the same one.</p>"

                     "<h3>A new cppdecnet node (Linux)</h3>"
                     "<p class=\"small\">From a cppdecnet checkout.  It installs decnetd, "
                     "asks, and starts on the address it is given.  Its name is the host's; "
                     "add <code>--name NAME</code> for another.</p>"
                   + (port.empty ()
                        ? std::string ("<p class=\"none\">This node has no Multinet server "
                                       "line for a new node to dial.</p>")
                        : "<pre class=\"code\">tools/install-decnetd.sh --dhcp " + tok
                          + " --server " + escape (addr) + " " + escape (me) + " --via "
                          + escape (host_of (req)) + ":" + escape (port) + "</pre>")
                   + "<h3>A new VMS system</h3>"
                     "<p class=\"small\">As SYSTEM.  Its name is its DECnet name now; add it "
                     "after the token for another.  It reboots twice.</p>"
                     "<pre class=\"code\">$ COPY " + vmsnode + "::\"DECDHCP.COM\" SYS$MANAGER:\n"
                     "$ @SYS$MANAGER:DECDHCP " + escape (addr) + " " + tok + "</pre>"

                     "<h3>A new RSX system</h3>"
                     "<p class=\"small\">Privileged.  Its name is its DECnet name now; add it "
                     "after the token for another.  It reboots twice.</p>"
                     "<pre class=\"code\">&gt;NCP SET NODE " + escape (addr) + " NAME " + escape (me) + "\n"
                     "&gt;NFT LB:[1,2]DECDHCP.CMD/AS=" + escape (me) + "::DECDHCP.CMD\n"
                     "&gt;@LB:[1,2]DECDHCP " + escape (addr) + " " + escape (me) + " " + tok + "</pre>"

                     "<p class=\"none small\">VMS and RSX reach this node over Ethernet, "
                     "not Multinet"
                   + (ether ? std::string (".") : std::string (", and this node has no "
                                                   "Ethernet circuit."))
                   + "  They copy the script from this node's file share, so they must be "
                     "on DECnet already, on any address; otherwise copy DECDHCP.COM or "
                     "DECDHCP.CMD from cppdecnet's VMS and RSX folders.  Each logs what it "
                     "did in SYS$MANAGER:DECDHCP.LOG or LB:[1,2]DECDHCP.LOG.</p>"
                     "</div></section>\n";
            }

            // The pools: one per person.
            b += "<section class=\"card wide\"><div class=\"card-head\"><h2 class=\"entity\">"
                 "<span class=\"kind\">DECDHCP</span>Pools</h2></div>";
            if (toks.empty ()) {
                b += "<p class=\"none pad\">none yet</p>";
            } else {
                b += "<table class=\"list\"><thead><tr><th>Name</th><th>Token</th>"
                     "<th>Pool</th><th>Used</th><th>Made</th><th></th></tr></thead><tbody>";
                for (const auto &t : toks) {
                    const std::size_t size = t.last.tid () - t.first.tid () + 1;
                    const std::size_t used = t.given.size ();
                    const std::size_t left = dhcp_->free_addresses (t).size ();
                    const unsigned pct = static_cast<unsigned> (
                        size ? std::min<std::size_t> (100, used * 100 / size) : 0);
                    b += std::string (sel == &t ? "<tr class=\"sel\">" : "<tr>")
                       + "<td><a href=\"" + here + "?pool=" + std::to_string (t.id) + "#pool\">"
                         "<span class=\"chip\" style=\"--h:" + hue (t.id) + "\"></span>"
                       + escape (t.owner) + "</a></td><td>" + std::to_string (t.id) + "</td><td>"
                       + escape (t.first.str () + " to " + t.last.str ()) + "</td><td>"
                         "<span class=\"meter\" style=\"--h:" + hue (t.id) + "\"><i style=\"width:"
                       + std::to_string (pct) + "%\"></i></span>"
                       + std::to_string (used) + " of " + std::to_string (size)
                       + " <span class=\"none\">"
                       + (used == 0 ? std::string ("not used yet")
                                    : std::to_string (left) + " free")
                       + "</span></td><td>" + escape (t.created) + "</td><td>";
                    if (admin)
                        b += form_open (here, "revoke", s, "inline")
                           + "<input type=\"hidden\" name=\"id\" value=\""
                           + std::to_string (t.id) + "\"><button class=\"btn small danger\">"
                             "Revoke</button></form>";
                    b += "</td></tr>";
                }
                b += "</tbody></table>";
            }
            b += "</section>\n";

            // What has been given out, address by address.
            std::vector<std::pair<const DhcpTokens::Token *, const DhcpTokens::Given *>> gl;
            for (const auto &t : toks)
                for (const auto &g : t.given) gl.emplace_back (&t, &g);
            std::sort (gl.begin (), gl.end (), [] (const auto &x, const auto &y) {
                return x.second->address.value () < y.second->address.value ();
            });
            b += "<section class=\"card wide\"><div class=\"card-head\"><h2 class=\"entity\">"
                 "<span class=\"kind\">DECDHCP</span>Allocations</h2></div>";
            if (gl.empty ()) {
                b += "<p class=\"none pad\">nothing given out yet</p>";
            } else {
                b += "<table class=\"list\"><thead><tr><th>Address</th><th>Node</th>"
                     "<th>Pool</th><th>Hardware address</th><th>Now</th></tr></thead><tbody>";
                for (const auto &[t, g] : gl) {
                    const std::string on = up_on (g->address);
                    b += "<tr><td>" + escape (g->address.str ()) + "</td><td>" + escape (g->node)
                       + "</td><td><span class=\"chip\" style=\"--h:" + hue (t->id) + "\"></span>"
                       + escape (t->owner) + "</td><td>"
                       + (g->hwaddr.empty () ? std::string ("<span class=\"none\">not given</span>")
                                             : escape (g->hwaddr))
                       + "</td><td>"
                       + (on.empty () ? std::string ("<span class=\"badge\">not seen</span>")
                                      : "<span class=\"badge ok\">up on " + escape (on) + "</span>")
                       + "</td></tr>";
                }
                b += "</tbody></table>";
            }
            b += "</section>\n";

            // A new token, its pool suggested: the first run of spare
            // addresses.
            if (admin) {
                std::string sfirst, slast;
                for (Nodeid a : range) {
                    const bool spare = !token_of (a) && freeset.count (a.value ());
                    if (spare && sfirst.empty ()) sfirst = slast = a.str ();
                    else if (spare && !slast.empty ()
                             && Nodeid::parse (slast).tid () + 1 == a.tid ())
                        slast = a.str ();
                    else if (!sfirst.empty ()) break;
                }
                b += "<section class=\"card wide\"><div class=\"pad\"><h2 class=\"entity\">"
                     "<span class=\"kind\">DECDHCP</span>Make a token</h2>"
                   + form_open (here, "create", s)
                   + input ("owner", "Name", "text", {}, "maxlength=\"40\" "
                            "placeholder=\"whose pool it is: Fred, Paul...\" required")
                   + input ("first", "Pool from", "text", sfirst, "placeholder=\"29.152\" required")
                   + input ("last", "Pool to", "text", slast, "placeholder=\"29.154\" required")
                   + "<button class=\"btn\">Make</button></form>"
                     "<p class=\"none small\">Each token is for one person, named here, and "
                     "has a pool of its own inside the range, not overlapping another's"
                   + (sfirst.empty () ? std::string (": no spare addresses are left.")
                                      : std::string (": the first spare run is filled in."))
                   + "  It gives one address per system from it.  Select a pool to see its "
                     "token, and the steps to send them.  Revoking it "
                     "does not take addresses back; remove the nodes' names for that.</p>"
                     "</div></section>\n";
            }
        }
#endif  // DN_WITH_DECDHCP
#ifdef DN_WITH_MOPAUTO
    } else if (section == "mop") {
        // --------------------------------------------- MOP AUTOCONFIG
        mop::AutoConfig *ac = node_->mop () ? node_->mop ()->autoconfig () : nullptr;
        if (!ac) {
            b += "<div class=\"card\"><p class=\"none pad\">MOP is not running on this "
                 "node.</p></div>\n";
        } else {
            // ------------------------- this node's own address (routing mop)
            if (const mop::AutoConfigClient *cl = node_->mop ()->autoconfig_client ()) {
                const auto own = cl->status ();
                auto row = [&b] (const char *what, const std::string &html) {
                    b += std::string ("<tr><th>") + what + "</th><td>" + html + "</td></tr>";
                };
                b += "<section class=\"card wide\"><div class=\"card-head\"><h2 class=\"entity\">"
                     "<span class=\"kind\">This node's</span>Address by MOP</h2>"
                     "<span class=\"meta\">"
                   + badge (own.asking ? "Asking" : own.unanswered > 1 ? "Not renewed" : "Set")
                   + "</span></div><table>";
                if (own.asking) {
                    row ("Address", "none yet; on the temporary "
                                    + escape (node_->nicenode ().id.str ()));
                    row ("Asked", std::to_string (own.unanswered)
                                  + (own.unanswered == 1 ? " time" : " times"));
                } else {
                    row ("Address", escape (own.address)
                                    + (own.name.empty () ? "" : " (" + escape (own.name) + ")"));
                    if (!own.server.empty ()) row ("Given by", escape (own.server));
                    if (own.how == "parameters") row ("Loaded by", "DEC Parameter Load");
                    else if (own.how == "file") row ("Loaded by", "<code>CONFIG_xxxx</code> file");
                    if (!own.loaded.empty ()) row ("Last answer", escape (own.loaded));
                    row ("Expires", own.expires.empty () || own.expires == "NEVER"
                                    ? std::string ("never") : escape (own.expires));
                    if (own.unanswered > 1)
                        row ("Renewal", "asked " + std::to_string (own.unanswered)
                                        + " times with no answer; still asking");
                }
                for (const auto &[name, mac] : own.circuits)
                    row ("Asks from", "<span class=\"mono\">" + escape (mac.str ())
                                      + "</span> on " + escape (name));
                b += "</table>";
                std::string say;
                if (own.circuits.empty ())
                    say = "<p class=\"flash bad\">No circuit has MOP on, so this node cannot "
                         "ask.</p>";
                else if (own.asking)
                    say = "<p class=\"none small\">A cppdecnet node with AUTOCONFIG on gives it "
                         "the next free address.  A DEC load server, such as VMS, has to know "
                         "it first.  In NCP there, with an address and a name of your choice, "
                         "the server's own Ethernet circuit, and service enabled on that "
                         "circuit:</p><pre class=\"mono\">SET NODE <i>address</i> NAME "
                         "<i>name</i>\nSET NODE <i>name</i> HARDWARE ADDRESS "
                       + escape (own.circuits.front ().second.str ())
                       + "\nSET NODE <i>name</i> SERVICE CIRCUIT <i>circuit</i>\n"
                         "SET NODE <i>name</i> LOAD FILE MOM$SYSTEM:READ_ADDR.SYS</pre>"
                         "<p class=\"none small\">Any load file will do: this node throws it "
                         "away and takes only the name and address.</p>";
                else if (own.how == "parameters" && (own.expires.empty () || own.expires == "NEVER"))
                    say = "<p class=\"none small\">This address does not expire.  A DEC load "
                         "server does not answer renewals, so going without an answer is "
                         "normal.</p>";
                if (!say.empty ()) b += "<div class=\"pad\">" + say + "</div>";
                b += "</section>\n";
            }

            const mop::AutoConfigSettings &st = ac->settings ();
            const long long now = mop::AutoConfig::clock ();
            std::string circuits;
            for (const mop::MopCircuit *c : node_->mop ()->circuits ())
                circuits += (circuits.empty () ? "" : ", ") + c->name ();

            b += "<section class=\"card wide\"><div class=\"card-head\"><h2 class=\"entity\">"
                 "<span class=\"kind\">MOP</span>AUTOCONFIG</h2><span class=\"meta\">"
               + badge (st.enabled ? "Enabled" : "Disabled");
            if (st.has_range ())
                b += " " + std::to_string (ac->free_count (now)) + " of "
                   + std::to_string (ac->range_size ()) + " free";
            b += "</span></div><div class=\"pad\">"
                 "<p>A station asks for the file <code>CONFIG_xxxx</code> by MOP load, "
                 "<code>xxxx</code> being its present address as four hex digits "
                 "(<code>CONFIG_74A0</code> is 29.160), or <code>CONFIG_FFFF</code> for "
                 "none.  This node sends it the next free address in the range, leased "
                 "to its MAC address; asking again with its address renews the lease.</p>"
                 "<p>A station that asks for it as its operating system is answered "
                 "DEC's way: the file, and then a Parameter Load with its name and "
                 "address, this node's, and the time.</p>"
                 "<p>A system that cannot ask by MOP, such as VMS from its own disk, "
                 "starts on a spare address and asks over DECnet, with "
                 "<code>GETADDR.COM</code>.</p>";
            if (circuits.empty ())
                b += "<p class=\"flash bad\">No circuit has MOP on: give the Ethernet "
                     "circuit <code>--mop</code>, or no station can ask.</p>";
            else
                b += "<p class=\"none small\">Answering on " + escape (circuits) + ".</p>";
            if (admin) {
                // The lease in its largest whole unit.
                long long amount = 7;
                std::string unit = "days";
                if (st.lease) {
                    if (st.lease % 86400 == 0) { amount = st.lease / 86400; unit = "days"; }
                    else if (st.lease % 3600 == 0) { amount = st.lease / 3600; unit = "hours"; }
                    else { amount = std::max (1LL, st.lease / 60); unit = "minutes"; }
                }
                auto unit_option = [&] (const char *u) {
                    return std::string ("<option value=\"") + u + "\""
                         + (unit == u ? " selected" : "") + ">" + u + "</option>";
                };
                b += form_open (here, "toggle", s, "inline")
                   + "<button class=\"btn" + (st.enabled ? " danger" : "") + "\">"
                   + (st.enabled ? "Disable" : "Enable") + " AUTOCONFIG</button></form>"
                   + form_open (here, "settings", s)
                   + input ("range", "Address range", "text",
                            st.has_range () ? st.first.str () + "-" + st.last.str ()
                                            : std::string (),
                            "placeholder=\"29.160-29.199\" required")
                   + "<label><span>Lease</span><select name=\"lease_kind\">"
                     "<option value=\"for\"" + (st.lease ? " selected" : "") + ">for</option>"
                     "<option value=\"never\"" + (st.lease ? "" : " selected")
                   + ">never expires</option></select></label>"
                   + input ("amount", "Length", "number", std::to_string (amount),
                            "min=\"1\" max=\"100000\"")
                   + "<label><span>Unit</span><select name=\"unit\">"
                   + unit_option ("minutes") + unit_option ("hours") + unit_option ("days")
                   + "</select></label><button class=\"btn\">Save</button></form>"
                     "<p class=\"none small\">Changes apply at once.  A lease outside a "
                     "narrowed range lasts until it expires, but is not renewed: that "
                     "station gets a new address.</p>";
            } else {
                b += "<p>Range <b>"
                   + (st.has_range () ? escape (st.first.str () + "-" + st.last.str ())
                                      : std::string ("none"))
                   + "</b>, leases " + (st.lease ? "of " + std::to_string (st.lease / 60)
                                                   + " minutes" : std::string ("that never expire"))
                   + ".</p>";
            }
            b += "</div></section>\n";

            // ------------------------------------------------- leases
            std::vector<mop::Lease> leases = ac->leases ();
            std::sort (leases.begin (), leases.end (),
                       [] (const mop::Lease &x, const mop::Lease &y) { return x.address < y.address; });
            b += "<section class=\"card wide\"><div class=\"card-head\"><h2 class=\"entity\">"
                 "<span class=\"kind\">Given</span>Leases</h2><span class=\"meta\">"
               + std::to_string (leases.size ()) + (leases.size () == 1 ? " lease" : " leases")
               + "</span></div>";
            if (leases.empty ()) {
                b += "<p class=\"none pad\">No station has asked yet.</p>";
            } else {
                b += "<table class=\"list\"><thead><tr><th>Address</th><th>Name</th>"
                     "<th>MAC address</th><th>Loaded by</th><th>Given</th>"
                     "<th>Expires</th><th></th></tr>"
                     "</thead><tbody>";
                for (const mop::Lease &l : leases) {
                    const Nodeinfo *ni = node_->find_node (l.address, false);
                    std::string exp = l.expires == 0 ? badge ("never")
                                    : l.live (now) ? escape (mop::AutoConfig::iso_time (l.expires))
                                                   : badge ("expired");
                    b += "<tr><td class=\"addr\">" + escape (l.address.str ()) + "</td><td>"
                       + (ni && !ni->name.empty () ? escape (ni->name) : std::string ())
                       + "</td><td class=\"mono\">" + escape (l.mac.str ()) + "</td><td>"
                       + (l.loaded == mop::LoadKind::parameters ? "Parameter Load"
                          : l.loaded == mop::LoadKind::file ? "File"
                          : l.loaded == mop::LoadKind::decnet ? "DECnet"
                                                            : "<span class=\"none\">-</span>")
                       + "</td><td>"
                       + escape (mop::AutoConfig::iso_time (l.granted)) + "</td><td>" + exp
                       + "</td><td>";
                    if (admin)
                        b += form_open (here, "release", s, "inline")
                           + "<input type=\"hidden\" name=\"mac\" value=\""
                           + escape (l.mac.str ())
                           + "\"><button class=\"btn small danger\">Release</button></form>";
                    b += "</td></tr>";
                }
                b += "</tbody></table>";
            }
            b += "</section>\n";
        }
#endif  // DN_WITH_MOPAUTO
    } else if (section == "password") {
        // ------------------------------------------------------ password
        b += "<div class=\"narrow\"><section class=\"card pad\">"
             "<h2 class=\"entity\">Change your password</h2>"
           + form_open (here, "password", s, "stack")
           + input ("current", "Current password", "password", {},
                    "autocomplete=\"current-password\" required")
           + input ("password", "New password", "password", {},
                    "autocomplete=\"new-password\" required")
           + input ("password2", "New password again", "password", {},
                    "autocomplete=\"new-password\" required")
           + "<button class=\"btn\">Change</button></form></section>";
        b += "</div>\n";
    }

    Response r;
    r.body = page (node_->name () + " \xc2\xb7 Configuration", head, b);
    return r;
}

// ------------------------------------------------------------- accounts

// The accounts, laid out the way DECnet addresses are handed out: the
// system accounts, then each area with its zone admins and the users in
// it, each with a form to add another there.  A zone admin sees only its
// own areas.  The changes fold away under "Manage" on each row.
Response Server::accounts_page (const Request &req, Session *s,
                                const std::string &note, const std::string &error)
{
    (void) req;
    const WebAccount *me = accounts_->find (s->user);
    if (!me || s->role < Role::zone) {
        s->error = "only a zone admin or system account can see that";
        return Response::redirect ("/config");
    }
    const bool admin = s->role == Role::system;
    const std::string here = "/accounts";

    auto hidden = [] (const char *name, const std::string &v) {
        return std::string ("<input type=\"hidden\" name=\"") + name + "\" value=\""
             + escape (v) + "\">";
    };
    auto role_select = [] (Role now) {
        std::string h = "<select name=\"role\">";
        for (Role r : { Role::user, Role::zone, Role::system }) {
            h += "<option value=\"";
            h += role_name (r);
            h += "\"";
            if (r == now) h += " selected";
            h += ">";
            h += role_title (r);
            h += "</option>";
        }
        return h + "</select>";
    };
    auto plural = [] (std::size_t n, const char *one, const char *many) {
        return std::to_string (n) + " " + (n == 1 ? one : many);
    };

    // What can be done to a, folded away.
    auto manage = [&] (const WebAccount &a) {
        const bool may = me->manages (a);
        const bool mine = a.name == s->user;
        const std::string own = "<a class=\"btn small ghost\" href=\"/config/password\">"
                                "Change your password</a>";
        if (!may && !(admin && mine)) return mine ? own : std::string ();
        std::string h = "<details class=\"manage\"><summary>Manage</summary>"
                        "<div class=\"forms\">";
        if (may) {
            h += form_open (here, "role", s, "inline") + hidden ("name", a.name)
               + (admin ? role_select (a.role) : hidden ("role", "user"))
               + "<input type=\"text\" name=\"allocation\" value=\""
               + escape (a.allocation ()) + "\" placeholder=\""
               + (admin ? "29 or 29.100-29.199" : "29.100-29.199") + "\" aria-label=\"Allocation\">"
                 "<button class=\"btn small ghost\">Save</button></form>"
               + form_open (here, "reset", s, "inline") + hidden ("name", a.name)
               + "<input type=\"password\" name=\"password\" placeholder=\"new password\" "
                 "autocomplete=\"new-password\" aria-label=\"New password\" required>"
                 "<button class=\"btn small ghost\">Set password</button></form>"
               + form_open (here, "token", s, "inline") + hidden ("name", a.name)
               + "<span class=\"none\">Multinet token "
               + (a.token_hint.empty () ? std::string ("none yet")
                                        : escape (a.token_hint) + "\xe2\x80\xa6")
               + "</span><button class=\"btn small ghost\">New token</button></form>";
        }
        if (mine) h += own;
        // A system account may remove itself, while another remains.
        h += form_open (here, "remove", s, "inline") + hidden ("name", a.name)
           + "<button class=\"btn small danger\">Remove " + escape (a.name)
           + "</button></form></div></details>";
        return h;
    };
    auto name_cell = [&] (const WebAccount &a) {
        return "<td>" + escape (a.name)
             + (a.name == s->user ? " <span class=\"none\">(you)</span>" : "") + "</td>";
    };
    auto table_open = [] (const char *what) {
        return std::string ("<table class=\"list\"><thead><tr><th>Account</th><th>Role</th><th>")
             + what + "</th><th></th></tr></thead><tbody>";
    };

    // ------------------------------------------------------ the counts
    std::size_t nsys = 0, nzone = 0, nuser = 0;
    for (const WebAccount &a : accounts_->all ())
        (a.role == Role::system ? nsys : a.role == Role::zone ? nzone : nuser)++;

    std::string b = "<div class=\"toolbar\"><h1>Accounts</h1><span class=\"counts\">";
    if (admin)
        b += plural (nsys, "system account", "system accounts") + " \xc2\xb7 "
           + plural (nzone, "zone admin", "zone admins") + " \xc2\xb7 "
           + plural (nuser, "user", "users");
    else
        b += std::string ("Zone admin for area") + (me->areas.size () == 1 ? " " : "s ")
           + escape (me->allocation ());
    b += "</span></div>\n" + notice (note, error) + invite_box (s) + connect_box (s);

    // ------------------------------------------------ an invite, at top
    // Accounts are made by invite: the role and allocation are settled
    // here, and whoever opens the link chooses a name and password.
    if (plan_) plan_->refresh ();
    if (admin) {
        std::string regions, about, made_regions;
        if (plan_ && !plan_->regions ().empty ()) {
            auto choose = [&] (const char *none) {
                std::string h = std::string ("<label><span>Country or region</span>"
                    "<select name=\"region\"><option value=\"\">") + none + "</option>";
                for (const Region &r : plan_->regions ())
                    h += "<option value=\"" + escape (r.range ()) + "\">"
                       + escape (r.name) + " (" + r.areas () + ")</option>";
                return h + "</select></label>"
                     + input ("count", "Addresses", "number", "10", "min=\"1\" max=\"1023\"");
            };
            regions = choose ("asked when they join");
            made_regions = choose ("as typed");
            about = " Leave a user's allocation empty to have this node find that many free "
                    "addresses, in the country or region chosen here, or else in the one "
                    "they choose when they join. With one chosen here, a range typed may "
                    "leave out the area (<code>100-199</code>), and a zone admin with no "
                    "allocation gets all of it.";
        }
        if (plan_ && !plan_->problems ().empty ()) {
            b += "<section class=\"card wide\"><div class=\"card-head\"><h2 class=\"entity\">"
                 "<span class=\"kind\">Countries and regions</span>Problems in the file</h2>"
                 "</div><div class=\"pad\">";
            for (const std::string &p : plan_->problems ())
                b += "<p class=\"none small\">" + escape (p) + "</p>";
            b += "</div></section>\n";
        }
        b += "<section class=\"card wide\"><div class=\"card-head\"><h2 class=\"entity\">"
             "<span class=\"kind\">New</span>Invite</h2></div><div class=\"pad\">"
           + form_open (here, "invite", s)
           + "<label><span>Role</span>" + role_select (Role::user) + "</label>"
           + regions
           + input ("allocation", "Allocation", "text", {}, "placeholder=\"29 or 29.100-29.199\"")
           + input ("name", "Account name (optional)", "text", {}, "maxlength=\"16\"")
           + expiry_select ()
           + "<button class=\"btn\">Make invite</button></form>"
             "<p class=\"none small\">A <b>user</b>'s allocation is its ranges "
             "(<code>29.100-199</code>); a <b>zone admin</b>'s, its areas "
             "(<code>29</code>, <code>29,30</code>); a <b>system</b> account needs none. "
             "You get a link to send: whoever opens it chooses the name (the one given "
             "here is filled in) and a password, and gets that role and allocation."
           + about + "</p>"
             "</div></section>\n";
        // Or made here and now, with a password to pass on.
        b += "<section class=\"card wide\"><div class=\"card-head\"><h2 class=\"entity\">"
             "<span class=\"kind\">New</span>Account</h2><span class=\"meta\">without an "
             "invite</span></div><div class=\"pad\">"
           + form_open (here, "add", s)
           + input ("name", "Account name", "text", {}, "maxlength=\"16\" required")
           + input ("password", "Password (8 or more characters)", "password", {},
                    "autocomplete=\"new-password\" required")
           + "<label><span>Role</span>" + role_select (Role::user) + "</label>"
           + made_regions
           + input ("allocation", "Allocation", "text", {}, "placeholder=\"29 or 29.100-29.199\"")
           + "<button class=\"btn\">Create account</button></form>"
             "<p class=\"none small\">It works at once. Give the person the name and password, "
             "and they can change the password when signed in. The allocation is written as "
             "for an invite"
           + (made_regions.empty () ? std::string (".")
                : std::string ("; with a country or region chosen and none typed, a user gets "
                               "that many free addresses there, and a zone admin all of it."))
           + "</p></div></section>\n";
    }

    // ------------------------------------------------ invites waiting
    {
        std::vector<Invite> waiting;
        for (const Invite &v : accounts_->invites ())
            if (admin || v.by == me->name || me->manages (v.as_account ()))
                waiting.push_back (v);
        if (!waiting.empty ()) {
            b += "<section class=\"card wide\"><div class=\"card-head\"><h2 class=\"entity\">"
                 "<span class=\"kind\">Not used yet</span>Invites</h2><span class=\"meta\">"
               + plural (waiting.size (), "invite", "invites") + "</span></div>"
                 "<table class=\"list\"><thead><tr><th>Invite</th><th>Role</th>"
                 "<th>Allocation</th><th>Name</th><th>Made by</th><th>Until</th><th></th>"
                 "</tr></thead><tbody>";
            for (const Invite &v : waiting) {
                const std::string al = v.allocation ();
                b += "<tr><td class=\"mono\">" + escape (v.hint) + "\xe2\x80\xa6</td><td>"
                   + badge (role_title (v.role)) + "</td><td class=\"addr\">"
                   + (v.role == Role::system ? std::string ("the whole node")
                      : v.pick ? std::to_string (v.pick) + " in a region they choose"
                      : escape (al))
                   + "</td><td>"
                   + (v.name.empty () ? std::string ("<span class=\"none\">their choice</span>")
                                      : escape (v.name))
                   + "</td><td>" + escape (v.by) + "</td><td>" + when_text (v.expires)
                   + "</td><td>" + form_open (here, "cancel", s, "inline")
                   + hidden ("invite", v.hash)
                   + "<button class=\"btn small danger\">Cancel</button></form></td></tr>";
            }
            b += "</tbody></table></section>\n";
        }
    }

    // ---------------------------------------------- system accounts
    if (admin) {
        b += "<section class=\"card wide\"><div class=\"card-head\"><h2 class=\"entity\">"
             "<span class=\"kind\">Everything</span>System</h2><span class=\"meta\">"
           + plural (nsys, "account", "accounts") + "</span></div>"
           + table_open ("Allocation");
        for (const WebAccount &a : accounts_->all ())
            if (a.role == Role::system)
                b += "<tr>" + name_cell (a) + "<td>" + badge (role_title (a.role))
                   + "</td><td class=\"addr\">the whole node</td><td>" + manage (a)
                   + "</td></tr>";
        b += "</tbody></table></section>\n";
    }

    // ---------------------------------------------------- each area
    std::set<unsigned> areas;
    if (admin) {
        for (const WebAccount &a : accounts_->all ()) {
            for (unsigned z : a.areas) areas.insert (z);
            for (const AddressRange &r : a.ranges) areas.insert (r.first.area ());
        }
    } else {
        areas.insert (me->areas.begin (), me->areas.end ());
    }
    if (areas.empty () && admin)
        b += "<section class=\"card wide\"><p class=\"none\">No area is allocated yet: "
             "invite a zone admin above, with the areas it looks after.</p></section>\n";

    for (unsigned area : areas) {
        std::vector<const WebAccount *> zones, users;
        for (const WebAccount &a : accounts_->all ()) {
            if (a.role == Role::zone
                && std::find (a.areas.begin (), a.areas.end (), area) != a.areas.end ())
                zones.push_back (&a);
            if (a.role == Role::user)
                for (const AddressRange &r : a.ranges)
                    if (r.first.area () == area) { users.push_back (&a); break; }
        }
        // Users in address order: the first of their ranges here.
        auto first_here = [area] (const WebAccount *a) {
            for (const AddressRange &r : a->ranges)
                if (r.first.area () == area) return r.first;
            return Nodeid ();
        };
        std::sort (users.begin (), users.end (), [&] (const WebAccount *x, const WebAccount *y) {
            return first_here (x) < first_here (y);
        });

        const std::string an = std::to_string (area);
        b += "<section class=\"card wide\"><div class=\"card-head\"><h2 class=\"entity\">"
             "<span class=\"kind\">Area</span>" + an
           + (plan_ && !plan_->names (area).empty ()
                  ? " \xc2\xb7 " + escape (plan_->names (area)) : std::string ())
           + "</h2><span class=\"meta\">"
           + plural (zones.size (), "zone admin", "zone admins") + " \xc2\xb7 "
           + plural (users.size (), "user", "users") + "</span></div>";
        if (zones.empty () && users.empty ()) {
            b += "<p class=\"none\">Nobody here yet.</p>";
        } else {
            b += table_open ("Addresses");
            for (const WebAccount *a : zones) {
                std::string also;
                for (unsigned z : a->areas)
                    if (z != area) also += (also.empty () ? "" : ", ") + std::to_string (z);
                b += "<tr>" + name_cell (*a) + "<td>" + badge (role_title (a->role))
                   + "</td><td class=\"addr\">all of area " + an
                   + (also.empty () ? std::string ()
                                    : " <span class=\"also\">and " + escape (also) + "</span>")
                   + "</td><td>" + manage (*a) + "</td></tr>";
            }
            for (const WebAccount *a : users) {
                std::string mine, also;
                for (const AddressRange &r : a->ranges)
                    (r.first.area () == area ? mine : also) +=
                        ((r.first.area () == area ? mine : also).empty () ? "" : ", ") + r.str ();
                b += "<tr>" + name_cell (*a) + "<td>" + badge (role_title (a->role))
                   + "</td><td class=\"addr\">" + escape (mine)
                   + (also.empty () ? std::string ()
                                    : " <span class=\"also\">and " + escape (also) + "</span>")
                   + "</td><td>" + manage (*a) + "</td></tr>";
            }
            b += "</tbody></table>";
        }
        // An invite for a user here, with its range begun in this area.
        if (admin || me->covers (Nodeid (area, 1))) {
            b += "<div class=\"card-foot\"><h3>Invite a user in area " + an + "</h3>"
               + form_open (here, "invite", s) + hidden ("role", "user")
               + input ("allocation", "Range", "text", an + ".",
                        ("placeholder=\"" + an + ".100-" + an + ".199\" required").c_str ())
               + input ("name", "Account name (optional)", "text", {}, "maxlength=\"16\"")
               + expiry_select ()
               + "<button class=\"btn\">Make invite</button></form>"
                 "<h3>Or create the user now</h3>"
               + form_open (here, "add", s) + hidden ("role", "user")
               + input ("allocation", "Range", "text", an + ".",
                        ("placeholder=\"" + an + ".100-" + an + ".199\" required").c_str ())
               + input ("name", "Account name", "text", {}, "maxlength=\"16\" required")
               + input ("password", "Password (8 or more characters)", "password", {},
                        "autocomplete=\"new-password\" required")
               + "<button class=\"btn\">Create user</button></form></div>";
        }
        b += "</section>\n";
    }

    // -------------------------------------------- users with nothing
    if (admin) {
        std::vector<const WebAccount *> idle;
        for (const WebAccount &a : accounts_->all ())
            if (a.role == Role::user && a.ranges.empty ()) idle.push_back (&a);
        if (!idle.empty ()) {
            b += "<section class=\"card wide\"><div class=\"card-head\"><h2 class=\"entity\">"
                 "<span class=\"kind\">Waiting for a range</span>No allocation</h2>"
                 "<span class=\"meta\">" + plural (idle.size (), "user", "users")
               + "</span></div>" + table_open ("Addresses");
            for (const WebAccount *a : idle)
                b += "<tr>" + name_cell (*a) + "<td>" + badge (role_title (a->role))
                   + "</td><td class=\"addr\"><span class=\"none\">none: can look, not "
                     "change</span></td><td>" + manage (*a) + "</td></tr>";
            b += "</tbody></table></section>\n";
        }
    }

    Response r;
    r.body = page (node_->name () + " \xc2\xb7 Accounts",
                   site_head (node_, "accounts", true, s), b);
    return r;
}

// ---------------------------------------------------------------- posts

Response Server::config_post (const Request &req, Session *s)
{
    const std::string here = req.path;
    const std::string action = req.form ("action");
    const bool admin = s->role == Role::system;
    const WebAccount *me = accounts_->find (s->user);   // signed_in saw it
    std::string error, note;
    // The line another node calls this one with, giving token.

    if (here == "/config/password" && action == "password") {
        if (!accounts_->check (s->user, req.form ("current")))
            error = "the current password is not right";
        else if (req.form ("password") != req.form ("password2"))
            error = "the two new passwords are not the same";
        else if ((error = accounts_->set_password (s->user, req.form ("password"))).empty ())
            note = "Your password is changed.";
    } else if (here == "/config/circuits" && action == "token" && me) {
        // An incoming connection: your own node's, or one of an account
        // you look after.
        const std::string who = req.form ("account").empty ()
                              ? me->name : WebAccounts::normal (trim (req.form ("account")));
        const WebAccount *them = accounts_->find (who);
        std::string token;
        if (!them || (them->name != me->name && !me->manages (*them)))
            error = "you cannot make a connection line for " + who;
        else if ((error = accounts_->new_token (who, token)).empty ()) {
            note = "Connection line made for " + who + ".  Any token it had before "
                   "no longer works.";
            s->connect_line = connect_line (req, token);
        }
    } else if (here == "/config/nodes" && me) {
        // Anyone, inside their allocation.
        Nodeid id;
        try { id = Nodeid::parse (trim (req.form ("address"))); }
        catch (const std::exception &e) { error = e.what (); }
        if (error.empty ()) error = may_name (*me, id);
        if (error.empty () && action == "set") {
            // A name moves from whichever node had it: not from one
            // outside the allocation.
            std::string name = WebAccounts::normal (trim (req.form ("name")));
            if (const Nodeinfo *had = name.empty () ? nullptr : node_->find_node (name);
                had && had->id != id && !may_name (*me, had->id).empty ())
                error = name + " is the name of " + had->id.str ()
                      + ", which is outside your allocation";
            if (error.empty ()) error = live_->set_node_name (req.form ("address"), req.form ("name"));
            if (error.empty ()) note = "Node " + req.form ("address") + " is now named.";
        } else if (error.empty () && action == "remove") {
            error = live_->remove_node_name (req.form ("address"));
            if (error.empty ()) note = "The name of " + req.form ("address") + " is removed.";
        } else if (error.empty ()) {
            error = "unknown change";
        }
    } else if (here == "/accounts" && me && s->role >= Role::zone) {
        // A system account, any account; a zone admin, the users in its
        // areas, and only as users.
        std::string name = req.form ("name");
        const WebAccount *them = accounts_->find (name);
        Role role = Role::user;
        Allocation alloc;
        unsigned pick = 0;      // for an invite: they choose the region
        if (action == "add" || action == "role" || action == "invite") {
            auto r = parse_role (req.form ("role"));
            if (!r) error = "no such role";
            else role = *r;
            // A country or region of the numbering plan, by its range.
            std::string typed = req.form ("allocation");
            const std::string chosen = req.form ("region");
            const Region *region = nullptr;
            if (error.empty () && !chosen.empty ()) {
                if (plan_) plan_->refresh ();
                region = plan_ ? plan_->find (chosen) : nullptr;
                if (!region) error = "that country or region is no longer in the file";
                else typed = in_region (*region, role, typed, error);
            }
            if (error.empty ()) alloc = parse_allocation (role, typed, error);
            if (error.empty () && region) error = outside_region (*region, alloc);
            // No range for a user: some the node finds, in the region
            // chosen, or in the one they choose when they join.
            if (error.empty () && role == Role::user && alloc.ranges.empty ()
                && (region || (action == "invite" && admin && plan_))) {
                const std::string n = req.form ("count");
                const bool digits = !n.empty () && n.size () <= 4
                    && n.find_first_not_of ("0123456789") == std::string::npos;
                const unsigned count = n.empty () ? 10
                                     : digits ? static_cast<unsigned> (std::stoul (n)) : 0;
                if (count < 1 || count > 1023) {
                    error = "the number of addresses is 1 to 1023";
                } else if (!region) {
                    pick = count;
                } else if (auto got = free_block (*region, count)) {
                    alloc.ranges.push_back (*got);
                } else {
                    error = region->name + " has no room left for " + std::to_string (count)
                          + " addresses together";
                }
            }
            if (error.empty () && !admin) {
                if (role != Role::user)
                    error = "a zone admin may make only users";
                else if (alloc.ranges.empty ())
                    error = "give the user a range in your areas, as 1.100-1.200";
                for (const AddressRange &rg : alloc.ranges)
                    if (error.empty () && !me->covers (rg))
                        error = rg.str () + " is outside your areas";
            }
        }
        if (error.empty () && action != "add" && action != "invite" && action != "cancel"
            && !admin && !(them && me->manages (*them)))
            error = "only a system account can change " + WebAccounts::normal (name);
        if (!error.empty ()) {
            // Said already.
        } else if (action == "add") {
            std::string token;
            error = accounts_->add (name, req.form ("password"), role, alloc, &token);
            if (error.empty ()) {
                const WebAccount *made = accounts_->find (name);
                note = "Account " + WebAccounts::normal (name) + " added"
                     + (made && !made->allocation ().empty ()
                            ? ", for " + made->allocation () : std::string ()) + "."
                     + (token.empty () ? std::string ()
                        : "  Its Multinet token, shown only now: " + token + ".");
                if (!token.empty ()) s->connect_line = connect_line (req, token);
            }
        } else if (action == "invite") {
            std::string code;
            const long long life = chosen_lifetime (req.form ("expires"));
            if (!life) error = "no such expiry";
            else error = accounts_->invite (role, alloc, s->user, trim (name), code, life, pick);
            if (error.empty ()) {
                note = "Invite made.  It works until "
                     + when_text (static_cast<long long> (std::time (nullptr)) + life) + ".";
                s->invite_link = "https://" + site_of (req) + "/invite?c=" + code;
            }
        } else if (action == "cancel") {
            const std::string hash = req.form ("invite");
            std::optional<Invite> v;
            for (const Invite &x : accounts_->invites ()) if (x.hash == hash) v = x;
            if (!v) error = "there is no such invite";
            else if (!admin && v->by != s->user && !me->manages (v->as_account ()))
                error = "only a system account can cancel that invite";
            else if ((error = accounts_->cancel_invite (hash)).empty ())
                note = "Invite cancelled.";
        } else if (action == "remove") {
            error = accounts_->remove (name);
            if (error.empty ()) {
                sessions_->close_user (WebAccounts::normal (name));
                note = "Account removed.";
                // Removing yourself signs you out.
                if (!sessions_->find (s->token)) return Response::redirect ("/login");
            }
        } else if (action == "role") {
            error = accounts_->set_role (name, role, alloc);
            if (error.empty ()) note = "Account changed.";
        } else if (action == "token") {
            std::string token;
            error = accounts_->new_token (name, token);
            if (error.empty ()) {
                note = "A new Multinet token for " + WebAccounts::normal (name)
                     + ", shown only now: " + token + ".  The old one no longer works.";
                s->connect_line = connect_line (req, token);
            }
        } else if (action == "reset") {
            error = accounts_->set_password (name, req.form ("password"));
            if (error.empty ()) {
                // Whoever was signed in with the old password is not any more,
                // unless it is the one doing it.
                if (WebAccounts::normal (name) != s->user)
                    sessions_->close_user (WebAccounts::normal (name));
                note = "Password set.";
            }
        } else {
            error = "unknown change";
        }
    } else if (!admin) {
        error = "only a system account can change that";
    } else if (here == "/config" && action == "restart") {
        error = live_->restart ();
        if (error.empty ()) {
            std::string b = "<div class=\"narrow\"><h1>Restarting</h1>"
                "<div class=\"card pad\"><p>decnetd is restarting.  This page will not "
                "answer for a few seconds; then <a href=\"/config\">sign in again</a>."
                "</p></div></div>";
            Response r;
            r.body = page (node_->name () + " \xc2\xb7 Restarting",
                           site_head (node_, "config"), b);
            return r;
        }
    } else if (here == "/config/circuits") {
        if (action == "add" || action == "paste") {
            std::string line;
            if (action == "paste") {
                line = pasted_line (req.form ("line"));
                if (line.empty ()) error = "paste a circuit line";
            } else if (!req.form ("kind").empty ()) {
                std::set<unsigned> web { https_port_ };
                if (want_http_) web.insert (port_);
                line = connection_line (req, web, error);
                // The first free name of its kind.
                const std::string base = line.rfind ("Ethernet", 0) == 0 ? "ETH-" : "MUL-";
                unsigned i = 0;
                while (!live_->describe (base + std::to_string (i)).empty ()
                       || (node_->datalink ()
                           && node_->datalink ()->circuit (base + std::to_string (i)))) ++i;
                if (!line.empty ()) line = base + std::to_string (i) + " " + line;
            } else {
                line = req.form ("name") + " " + req.form ("type") + " "
                     + req.form ("device");
                if (!req.form ("cost").empty ()) line += " --cost " + req.form ("cost");
                if (!req.form ("t3").empty ())   line += " --t3 " + req.form ("t3");
                if (!req.form ("options").empty ()) line += " " + req.form ("options");
            }
            for (char c : line)
                if (c == '\n' || c == '\r' || c == '#') {
                    error = "a circuit line may not contain # or a line break";
                    break;
                }
            if (error.empty ()) error = live_->add_circuit (line);
            if (error.empty ())
                note = live_->pending ().empty () ? "Circuit added."
                     : "Circuit added.  Restart decnetd to finish: the button is under Settings, General.";
        } else if (action == "remove") {
            error = live_->remove_circuit (req.form ("name"));
            if (error.empty ()) note = "Circuit " + req.form ("name") + " removed.";
        }
    } else if (here == "/config/shares") {
        if (action == "add") {
            const ObjectConfig *obj = nullptr;
            for (const ObjectConfig &o : node_->config ().objects ())
                if (is_fal (o) && (o.name == req.form ("object")
                                   || std::to_string (o.number) == req.form ("object")))
                    obj = &o;
            if (!obj) {
                error = "no such share";
            } else {
                FalSetup f = fal_setup (*obj);
                error = live_->add_share_user (req.form ("name"), req.form ("password"),
                                               req.form ("directory"),
                                               req.form ("access") == "rw", f.users, f.root);
                if (error.empty ()) note = "User added; it applies at the next connection.";
            }
        } else if (action == "remove") {
            error = live_->remove_share_user (req.form ("name"));
            if (error.empty ()) note = "User " + req.form ("name") + " removed.";
        }
#ifdef DN_WITH_MOPAUTO
    } else if (here == "/config/mop") {
        mop::AutoConfig *ac = node_->mop () ? node_->mop ()->autoconfig () : nullptr;
        if (!ac) {
            error = "MOP is not running on this node";
        } else if (action == "toggle") {
            const bool on = !ac->settings ().enabled;
            if ((error = ac->set_enabled (on)).empty ())
                note = on ? "AUTOCONFIG is on." : "AUTOCONFIG is off.";
        } else if (action == "settings") {
            mop::AutoConfigSettings st = ac->settings ();
            error = mop::AutoConfig::parse_range (req.form ("range"), st.first, st.last);
            if (error.empty ()) {
                if (req.form ("lease_kind") == "never") {
                    st.lease = 0;
                } else {
                    long long amount = 0;
                    try { amount = std::stoll (req.form ("amount")); } catch (...) {}
                    const std::string unit = req.form ("unit");
                    const long long per = unit == "minutes" ? 60 : unit == "hours" ? 3600
                                        : unit == "days" ? 86400 : 0;
                    if (amount < 1 || amount > 100000 || !per)
                        error = "give the lease as a number of minutes, hours or days";
                    else
                        st.lease = amount * per;
                }
            }
            if (error.empty () && (error = ac->set_settings (st)).empty ())
                note = "AUTOCONFIG settings saved.";
        } else if (action == "release") {
            try {
                if ((error = ac->release (Macaddr::parse (req.form ("mac")))).empty ())
                    note = "Lease released.";
            } catch (const std::exception &e) {
                error = e.what ();
            }
        } else {
            error = "unknown change";
        }
#endif  // DN_WITH_MOPAUTO
#ifdef DN_WITH_DECDHCP
    } else if (here == "/config/dhcp" && dhcp_) {
        if (action == "create") {
            Nodeid first, last;
            try {
                first = Nodeid::parse (req.form ("first"));
                last = Nodeid::parse (req.form ("last"));
            } catch (const std::exception &e) {
                error = std::string ("the pool: ") + e.what ();
            }
            std::string token;
            if (error.empty ())
                token = dhcp_->tokens ().create (req.form ("owner"), first, last,
                                                 dhcp_->allowed (), error);
            if (error.empty ()) {
                // Straight to the new pool, with its token and the steps.
                s->note = "Token made for " + req.form ("owner") + ".";
                s->error.clear ();
                return Response::redirect (here + "?pool=" + token.substr (0, token.find ('-'))
                                          + "#pool");
            }
        } else if (action == "revoke") {
            unsigned id = 0;
            try { id = static_cast<unsigned> (std::stoul (req.form ("id"))); } catch (...) {}
            error = dhcp_->tokens ().revoke (id);
            if (error.empty ()) note = "Token revoked.";
        }
#endif  // DN_WITH_DECDHCP
    } else {
        error = "unknown change";
    }

    s->note = note;
    s->error = error;
    return Response::redirect (here);
}

}   // namespace decnet::http
