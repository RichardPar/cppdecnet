// src/http/webconfig.cc -- the web configuration pages.
//
// /login, /logout, and everything under /config.  Served only over HTTPS;
// a plain HTTP request is sent there.  Every page needs a signed-in
// account, except the login page and, while there is no account at all,
// the page that makes the first admin, which only a browser on the home
// network gets.
//
// Forms are plain HTML posts, no scripts.  Each carries the session's form
// token, and a post whose Origin is another site is refused, so a page
// elsewhere cannot make a signed-in browser change things.  A viewer may
// look; only an admin may change anything other than their own password.

#include "decnet/http/server.h"

#include "decnet/common/logging.h"
#include "decnet/config.h"
#include "decnet/dap/fal_users.h"
#include "decnet/datalink/datalink.h"
#include "decnet/http/auth.h"
#include "decnet/http/tls.h"
#include "decnet/liveconfig.h"
#include "decnet/dhcp.h"
#include "decnet/node.h"
#include "decnet/routing/lan.h"
#include "decnet/routing/ptp.h"
#include "decnet/routing/routing.h"

#include "pages.h"

#include <algorithm>
#include <filesystem>
#include <set>

namespace decnet::http {

using namespace detail;

namespace {

constexpr const char *cookie_name = "dnsession";

struct Section {
    const char *slug;
    const char *title;
    bool        admin_only;
};

constexpr Section sections[] = {
    { "",         "Overview",  false },
    { "nodes",    "Nodes",     false },
    { "circuits", "Circuits",  false },
    { "shares",   "Shares",    false },
    { "dhcp",     "DECDHCP",   false },
    { "accounts", "Accounts",  true  },
    { "password", "Password",  false },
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

Response Server::config (const Request &req)
{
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
                       + std::to_string (https_port_) + req.path;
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
            r.body = message_page ("Configuration", "there is no admin account "
                "yet; the first one can be made only from a browser on this "
                "node's home network", head);
            return r;
        }
        if (!post) return setup_page (req);
        std::string name = req.form ("name"), pw = req.form ("password");
        if (pw != req.form ("password2"))
            return setup_page (req, "the two passwords are not the same");
        if (std::string why = accounts_->add (name, pw, Role::admin); !why.empty ())
            return setup_page (req, why);
        DN_WARN ("web configuration: first admin account {} made from {}",
                 name, req.peer);
        const Session &s = sessions_->open (*accounts_->find (name));
        Response r = Response::redirect ("/config");
        r.headers.push_back ({ "Set-Cookie", session_cookie (s.token) });
        return r;
    }

    Session *s = sessions_->find (req.cookie (cookie_name));
    // An account that has gone, or changed role, takes its session with it.
    if (s) {
        const WebAccount *a = accounts_->find (s->user);
        if (!a) { sessions_->close (s->token); s = nullptr; }
        else s->role = a->role;
    }

    if (req.path == "/login") {
        if (s) return Response::redirect ("/config");
        if (!post) return login_page (req);
        // By address: a browser uses a new port for every connection.
        std::string addr = req.peer;
        if (auto c = addr.rfind (':'); c != std::string::npos) addr.erase (c);
        if (!throttle_->allowed (addr)) {
            Response r = login_page (req, "too many failed logins; try again "
                                          "in a few minutes");
            r.status = 429;
            return r;
        }
        auto who = accounts_->check (req.form ("name"), req.form ("password"));
        if (!who) {
            throttle_->failed (addr);
            DN_INFO ("web configuration: failed login for \"{}\" from {}",
                     req.form ("name"), req.peer);
            return login_page (req, "that name and password are not right");
        }
        throttle_->succeeded (addr);
        DN_INFO ("web configuration: {} signed in from {}", who->name, req.peer);
        const Session &ns = sessions_->open (*who);
        Response r = Response::redirect ("/config");
        r.headers.push_back ({ "Set-Cookie", session_cookie (ns.token) });
        return r;
    }

    if (!s) return Response::redirect ("/login");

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
        Response r = Response::redirect ("/");
        r.headers.push_back ({ "Set-Cookie", session_cookie ({}, true) });
        return r;
    }
    if (req.path == "/config/setup") return Response::redirect ("/config");

    if (post) return config_post (req, s);

    std::string note = std::move (s->note), error = std::move (s->error);
    s->note.clear ();
    s->error.clear ();
    return config_page (req, s, note, error);
}

// ---------------------------------------------------- login and setup

Response Server::login_page (const Request &req, const std::string &error)
{
    std::string b = "<div class=\"narrow\"><h1>Sign in</h1>\n" + notice ({}, error)
        + "<div class=\"card pad\"><form method=\"post\" action=\"/login\" "
          "class=\"stack\">"
        + input ("name", "Account", "text", req.form ("name"),
                 "autocomplete=\"username\" autofocus required")
        + input ("password", "Password", "password", {},
                 "autocomplete=\"current-password\" required")
        + "<button class=\"btn\">Sign in</button></form></div>"
          "<p class=\"none small\">The monitoring pages need no account.</p></div>\n";
    Response r;
    r.body = page (node_->name () + " \xc2\xb7 Sign in", site_head (node_, "config"), b);
    return r;
}

Response Server::setup_page (const Request &req, const std::string &error)
{
    std::string b = "<div class=\"narrow\"><h1>First admin account</h1>\n"
        + notice ({}, error)
        + "<div class=\"card pad\"><p>There is no account for the configuration "
          "pages yet.  Make the first admin account now; it can then add "
          "others.  This page is offered only while there is no account, and "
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
    r.body = page (node_->name () + " \xc2\xb7 Setup", site_head (node_, "config"), b);
    return r;
}

// ---------------------------------------------------------------- pages

Response Server::config_page (const Request &req, Session *s,
                              const std::string &note, const std::string &error)
{
    std::string slug = req.path == "/config" ? "" : req.path.substr (8);
    const Section *sec = nullptr;
    for (const Section &x : sections) if (slug == x.slug) sec = &x;
    const std::string head = site_head (node_, "config");
    if (!sec) {
        Response r;
        r.status = 404;
        r.body = message_page ("Not found", "no such configuration page", head);
        return r;
    }
    const bool admin = s->role == Role::admin;
    const std::string here = req.path;
    if (sec->admin_only && !admin) {
        s->error = "only an admin account can see that";
        return Response::redirect ("/config");
    }

    // The toolbar: the title, who is signed in, and the sections.
    std::string b = "<div class=\"toolbar\"><h1>Configuration</h1>"
        "<div class=\"who\">" + escape (s->user) + " <span class=\"badge "
        + (admin ? "warn" : "") + "\">" + role_name (s->role) + "</span>"
        + form_open ("/logout", "logout", s, "inline")
        + "<button class=\"btn ghost\">Sign out</button></form></div></div>\n"
          "<div class=\"seg sub\">";
    for (const Section &x : sections) {
        if (x.admin_only && !admin) continue;
        if (std::string (x.slug) == "dhcp" && !dhcp_) continue;
        b += "<a href=\"/config";
        if (*x.slug) { b += "/"; b += x.slug; }
        b += "\"";
        if (&x == sec) b += " class=\"on\"";
        b += ">";
        b += x.title;
        b += "</a>";
    }
    b += "</div>\n" + notice (note, error);
    if (!admin && sec->slug != std::string ("password"))
        b += "<p class=\"none\">You can look; changes need an admin account.</p>\n";

    const std::string section = sec->slug;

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
           + "</td></tr><tr><th>Accounts</th><td>" + std::to_string (accounts_->all ().size ())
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
                 "HECnet included.</p></div>";
        b += "</section>\n</div>\n";
    } else if (section == "nodes") {
        // --------------------------------------------------------- nodes
        if (admin)
            b += "<section class=\"card pad\"><h2 class=\"entity\">Set a name</h2>"
               + form_open (here, "set", s)
               + input ("address", "Address", "text", {}, "placeholder=\"29.151\" required")
               + input ("name", "Name", "text", {}, "placeholder=\"PNW\" maxlength=\"6\" required")
               + "<button class=\"btn\">Set</button></form>"
                 "<p class=\"none small\">A name set here wins over the configuration "
                 "file and the HECnet list, and moves from any node that had it.</p>"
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
                if (admin)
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
        for (const auto &[n, line] : live_->circuits ())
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
            bool running = node_->datalink () && node_->datalink ()->circuit (n);
            bool removed = live_->removed_circuits ().count (n) > 0;
            b += "<tr><td>" + escape (n) + "</td><td class=\"dir\">"
               + (how.empty () ? std::string ("<span class=\"none\">a Multinet server's "
                                              "connection</span>")
                               : escape (how))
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
        if (admin)
            b += "<section class=\"card wide pad\"><h2 class=\"entity\">Add a circuit</h2>"
               + form_open (here, "add", s)
               + input ("name", "Name", "text", {}, "placeholder=\"MUL-5\" required")
               + "<label><span>Type</span><select name=\"type\"><option>Multinet</option>"
                 "<option>Ethernet</option><option>DDCMP</option></select></label>"
               + input ("device", "Device", "text", {},
                        "placeholder=\"host:port:connect\" required")
               + input ("cost", "Cost", "number", {}, "min=\"1\" max=\"25\" placeholder=\"4\"")
               + input ("t3", "Hello timer", "number", {}, "min=\"1\" placeholder=\"60\"")
               + input ("options", "Other options", "text", {}, "placeholder=\"--mop\"")
               + "<button class=\"btn\">Add</button></form>"
                 "<p class=\"none small\">Circuits start at once, and removing one "
                 "stops it at once: Multinet (<code>host:port:connect</code>, "
                 "<code>:listen</code>, <code>:server</code>, UDP), Ethernet "
                 "(<code>udp:</code>, <code>tap:</code>, <code>pcap:</code>, with "
                 "<code>--mop</code> if wanted) and DDCMP.  Removing a server line "
                 "closes its connections too.</p></section>\n";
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
    } else if (section == "dhcp") {
        // ------------------------------------------------------- DECDHCP
        if (!dhcp_) {
            b += "<div class=\"card\"><p class=\"none pad\">DECDHCP is not set up: it "
                 "needs a <code>dhcp --pool FIRST-LAST</code> line.</p></div>\n";
        } else {
            const Config &cfg = node_->config ();
            std::string pools;
            for (const auto &p : cfg.dhcp_pools ())
                pools += (pools.empty () ? "" : ", ") + p.first.str () + " to " + p.last.str ();
            std::string free;
            for (Nodeid a : dhcp_->free_addresses ())
                free += (free.empty () ? "" : ", ") + a.str ();
            b += "<div class=\"grid\">\n<section class=\"card\"><div class=\"card-head\">"
                 "<h2 class=\"entity\"><span class=\"kind\">Addresses</span>Range</h2>"
               + badge (free.empty () ? "Used up" : "On") + "</div><table>"
                 "<tr><th>Range</th><td>" + escape (pools) + "</td></tr>"
                 "<tr><th>Free now</th><td>"
               + (free.empty () ? std::string ("<span class=\"none\">none</span>") : escape (free))
               + "</td></tr><tr><th>Asked from</th><td>area "
               + std::to_string (cfg.dhcp_bootstrap_area ()) + "</td></tr></table></section>\n"
                 "</div>\n";

            // A token just made: shown this once, with what the person it is
            // for puts on the new node, filled in.
            if (!s->new_token.empty ()) {
                const std::string tok = std::move (s->new_token);
                const std::string owner = std::move (s->new_token_owner);
                s->new_token.clear ();
                s->new_token_owner.clear ();
                const std::string me = node_->name ();
                const std::string addr = node_->nicenode ().id.str ();
                // This node's Multinet server port, for a new node to dial.
                std::string port;
                for (const auto &c : cfg.circuits ()) {
                    const std::string &d = c.device;
                    if (c.type != "Multinet" || d.size () < 7
                        || d.compare (d.size () - 7, 7, ":server") != 0)
                        continue;
                    const std::string rest = d.substr (0, d.size () - 7);
                    port = rest.substr (rest.rfind (':') + 1);
                    break;
                }
                const std::string area = std::to_string (cfg.dhcp_bootstrap_area ());
                b += "<section class=\"card wide pad\"><h2 class=\"entity\">"
                     "<span class=\"kind\">New token</span>" + escape (owner) + "'s pool</h2>"
                     "<p>Copy it now: it is not shown again.</p>"
                     "<pre class=\"code\">" + escape (tok) + "</pre>"
                     "<p class=\"small\">Send them this, with NAME the new node's name.</p>"
                     "<h3>cppdecnet</h3><pre class=\"code\">routing dhcp --type endnode\n"
                     "node " + escape (addr + " " + me) + "\n"
                     "dhcp --server " + escape (addr) + " --name NAME --token "
                   + escape (tok) + "\n"
                   + (port.empty ()
                        ? std::string ("circuit eth-0 Ethernet INTERFACE")
                        : "circuit mul-0 Multinet " + escape (host_of (req)) + ":"
                          + escape (port) + ":connect")
                   + "</pre>"
                     "<h3>VMS, on the same Ethernet</h3><pre class=\"code\">"
                     "$ MCR NCP DEFINE EXECUTOR ADDRESS " + area + ".NNN   ! then reboot\n"
                     "$ MCR NCP DEFINE NODE " + escape (addr) + " NAME " + escape (me) + "\n"
                     "$ MCR NCP SET NODE " + escape (addr) + " NAME " + escape (me) + "\n"
                     "$ COPY " + escape (me) + "::\"DECDHCP.COM\" SYS$MANAGER:\n"
                     "$ @SYS$MANAGER:DECDHCP " + escape (me) + " NAME " + escape (tok)
                   + "   ! then reboot</pre>"
                     "<h3>RSX, on the same Ethernet</h3><pre class=\"code\">"
                     "&gt;! CFE: DEFINE EXECUTOR ADDRESS and HOST " + area + ".NNN, then reboot\n"
                     "&gt;NCP SET NODE " + escape (addr) + " NAME " + escape (me) + "\n"
                     "&gt;NFT DHCPRQ.TSK/CO=" + escape (me) + "::DHCPRQ.TSK\n"
                     "&gt;INS DHCPRQ/TASK=...DHC\n"
                     "&gt;DHCPRQ " + escape (me) + " NAME " + escape (tok)
                   + "   ! then CFE again, and reboot</pre>"
                     "<p class=\"none small\">VMS and RSX start on any address in area "
                   + area + "; cppdecnet picks one itself.  Both find their hardware "
                     "address with NCP.  DECDHCP.COM and DHCPRQ.TSK come from this "
                     "node's file share, if it has them (a node on a bootstrap "
                     "address may use FAL), or from cppdecnet's VMS and RSX "
                     "folders.</p></section>\n";
            }

            b += "<section class=\"card wide\"><div class=\"card-head\"><h2 class=\"entity\">"
                 "<span class=\"kind\">DECDHCP</span>Tokens</h2></div>";
            if (dhcp_->tokens ().all ().empty ()) {
                b += "<p class=\"none pad\">none yet</p>";
            } else {
                b += "<table class=\"list\"><thead><tr><th>Token</th><th>Name</th>"
                     "<th>Pool</th><th>Made</th><th>Gave</th><th></th></tr></thead><tbody>";
                for (const auto &t : dhcp_->tokens ().all ()) {
                    std::string gave;
                    for (const auto &g : t.given)
                        gave += (gave.empty () ? "" : "<br>")
                              + escape (g.address.str () + " " + g.node)
                              + (g.hwaddr.empty () ? std::string ()
                                 : " <span class=\"none\">" + escape (g.hwaddr) + "</span>");
                    std::size_t left = dhcp_->free_addresses (t).size ();
                    b += "<tr><td>" + std::to_string (t.id) + "</td><td>" + escape (t.owner)
                       + "</td><td>" + escape (t.first.str () + " to " + t.last.str ())
                       + " <span class=\"none\">" + std::to_string (left) + " free</span>"
                       + "</td><td>" + escape (t.created) + "</td><td class=\"dir\">"
                       + (gave.empty () ? std::string ("<span class=\"none\">not used yet</span>")
                                        : gave)
                       + "</td><td>";
                    if (admin)
                        b += form_open (here, "revoke", s, "inline")
                           + "<input type=\"hidden\" name=\"id\" value=\""
                           + std::to_string (t.id) + "\"><button class=\"btn small danger\">"
                             "Revoke</button></form>";
                    b += "</td></tr>";
                }
                b += "</tbody></table>";
            }
            if (admin)
                b += "<div class=\"pad\"><h2 class=\"entity\">Make a token</h2>"
                   + form_open (here, "create", s)
                   + input ("owner", "Name", "text", {}, "maxlength=\"40\" "
                            "placeholder=\"whose pool it is: Fred, Paul...\" required")
                   + input ("first", "Pool from", "text", {}, "placeholder=\"29.152\" required")
                   + input ("last", "Pool to", "text", {}, "placeholder=\"29.154\" required")
                   + "<button class=\"btn\">Make</button></form>"
                     "<p class=\"none small\">Each token is for one person, named here, "
                     "and has a pool of its own, inside the "
                     "range above, not overlapping another token's.  It gives one address "
                     "per node name from it.  The token is shown once, above, when it is "
                     "made, with the lines to send whoever sets the node up.  Revoking it does not take addresses back; remove the nodes' "
                     "names for that.</p></div>";
            b += "</section>\n";
        }
    } else if (section == "accounts") {
        // ------------------------------------------------------ accounts
        b += "<section class=\"card wide\"><div class=\"card-head\"><h2 class=\"entity\">"
             "<span class=\"kind\">Web</span>Accounts</h2></div>"
             "<table class=\"list\"><thead><tr><th>Account</th><th>Role</th>"
             "<th>Change role</th><th>New password</th><th></th></tr></thead><tbody>";
        for (const WebAccount &a : accounts_->all ()) {
            Role flip = a.role == Role::admin ? Role::viewer : Role::admin;
            b += "<tr><td>" + escape (a.name) + (a.name == s->user ? " <span class=\"none\">(you)</span>" : "")
               + "</td><td>" + badge (role_name (a.role)) + "</td><td>"
               + form_open (here, "role", s, "inline")
               + "<input type=\"hidden\" name=\"name\" value=\"" + escape (a.name) + "\">"
                 "<input type=\"hidden\" name=\"role\" value=\"" + role_name (flip) + "\">"
                 "<button class=\"btn small ghost\">Make " + role_name (flip) + "</button></form>"
                 "</td><td>"
               + form_open (here, "reset", s, "inline")
               + "<input type=\"hidden\" name=\"name\" value=\"" + escape (a.name) + "\">"
                 "<input type=\"password\" name=\"password\" placeholder=\"new password\" "
                 "autocomplete=\"new-password\" required>"
                 "<button class=\"btn small ghost\">Set</button></form></td><td>"
               + form_open (here, "remove", s, "inline")
               + "<input type=\"hidden\" name=\"name\" value=\"" + escape (a.name)
               + "\"><button class=\"btn small danger\">Remove</button></form></td></tr>";
        }
        b += "</tbody></table></section>\n"
             "<section class=\"card wide pad\"><h2 class=\"entity\">Add an account</h2>"
           + form_open (here, "add", s)
           + input ("name", "Account", "text", {}, "maxlength=\"16\" required")
           + input ("password", "Password", "password", {},
                    "autocomplete=\"new-password\" required")
           + "<label><span>Role</span><select name=\"role\"><option value=\"viewer\">"
             "viewer</option><option value=\"admin\">admin</option></select></label>"
             "<button class=\"btn\">Add</button></form>"
             "<p class=\"none small\">An admin may change the configuration and the "
             "accounts; a viewer may look.</p></section>\n";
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
           + "<button class=\"btn\">Change</button></form></section></div>\n";
    }

    Response r;
    r.body = page (node_->name () + " \xc2\xb7 Configuration", head, b);
    return r;
}

// ---------------------------------------------------------------- posts

Response Server::config_post (const Request &req, Session *s)
{
    const std::string here = req.path;
    const std::string action = req.form ("action");
    const bool admin = s->role == Role::admin;
    std::string error, note;

    if (here == "/config/password" && action == "password") {
        if (!accounts_->check (s->user, req.form ("current")))
            error = "the current password is not right";
        else if (req.form ("password") != req.form ("password2"))
            error = "the two new passwords are not the same";
        else if ((error = accounts_->set_password (s->user, req.form ("password"))).empty ())
            note = "Your password is changed.";
    } else if (!admin) {
        error = "only an admin account can change that";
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
    } else if (here == "/config/nodes") {
        if (action == "set") {
            error = live_->set_node_name (req.form ("address"), req.form ("name"));
            if (error.empty ()) note = "Node " + req.form ("address") + " is now named.";
        } else if (action == "remove") {
            error = live_->remove_node_name (req.form ("address"));
            if (error.empty ()) note = "The name of " + req.form ("address") + " is removed.";
        }
    } else if (here == "/config/circuits") {
        if (action == "add") {
            std::string line = req.form ("name") + " " + req.form ("type") + " "
                             + req.form ("device");
            if (!req.form ("cost").empty ()) line += " --cost " + req.form ("cost");
            if (!req.form ("t3").empty ())   line += " --t3 " + req.form ("t3");
            if (!req.form ("options").empty ()) line += " " + req.form ("options");
            for (char c : line)
                if (c == '\n' || c == '\r' || c == '#') {
                    error = "a circuit line may not contain # or a line break";
                    break;
                }
            if (error.empty ()) error = live_->add_circuit (line);
            if (error.empty ()) note = "Circuit added.";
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
                note = "Token made for " + req.form ("owner") + ".";
                s->new_token = token;
                s->new_token_owner = req.form ("owner");
            }
        } else if (action == "revoke") {
            unsigned id = 0;
            try { id = static_cast<unsigned> (std::stoul (req.form ("id"))); } catch (...) {}
            error = dhcp_->tokens ().revoke (id);
            if (error.empty ()) note = "Token revoked.";
        }
    } else if (here == "/config/accounts") {
        std::string name = req.form ("name");
        if (action == "add") {
            error = accounts_->add (name, req.form ("password"),
                                    req.form ("role") == "admin" ? Role::admin : Role::viewer);
            if (error.empty ()) note = "Account added.";
        } else if (action == "remove") {
            error = accounts_->remove (name);
            if (error.empty ()) {
                sessions_->close_user (WebAccounts::normal (name));
                note = "Account removed.";
                // Removing yourself signs you out.
                if (!sessions_->find (s->token)) return Response::redirect ("/login");
            }
        } else if (action == "role") {
            error = accounts_->set_role (name, req.form ("role") == "admin"
                                               ? Role::admin : Role::viewer);
            if (error.empty ()) note = "Role changed.";
        } else if (action == "reset") {
            error = accounts_->set_password (name, req.form ("password"));
            if (error.empty ()) {
                // Whoever was signed in with the old password is not any more,
                // unless it is the admin doing it.
                if (WebAccounts::normal (name) != s->user)
                    sessions_->close_user (WebAccounts::normal (name));
                note = "Password set.";
            }
        }
    } else {
        error = "unknown change";
    }

    s->note = note;
    s->error = error;
    return Response::redirect (here);
}

}   // namespace decnet::http
