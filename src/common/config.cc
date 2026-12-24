#include "decnet/config.h"

#include "decnet/common/logging.h"
#include "decnet/common/tls.h"

#include <algorithm>
#include <random>
#include <cctype>
#include <charconv>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <stdexcept>

namespace decnet {

std::string default_api_socket ()
{
#ifdef _WIN32
    std::error_code ec;
    auto dir = std::filesystem::temp_directory_path (ec);
    if (!ec) return (dir / "decnetapi.sock").generic_string ();
#endif
    return "/tmp/decnetapi.sock";
}

namespace {

#ifndef DN_WITH_MOPAUTO
constexpr const char *no_mopauto =
    "MOP AUTOCONFIG is not built into this decnetd: rebuild with make "
    "MOPAUTO=yes (CMake: -DCPPDECNET_MOPAUTO=ON) to use routing mop";
#endif

#ifndef DN_WITH_DECDHCP
// DECDHCP is built in only when asked for.
constexpr const char *no_decdhcp =
    "DECDHCP is not built into this decnetd: rebuild with make DECDHCP=yes "
    "(CMake: -DCPPDECNET_DECDHCP=ON) to use a dhcp line or routing dhcp";
#endif

unsigned to_uint (const std::string &s, const char *what)
{
    unsigned v = 0;
    auto [ptr, ec] = std::from_chars (s.data (), s.data () + s.size (), v);
    if (ec != std::errc () || ptr != s.data () + s.size ())
        throw std::runtime_error (std::string ("bad ") + what + ": " + s);
    return v;
}

// First option value, or a default.
const std::string &opt (const ConfigLine &l, const std::string &name,
                        const std::string &dflt)
{
    auto it = l.options.find (name);
    if (it == l.options.end () || it->second.empty ()) return dflt;
    return it->second.front ();
}

bool has (const ConfigLine &l, const std::string &name)
{
    return l.options.count (name) != 0;
}

NodeType node_type (const std::string &s)
{
    if (s == "l2router")       return NodeType::l2router;
    if (s == "l1router")       return NodeType::l1router;
    if (s == "endnode")        return NodeType::endnode;
    if (s == "phase3router")   return NodeType::phase3router;
    if (s == "phase3endnode")  return NodeType::phase3endnode;
    if (s == "phase2")         return NodeType::phase2;
    throw std::runtime_error ("unknown node type: " + s);
}

}   // namespace

// ------------------------------------------------------------- tokenizing

std::vector<std::string> split_config_line (const std::string &line)
{
    std::vector<std::string> words;
    std::string cur;
    bool in_word = false;
    char quote = 0;

    for (std::size_t i = 0; i < line.size (); ++i) {
        char c = line[i];
        if (quote) {
            if (c == quote) quote = 0;
            else            cur += c;
            continue;
        }
        if (c == '"' || c == '\'') { quote = c; in_word = true; continue; }
        // A '#' outside quotes starts a comment, as in PyDECnet's files.
        if (c == '#') break;
        // '\r' too: a file saved with CR LF line ends (Notepad's) would
        // otherwise leave one on the last word of every line.
        if (c == ' ' || c == '\t' || c == '\r') {
            if (in_word) { words.push_back (cur); cur.clear (); in_word = false; }
            continue;
        }
        cur += c;
        in_word = true;
    }
    if (quote) throw std::runtime_error ("unterminated quote");
    if (in_word) words.push_back (cur);
    return words;
}

ConfigLine parse_config_line (const std::vector<std::string> &words,
                              const std::string &source)
{
    ConfigLine line;
    line.source = source;
    if (words.empty ()) return line;
    line.command = words[0];

    for (std::size_t i = 1; i < words.size (); ++i) {
        const std::string &w = words[i];
        if (w.size () > 2 && w[0] == '-' && w[1] == '-') {
            std::string name = w.substr (2);
            std::string value;
            // Both "--opt value" and "--opt=value" spellings, as argparse
            // accepts both.
            if (auto eq = name.find ('='); eq != std::string::npos) {
                value = name.substr (eq + 1);
                name = name.substr (0, eq);
                line.options[name].push_back (value);
                continue;
            }
            // A following word that is not itself an option is the value;
            // otherwise this is a flag.
            if (i + 1 < words.size ()
                && !(words[i + 1].size () > 2 && words[i + 1][0] == '-'
                     && words[i + 1][1] == '-')) {
                line.options[name].push_back (words[++i]);
            } else {
                line.options[name];          // present, no value: a flag
            }
        } else {
            line.positional.push_back (w);
        }
    }
    return line;
}

// ---------------------------------------------------------------- Config

Config Config::from_string (const std::string &text, const std::string &source)
{
    Config cfg;
    if (auto slash = source.rfind ('/'); slash != std::string::npos)
        cfg.base_dir_ = source.substr (0, slash + 1);
    std::istringstream in (text);
    std::string raw;
    unsigned lineno = 0;

    while (std::getline (in, raw)) {
        ++lineno;
        std::string where = source + ":" + std::to_string (lineno);
        std::vector<std::string> words;
        try {
            words = split_config_line (raw);
        } catch (const std::exception &e) {
            throw std::runtime_error (where + ": " + e.what ());
        }
        if (words.empty ()) continue;
        try {
            cfg.apply (parse_config_line (words, where));
        } catch (const std::exception &e) {
            throw std::runtime_error (where + ": " + e.what ());
        }
    }
    cfg.finish_tls_servers ();
    return cfg;
}

void Config::include_prefixed (const std::string &path,
                               const std::string &prefix)
{
    std::ifstream f (path);
    if (!f) throw std::runtime_error ("cannot open included file: " + path);
    std::string raw;
    unsigned lineno = 0;
    while (std::getline (f, raw)) {
        ++lineno;
        std::string where = path + ":" + std::to_string (lineno);
        std::vector<std::string> words;
        try {
            words = split_config_line (raw);
        } catch (const std::exception &e) {
            throw std::runtime_error (where + ": " + e.what ());
        }
        if (words.empty ()) continue;
        // The file holds the arguments of a component line, so the
        // component name goes in front of each of them.
        words.insert (words.begin (), prefix);
        try {
            apply (parse_config_line (words, where));
        } catch (const std::exception &e) {
            throw std::runtime_error (where + ": " + e.what ());
        }
    }
}

Config Config::from_file (const std::string &path)
{
    std::ifstream f (path);
    if (!f) throw std::runtime_error ("cannot open config file: " + path);
    std::ostringstream buf;
    buf << f.rdbuf ();
    Config cfg = from_string (buf.str (), path);
    // No address of its own: what the setup wizard chose, if it has.
    if (cfg.needs_setup ()) cfg.load_setup (cfg.setup_path ());
    if (cfg.dhcp_client ()) cfg.finish_dhcp_client ();
    if (cfg.mop_client ()) cfg.finish_mop_client ();
    {
        std::error_code ec;
        auto abs = std::filesystem::absolute (path, ec);
        cfg.main_path_ = ec ? path : abs.string ();
    }
    // What the web configuration has changed goes over the top.
    if (cfg.web_config ()) {
        cfg.load_overlay (cfg.overlay_path ());
        cfg.finish_web ();
    }
    return cfg;
}

void Config::finish_tls_servers ()
{
    // A TLS server line checks callers' tokens against the web accounts,
    // and takes them on the HTTPS port, where the web server hands them
    // over: its own port is left out or is the same.
    for (CircuitConfig &c : circuits_) {
        const std::string suffix = ":server";
        if (!c.tls || c.device.size () < suffix.size ()
            || c.device.compare (c.device.size () - suffix.size (), suffix.size (), suffix) != 0)
            continue;
        if (!web_config ())
            throw std::runtime_error (c.raw.source + ": a Multinet --tls "
                                      "server line checks callers' tokens "
                                      "against the web accounts, so it needs "
                                      "an http line with HTTPS");
        // [host][:port]:server
        std::string base = c.device.substr (0, c.device.size () - suffix.size ());
        std::string host = base, port;
        std::size_t colon = base.rfind (':');
        std::size_t bracket = base.rfind (']');
        if (colon != std::string::npos
            && (bracket == std::string::npos || colon > bracket)) {
            host = base.substr (0, colon);
            port = base.substr (colon + 1);
        }
        const std::string https = std::to_string (https_port ());
        if (!port.empty () && port != https)
            throw std::runtime_error (c.raw.source + ": a Multinet --tls "
                                      "server line is on the HTTPS port, "
                                      + https + ": give :" + https
                                      + ":server or leave the port out");
        c.device = host + ":" + https + suffix;
    }
}

void Config::load_overlay (const std::string &path)
{
    std::ifstream f (path);
    if (!f) return;                     // nothing changed yet
    std::string raw;
    unsigned lineno = 0;
    in_overlay_ = true;
    try {
        while (std::getline (f, raw)) {
            ++lineno;
            std::string where = path + ":" + std::to_string (lineno);
            std::vector<std::string> words;
            try {
                words = split_config_line (raw);
                if (words.empty ()) continue;
                // Only what the web configuration writes belongs here.
                const std::string &cmd = words[0];
                if (cmd != "node" && cmd != "circuit" && cmd != "remove")
                    throw std::runtime_error ("\"" + cmd + "\" is not "
                                              "allowed in the overlay");
                apply (parse_config_line (words, where));
            } catch (const std::exception &e) {
                throw std::runtime_error (where + ": " + e.what ());
            }
        }
    } catch (...) {
        in_overlay_ = false;
        throw;
    }
    in_overlay_ = false;
    finish_tls_servers ();
}

void Config::load_setup (const std::string &path)
{
    std::ifstream f (path);
    if (!f) return;                     // not set up yet
    std::string raw;
    unsigned lineno = 0;
    while (std::getline (f, raw)) {
        ++lineno;
        std::string where = path + ":" + std::to_string (lineno);
        try {
            std::vector<std::string> words = split_config_line (raw);
            if (words.empty ()) continue;
            const std::string &cmd = words[0];
            if (cmd != "routing" && cmd != "node" && cmd != "circuit")
                throw std::runtime_error ("\"" + cmd + "\" is not "
                                          "allowed in the setup file");
            apply (parse_config_line (words, where));
        } catch (const std::exception &e) {
            throw std::runtime_error (where + ": " + e.what ());
        }
    }
    set_up_on_web_ = static_cast<bool> (routing_);
    finish_tls_servers ();
}

void Config::finish_dhcp_client ()
{
    if (!dhcp_client_ || !routing_) return;
    if (dhcp_name_.empty () || dhcp_token_.empty () || !dhcp_server_addr_)
        throw std::runtime_error ("routing dhcp needs a dhcp line with --server, "
                                  "--name and --token");
    // An address given before: use it, for good.
    std::ifstream f (dhcp_address_path ());
    std::string addr, name;
    if (f >> addr >> name) {
        routing_->id = Nodeid::parse (addr);
        dhcp_bootstrapping_ = false;
        name = nodename (name);
    } else {
        // None yet: a temporary address in the bootstrap area, at random so
        // two new nodes are unlikely to pick the same one, to ask with.
        std::random_device rd;
        unsigned tid = 1 + rd () % 1023;
        routing_->id = Nodeid (dhcp_area_, tid);
        dhcp_bootstrapping_ = true;
        name = dhcp_name_;
    }
    // This node's own name, for the address it has now.
    std::erase_if (nodes_, [&] (const NodeConfig &n) { return n.name == name; });
    NodeConfig self;
    self.id = routing_->id;
    self.name = name;
    nodes_.push_back (self);
}

void Config::finish_mop_client ()
{
    if (!mop_client_ || !routing_) return;
    bool lan = false;
    for (const CircuitConfig &cc : circuits_)
        if (cc.type == "Ethernet" && cc.mop) lan = true;
    if (!lan)
        throw std::runtime_error ("routing mop needs an Ethernet circuit with "
                                  "--mop to ask on");
    // The file the server sent last time: its ADDRESS, and NAME if any.
    Nodeid addr;
    std::string name;
    if (std::ifstream f (mop_address_path ()); f) {
        std::string line;
        while (std::getline (f, line)) {
            std::istringstream ls (line);
            std::string key, value;
            if (!(ls >> key >> value)) continue;
            try {
                if (key == "ADDRESS") addr = Nodeid::parse (value);
                else if (key == "NAME") name = nodename (value);
            } catch (const std::exception &) {
                // A damaged file: ask again, as if there were none.
                addr = Nodeid ();
                break;
            }
        }
    }
    if (addr) {
        routing_->id = addr;
        mop_bootstrapping_ = false;
    } else {
        // None yet: a temporary address in area 63, at random so two new
        // nodes are unlikely to pick the same one, until the server answers.
        std::random_device rd;
        routing_->id = Nodeid (63, 1 + rd () % 1023);
        mop_bootstrapping_ = true;
        name.clear ();
    }
    // A node must have a name.  Unless the server gave one, or this file
    // names the address, make one from it: N74A0 for 29.160, as in
    // CONFIG_74A0.
    if (name.empty ())
        for (const NodeConfig &n : nodes_)
            if (n.id == routing_->id) name = n.name;
    if (name.empty ()) {
        char buf[8];
        std::snprintf (buf, sizeof buf, "N%04X",
                       routing_->id.area () * 1024u + routing_->id.tid ());
        name = buf;
    }
    {
        std::erase_if (nodes_, [&] (const NodeConfig &n) {
            return n.name == name || n.id == routing_->id;
        });
        NodeConfig self;
        self.id = routing_->id;
        self.name = name;
        nodes_.push_back (self);
    }
}

void Config::finish_web ()
{
    const std::string extra = "users=" + fal_web_users_path ();
    for (ObjectConfig &o : objects_) {
        bool checks_users = false, has_extra = false;
        for (const std::string &a : o.arguments) {
            if (a.rfind ("users=", 0) == 0) checks_users = true;
            if (a == extra) has_extra = true;
        }
        // Only a share that already checks users: adding a file to one that
        // lets anyone in would shut everyone out.
        if (checks_users && !has_extra) o.arguments.push_back (extra);
    }
}

void Config::apply (ConfigLine line)
{
    static const std::string empty;

    if (line.command == "circuit") {
        if (line.positional.size () < 3)
            throw std::runtime_error ("circuit needs name, type and device");
        CircuitConfig c;
        c.name   = circname (line.positional[0]);
        c.type   = line.positional[1];
        c.device = line.positional[2];
        if (has (line, "cost")) c.cost = to_uint (opt (line, "cost", empty), "cost");
        if (has (line, "t1"))   c.t1   = to_uint (opt (line, "t1", empty), "t1");
        if (has (line, "t3"))   c.t3   = to_uint (opt (line, "t3", empty), "t3");
        c.mop            = has (line, "mop");
        if (has (line, "priority"))
            c.priority = to_uint (opt (line, "priority", empty), "priority");
        if (has (line, "nr"))
            c.maxrouters = to_uint (opt (line, "nr", empty), "nr");
        c.random_address = has (line, "random-address")
                        || has (line, "random");
        c.console        = opt (line, "console", empty);
        c.verify         = opt (line, "verify", empty);
        if (has (line, "max")) {
            c.max_connections = to_uint (opt (line, "max", empty), "max");
            if (c.max_connections == 0)
                throw std::runtime_error ("--max must be at least 1");
        }
        if (auto it = line.options.find ("allow"); it != line.options.end ()) {
            for (const std::string &v : it->second) {
                std::string cur;
                for (char ch : v + ",") {
                    if (ch == ',') {
                        if (!cur.empty ()) c.allow.push_back (cur);
                        cur.clear ();
                    } else if (ch != ' ') {
                        cur += ch;
                    }
                }
            }
        }
        c.tls      = has (line, "tls");
        c.tls_peer = opt (line, "tls-peer", empty);
        c.token    = opt (line, "token", empty);
        c.websocket = has (line, "websocket");
        if (c.tls || !c.tls_peer.empty () || !c.token.empty () || c.websocket) {
            auto ends = [&] (const char *t) {
                std::string tail = t;
                return c.device.size () >= tail.size ()
                    && c.device.compare (c.device.size () - tail.size (),
                                         tail.size (), tail) == 0;
            };
            const bool connect = ends (":connect");
            if (c.type != "Multinet")
                throw std::runtime_error ("--tls is for Multinet circuits");
            if (!c.tls)
                throw std::runtime_error ("--tls-peer, --token and --websocket need --tls");
            if (!tls::available ())
                throw std::runtime_error ("--tls: this decnetd was built "
                                          "without OpenSSL");
            if (!connect && !ends (":server"))
                throw std::runtime_error ("--tls is for a connect circuit or a "
                                          "server line (host:port:server), which "
                                          "makes a circuit for each caller");
            if (c.websocket && !connect)
                throw std::runtime_error ("--websocket is for a connect circuit: "
                                          "a --tls server line takes WebSocket "
                                          "callers as it is");
            if (connect && (!c.websocket || !c.tls_peer.empty ())
                && !tls::valid_fingerprint (c.tls_peer))
                throw std::runtime_error ("--tls on a connect circuit needs "
                                          "--tls-peer SHA256:<64 hex digits>, "
                                          "the other node's key fingerprint");
            if (connect && c.token.empty ())
                throw std::runtime_error ("--tls on a connect circuit needs "
                                          "--token, from the other node's "
                                          "web account");
        }
        c.raw            = std::move (line);
        // A Multinet server line's name is only the prefix for the circuits
        // it makes, and several may share one.
        auto server = [] (const CircuitConfig &x) {
            return x.type == "Multinet" && x.device.size () >= 7
                && x.device.compare (x.device.size () - 7, 7, ":server") == 0;
        };
        auto same = std::find_if (circuits_.begin (), circuits_.end (),
                                  [&] (const CircuitConfig &o) {
                                      return o.name == c.name && !(server (o) && server (c));
                                  });
        if (same != circuits_.end ()) {
            // A name is a key: two circuits with one name would leave the
            // layers holding a freed one.  The overlay replaces; anywhere
            // else it is a mistake.
            if (!in_overlay_)
                throw std::runtime_error ("circuit " + c.name + " twice");
            *same = std::move (c);
            return;
        }
        circuits_.push_back (std::move (c));
        return;
    }

    if (line.command == "api") {
        // api [socket] [--mode octal].  Defaults as config.py: $DECNETAPI
        // or /tmp/decnetapi.sock, mode 666.  Windows has no /tmp; there the
        // default is decnetapi.sock in the temporary directory, %TEMP%.
        const char *env = std::getenv ("DECNETAPI");
        api_socket_ = !line.positional.empty () ? line.positional[0]
                    : env ? env : default_api_socket ();
        if (has (line, "mode")) {
            std::string m = opt (line, "mode", empty);
            unsigned v = 0;
            auto [ptr, ec] = std::from_chars (m.data (), m.data () + m.size (),
                                              v, 8);
            if (ec != std::errc () || ptr != m.data () + m.size () || v > 0777)
                throw std::runtime_error ("Invalid octal number in --mode: "
                                          + m);
            api_mode_ = v;
        }
        // --on-demand [--idle seconds]: an extension.  The circuits come up
        // when the first API client connects and go down once none has been
        // connected for --idle seconds, two hours unless said otherwise.
        api_on_demand_ = has (line, "on-demand");
        if (has (line, "idle")) {
            api_idle_ = to_uint (opt (line, "idle", empty), "idle");
            if (api_idle_ == 0)
                throw std::runtime_error ("--idle must be at least 1 second");
        }
        return;
    }

    if (line.command == "http") {
        if (has (line, "http-port"))
            http_port_ = to_uint (opt (line, "http-port", empty), "http-port");
        // Every page needs a signed-in account, and signing in needs HTTPS,
        // so pages asked for without --https-port get the usual HTTPS port.
        // --https-port 0 turns HTTPS off, and with it the sign-in: the
        // pages are then open to anyone, over plain HTTP.  There may be
        // more than one http line; one that gives --https-port wins.
        if (has (line, "https-port")) {
            https_port_ = to_uint (opt (line, "https-port", empty), "https-port");
            https_port_given_ = true;
        } else if (has (line, "http-port") && !https_port_given_) {
            https_port_ = default_https_port;
        }
        if (has (line, "cert")) https_cert_ = opt (line, "cert", empty);
        if (has (line, "key"))  https_key_  = opt (line, "key", empty);
        if ((https_cert_.empty ()) != (https_key_.empty ()))
            throw std::runtime_error ("--cert and --key go together");
        if (has (line, "state")) {
            state_dir_ = opt (line, "state", empty);
            while (state_dir_.size () > 1 && state_dir_.back () == '/')
                state_dir_.pop_back ();
        }
        if (has (line, "write-config")) write_config_ = true;
        if (auto it = line.options.find ("setup-from"); it != line.options.end ())
            for (const std::string &v : it->second)
                if (!v.empty ()) setup_from_.push_back (v);
        return;
    }

    if (line.command == "dhcp") {
#ifndef DN_WITH_DECDHCP
        throw std::runtime_error (no_decdhcp);
#endif
        if (auto it = line.options.find ("pool"); it != line.options.end ()) {
            for (const std::string &v : it->second) {
                auto dash = v.find ('-');
                if (dash == std::string::npos)
                    throw std::runtime_error ("--pool is FIRST-LAST, as 29.150-29.159");
                DhcpPool p { Nodeid::parse (v.substr (0, dash)),
                             Nodeid::parse (v.substr (dash + 1)) };
                if (p.first.area () != p.last.area () || p.last.tid () < p.first.tid ())
                    throw std::runtime_error ("--pool " + v + ": one area, low to high");
                dhcp_pools_.push_back (p);
            }
        }
        if (has (line, "bootstrap-area")) {
            dhcp_area_ = to_uint (opt (line, "bootstrap-area", empty), "bootstrap-area");
            if (dhcp_area_ < 1 || dhcp_area_ > 63)
                throw std::runtime_error ("--bootstrap-area is 1 to 63");
        }
        if (has (line, "server")) dhcp_server_addr_ = Nodeid::parse (opt (line, "server", empty));
        if (has (line, "name"))   dhcp_name_ = nodename (opt (line, "name", empty));
        if (has (line, "token"))  dhcp_token_ = opt (line, "token", empty);
        if (has (line, "hwaddr")) dhcp_hwaddr_ = opt (line, "hwaddr", empty);
        return;
    }

    if (line.command == "remove") {
        // remove node ADDR | remove circuit NAME: written by the web
        // configuration into its overlay to take away something the main
        // file has.
        if (line.positional.size () != 2)
            throw std::runtime_error ("remove needs \"node ADDR\" or "
                                      "\"circuit NAME\"");
        const std::string &what = line.positional[0];
        if (what == "node") {
            // The name goes; the rest of what is known about the node
            // stays.  A fetched or learned name may apply again.
            Nodeid id = Nodeid::parse (line.positional[1]);
            for (NodeConfig &n : nodes_)
                if (n.id == id) n.name.clear ();
        } else if (what == "circuit") {
            std::string name = circname (line.positional[1]);
            std::erase_if (circuits_, [&] (const CircuitConfig &c) { return c.name == name; });
        } else {
            throw std::runtime_error ("remove what? \"" + what + "\"");
        }
        return;
    }

    if (line.command == "routing") {
        if (line.positional.empty ())
            throw std::runtime_error ("routing needs a node address");
        RoutingConfig r;
        if (line.positional[0] == "mop") {
#ifndef DN_WITH_MOPAUTO
            throw std::runtime_error (no_mopauto);
#endif
            mop_client_ = true;         // the address comes by MOP load
        } else if (line.positional[0] == "dhcp") {
#ifndef DN_WITH_DECDHCP
            throw std::runtime_error (no_decdhcp);
#endif
            dhcp_client_ = true;        // the address comes from a server
        } else
            r.id = Nodeid::parse (line.positional[0]);
        if (has (line, "type")) r.type = node_type (opt (line, "type", empty));
        if (has (line, "maxnodes"))
            r.maxnodes = to_uint (opt (line, "maxnodes", empty), "maxnodes");
        if (has (line, "maxarea"))
            r.maxarea = to_uint (opt (line, "maxarea", empty), "maxarea");
        if (has (line, "maxhops"))
            r.maxhops = to_uint (opt (line, "maxhops", empty), "maxhops");
        if (has (line, "maxcost"))
            r.maxcost = to_uint (opt (line, "maxcost", empty), "maxcost");
        if (has (line, "maxvisits"))
            r.maxvisits = to_uint (opt (line, "maxvisits", empty), "maxvisits");
        if (has (line, "t1"))
            r.t1 = to_uint (opt (line, "t1", empty), "t1");
        if (has (line, "bct1"))
            r.bct1 = to_uint (opt (line, "bct1", empty), "bct1");
        if (has (line, "amaxhops"))
            r.amaxhops = to_uint (opt (line, "amaxhops", empty), "amaxhops");
        if (has (line, "amaxcost"))
            r.amaxcost = to_uint (opt (line, "amaxcost", empty), "amaxcost");
        r.routers_only = has (line, "routers-only");
        if (r.routers_only && r.type != NodeType::l1router
            && r.type != NodeType::l2router)
            throw std::runtime_error ("--routers-only is for a router: "
                                      "--type l1router or l2router");
        routing_ = r;
        return;
    }

    if (line.command == "areas") {
        // areas @FILE: an extension.  Only the web pages read it, so one
        // that is missing or wrong is said there and in the log.
        if (line.positional.size () != 1 || line.positional[0].size () < 2
            || line.positional[0][0] != '@')
            throw std::runtime_error ("areas needs a file: areas @FILE");
        areas_path_ = line.positional[0].substr (1);
        if (areas_path_[0] != '/') areas_path_ = base_dir_ + areas_path_;
        return;
    }

    if (line.command == "node") {
        if (line.positional.empty ())
            throw std::runtime_error ("node needs an address");
        // "node @..." pulls in a node name database: a local file, or a
        // URL to fetch it from.
        if (line.positional[0].size () > 1 && line.positional[0][0] == '@') {
            std::string inc = line.positional[0].substr (1);
            // "@neighbours" isn't a list at all: names are learned from the
            // neighbours, and from the nodes we talk to.  An extension.
            if (inc == "neighbours" || inc == "neighbors") {
                learn_names_ = true;
                if (has (line, "refresh")) {
                    learn_refresh_ = to_uint (opt (line, "refresh", empty),
                                              "refresh");
                    if (learn_refresh_ == 0)
                        throw std::runtime_error (
                            "--refresh must be at least 1 second");
                }
                return;
            }
            bool is_url = inc.rfind ("http://", 0) == 0
                       || inc.rfind ("https://", 0) == 0;
            if (is_url) {
                NodeSourceConfig src;
                src.url = inc;
                src.cache = opt (line, "cache", empty);
                if (src.cache.empty ())
                    throw std::runtime_error (
                        "node @" + inc + " needs --cache <file>: the fetched "
                        "list is kept there so the node still has names when "
                        "the fetch fails");
                if (src.cache[0] != '/') src.cache = base_dir_ + src.cache;
                if (has (line, "refresh"))
                    src.refresh = to_uint (opt (line, "refresh", empty),
                                           "refresh");
                node_sources_.push_back (src);
                // Load whatever the last successful fetch left behind, so
                // startup never depends on the network.  A cache that is
                // not there yet is not an error.
                std::ifstream probe (src.cache);
                if (probe) {
                    probe.close ();
                    in_source_include_ = true;
                    try {
                        include_prefixed (src.cache, "node");
                    } catch (...) {
                        in_source_include_ = false;
                        throw;
                    }
                    in_source_include_ = false;
                }
                return;
            }
            if (!inc.empty () && inc[0] != '/') inc = base_dir_ + inc;
            include_prefixed (inc, "node");
            return;
        }
        NodeConfig n;
        n.id = Nodeid::parse (line.positional[0]);
        if (line.positional.size () > 1)
            n.name = nodename (line.positional[1]);
        n.inbound_verification  = opt (line, "inbound-verification", empty);
        n.outbound_verification = opt (line, "outbound-verification", empty);
        n.from_source = in_source_include_;
        if (in_overlay_) {
            // The web's word on this address's name, and on who has this
            // name, is final.  Anything else the configuration says about
            // the node (its verification strings) stays.
            for (NodeConfig &o : nodes_)
                if (o.id != n.id && !n.name.empty () && o.name == n.name)
                    o.name.clear ();
            bool found = false;
            for (NodeConfig &o : nodes_) {
                if (o.id != n.id) continue;
                if (!found) {
                    o.name = n.name;
                    o.from_source = false;
                    found = true;
                } else {
                    o.name.clear ();
                }
            }
            if (found) return;
        }
        // The node line naming our own address also names this system.
        nodes_.push_back (std::move (n));
        return;
    }

    if (line.command == "nsp") {
        if (has (line, "max-connections"))
            nsp_.max_connections =
                to_uint (opt (line, "max-connections", empty),
                         "max-connections");
        if (has (line, "qmax"))
            nsp_.qmax = to_uint (opt (line, "qmax", empty), "qmax");
        if (nsp_.qmax < 1 || nsp_.qmax > 4095)
            throw std::runtime_error ("qmax out of range");
        if (has (line, "nsp-weight")) {
            nsp_.weight = to_uint (opt (line, "nsp-weight", empty),
                                   "nsp-weight");
            if (nsp_.weight < 1 || nsp_.weight > 255)
                throw std::runtime_error ("nsp-weight out of range");
        }
        if (has (line, "nsp-delay")) {
            nsp_.delay_factor =
                std::stod (opt (line, "nsp-delay", empty));
            if (nsp_.delay_factor < 1.0 || nsp_.delay_factor > 15.94)
                throw std::runtime_error ("nsp-delay out of range");
        }
        if (has (line, "min-delay")) {
            nsp_.min_delay = std::stod (opt (line, "min-delay", empty));
            if (nsp_.min_delay < 0.01 || nsp_.min_delay > 60.0)
                throw std::runtime_error ("min-delay out of range");
        }
        if (has (line, "lan-min-delay")) {
            nsp_.lan_min_delay =
                std::stod (opt (line, "lan-min-delay", empty));
            if (nsp_.lan_min_delay < 0.01 || nsp_.lan_min_delay > 60.0)
                throw std::runtime_error ("lan-min-delay out of range");
        }
        if (has (line, "retransmits")) {
            nsp_.retransmits = to_uint (opt (line, "retransmits", empty),
                                        "retransmits");
            if (nsp_.retransmits < 1)
                throw std::runtime_error ("retransmits out of range");
        }
        return;
    }

    if (line.command == "object") {
        ObjectConfig o;
        if (has (line, "number"))
            o.number = to_uint (opt (line, "number", empty), "object number");
        o.name = opt (line, "name", empty);
        o.file = opt (line, "file", empty);
        auto it = line.options.find ("argument");
        if (it != line.options.end ()) o.arguments = it->second;
        if (!o.number && o.name.empty ())
            throw std::runtime_error ("an object needs a number or a name");
        if (o.file.empty ())
            throw std::runtime_error ("object needs --file "
                                      "(--module is not supported)");
        objects_.push_back (std::move (o));
        return;
    }

    if (line.command == "chost") {
        if (line.positional.size () != 1)
            throw std::runtime_error ("chost needs a name");
        ChostConfig h;
        h.name = line.positional[0];
        std::transform (h.name.begin (), h.name.end (), h.name.begin (),
                        [] (unsigned char c) { return std::toupper (c); });
        if (h.name.size () > 16)
            throw std::runtime_error ("chost name longer than 16 characters");
        for (const ChostConfig &o : chosts_)
            if (o.name == h.name)
                throw std::runtime_error ("chost " + h.name + " is already "
                                          "defined");
        h.file = opt (line, "file", empty);
        if (h.file.empty ())
            throw std::runtime_error ("chost needs --file");
        auto it = line.options.find ("argument");
        if (it != line.options.end ()) h.arguments = it->second;
        h.description = opt (line, "description", empty);
        h.term = opt (line, "term", h.term);
        chosts_.push_back (std::move (h));
        return;
    }

    if (line.command == "logging") {
        if (line.positional.size () != 1)
            throw std::runtime_error ("logging needs a sink type");
        LoggingConfig l;
        l.type = line.positional[0];
        if (l.type != "console" && l.type != "file" && l.type != "monitor")
            throw std::runtime_error ("logging type must be console, file "
                                      "or monitor");
        l.sink_node     = opt (line, "sink-node", empty);
        l.sink_username = opt (line, "sink-username", empty);
        l.sink_password = opt (line, "sink-password", empty);
        l.sink_account  = opt (line, "sink-account", empty);
        l.sink_file     = opt (line, "sink-file", l.sink_file);
        l.events        = opt (line, "events", empty);
        logging_.push_back (std::move (l));
        return;
    }

    if (line.command == "system") {
        identification_ = opt (line, "ident", identification_);
        return;
    }

    // PORT: commands for unported layers (bridge, ...) are kept so
    // PyDECnet configuration files load.
    unhandled_.push_back (std::move (line));
}

}   // namespace decnet
