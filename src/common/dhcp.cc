#include "decnet/dhcp.h"

#ifdef DN_WITH_DECDHCP   // the whole file

#include "decnet/common/logging.h"
#include "decnet/config.h"
#include "decnet/datalink/bc.h"
#include "decnet/dap/fal_users.h"
#include "decnet/http/auth.h"
#include "decnet/liveconfig.h"
#include "decnet/node.h"
#include "decnet/routing/l1router.h"
#include "decnet/routing/routing.h"
#include "decnet/session/session.h"

#include <algorithm>
#include <filesystem>
#include <cctype>
#include <cstdio>
#include <ctime>
#include <fstream>
#include <sstream>

namespace decnet {

namespace {

std::string today ()
{
    std::time_t t = std::time (nullptr);
    std::tm tm {};
#ifdef _WIN32
    localtime_s (&tm, &t);
#else
    localtime_r (&t, &tm);
#endif
    char buf[16];
    std::strftime (buf, sizeof buf, "%Y-%m-%d", &tm);
    return buf;
}

// Tabs and line breaks would break the file's lines.
std::string clean (std::string s)
{
    for (char &c : s) if (c == '\t' || c == '\n' || c == '\r') c = ' ';
    return s;
}

std::vector<std::string> words (const std::string &s)
{
    std::istringstream in (s);
    std::vector<std::string> out;
    for (std::string w; in >> w;) out.push_back (w);
    return out;
}

// A hardware address as 08-00-2B-12-34-56, from that, colons or bare hex.
// Empty if it is not one.
std::string normal_hwaddr (const std::string &in)
{
    std::string hex;
    for (char c : in) {
        if (c == '-' || c == ':' || c == '.') continue;
        if (!std::isxdigit (static_cast<unsigned char> (c))) return {};
        hex += static_cast<char> (std::toupper (static_cast<unsigned char> (c)));
    }
    if (hex.size () != 12) return {};
    std::string out;
    for (std::size_t i = 0; i < 12; i += 2) {
        if (i) out += '-';
        out += hex.substr (i, 2);
    }
    return out;
}

}   // namespace

// ---------------------------------------------------------------- tokens

DhcpTokens::DhcpTokens (std::string path) : path_ (std::move (path))
{
    std::ifstream f (path_);
    for (std::string line; std::getline (f, line);) {
        if (line.empty () || line[0] == '#') continue;
        std::vector<std::string> field;
        std::size_t at = 0;
        while (true) {
            std::size_t tab = line.find ('\t', at);
            field.push_back (line.substr (at, tab == std::string::npos ? tab : tab - at));
            if (tab == std::string::npos) break;
            at = tab + 1;
        }
        if (field.size () < 6) continue;
        Token t;
        try {
            t.id = static_cast<unsigned> (std::stoul (field[0]));
            auto dash = field[4].find ('-');
            if (dash == std::string::npos) continue;
            t.first = Nodeid::parse (field[4].substr (0, dash));
            t.last = Nodeid::parse (field[4].substr (dash + 1));
            if (field[5] != "-") {
                std::size_t p = 0;
                while (p < field[5].size ()) {
                    std::size_t comma = field[5].find (',', p);
                    std::string item = field[5].substr (p, comma == std::string::npos
                                                               ? comma : comma - p);
                    if (auto eq = item.find ('='); eq != std::string::npos) {
                        std::string rest = item.substr (eq + 1), hw;
                        if (auto eq2 = rest.find ('='); eq2 != std::string::npos) {
                            hw = rest.substr (eq2 + 1);
                            rest.erase (eq2);
                        }
                        t.given.push_back ({ Nodeid::parse (item.substr (0, eq)), rest, hw });
                    }
                    if (comma == std::string::npos) break;
                    p = comma + 1;
                }
            }
        } catch (...) { continue; }
        t.owner = field[1];
        t.created = field[2];
        t.hash = field[3];
        if (field.size () > 6 && field[6] != "-") t.token = field[6];
        next_ = std::max (next_, t.id + 1);
        tokens_.push_back (std::move (t));
    }
}

std::string DhcpTokens::save ()
{
    std::ostringstream o;
    o << "# dhcp-tokens -- DECDHCP tokens, made on the web configuration pages.\n"
         "# decnetd writes this file.  It holds the tokens: keep it private.\n"
         "# id\tname\tcreated\thash\tpool\tgiven\ttoken\n";
    for (const Token &t : tokens_) {
        o << t.id << '\t' << clean (t.owner) << '\t' << t.created << '\t' << t.hash
          << '\t' << t.first.str () << '-' << t.last.str () << '\t';
        if (t.given.empty ()) o << '-';
        for (std::size_t i = 0; i < t.given.size (); ++i) {
            o << (i ? "," : "") << t.given[i].address.str () << '=' << t.given[i].node;
            if (!t.given[i].hwaddr.empty ()) o << '=' << t.given[i].hwaddr;
        }
        o << '\t' << (t.token.empty () ? std::string ("-") : t.token) << '\n';
    }
    return write_file_atomic (path_, o.str (), 0600);
}

std::string DhcpTokens::create (const std::string &owner_in, Nodeid first, Nodeid last,
                                const std::vector<std::pair<Nodeid, Nodeid>> &allowed,
                                std::string &why)
{
    std::string owner = clean (owner_in);
    while (!owner.empty () && owner.back () == ' ') owner.pop_back ();
    if (owner.empty () || owner.size () > 40) {
        why = "say who the token is for, in 1 to 40 characters";
        return {};
    }
    if (!first || !last || first.area () != last.area () || last.tid () < first.tid ()) {
        why = "the pool is a first and last address in one area, low to high";
        return {};
    }
    bool inside = false;
    for (const auto &[lo, hi] : allowed)
        if (first.area () == lo.area () && first.tid () >= lo.tid () && last.tid () <= hi.tid ())
            inside = true;
    if (!inside) {
        why = "the pool must lie inside the range this node hands out";
        return {};
    }
    for (const Token &t : tokens_)
        if (t.first.area () == first.area ()
            && first.tid () <= t.last.tid () && t.first.tid () <= last.tid ()) {
            why = "that pool overlaps token " + std::to_string (t.id) + "'s ("
                + t.first.str () + " to " + t.last.str () + ", for " + t.owner + ")";
            return {};
        }

    std::string secret = http::random_token (8);
    for (char &c : secret) c = static_cast<char> (std::toupper (static_cast<unsigned char> (c)));
    Token t;
    t.id = next_++;
    t.owner = owner;
    t.created = today ();
    t.hash = dap::hash_password (secret);
    t.token = std::to_string (t.id) + "-" + secret;
    t.first = first;
    t.last = last;
    if (t.hash.size () < 13) { why = "could not hash the token"; return {}; }
    tokens_.push_back (t);
    if (std::string err = save (); !err.empty ()) {
        tokens_.pop_back ();
        why = err;
        return {};
    }
    DN_INFO ("DECDHCP: token {} made for {}, pool {} to {}", t.id, owner,
             first.str (), last.str ());
    return std::to_string (t.id) + "-" + secret;
}

std::string DhcpTokens::revoke (unsigned id)
{
    auto it = std::find_if (tokens_.begin (), tokens_.end (),
                            [&] (const Token &t) { return t.id == id; });
    if (it == tokens_.end ()) return "there is no token " + std::to_string (id);
    Token gone = *it;
    tokens_.erase (it);
    if (std::string err = save (); !err.empty ()) {
        tokens_.push_back (gone);
        return err;
    }
    DN_INFO ("DECDHCP: token {} ({}) revoked", gone.id, gone.owner);
    return {};
}

DhcpTokens::Token *DhcpTokens::check (const std::string &token)
{
    auto dash = token.find ('-');
    if (dash == std::string::npos) return nullptr;
    unsigned id = 0;
    try { id = static_cast<unsigned> (std::stoul (token.substr (0, dash))); }
    catch (...) { return nullptr; }
    std::string secret = token.substr (dash + 1);
    for (char &c : secret) c = static_cast<char> (std::toupper (static_cast<unsigned char> (c)));
    for (Token &t : tokens_)
        if (t.id == id && dap::check_password (secret, t.hash)) return &t;
    return nullptr;
}

std::string DhcpTokens::give (unsigned id, Nodeid address, const std::string &node,
                              const std::string &hwaddr)
{
    for (Token &t : tokens_) {
        if (t.id != id) continue;
        t.given.push_back ({ address, node, hwaddr });
        return save ();
    }
    return "no such token";
}

std::string DhcpTokens::set_hwaddr (unsigned id, Nodeid address, const std::string &hwaddr)
{
    for (Token &t : tokens_)
        if (t.id == id)
            for (Given &g : t.given)
                if (g.address == address) {
                    g.hwaddr = hwaddr;
                    return save ();
                }
    return "no such address";
}

// ---------------------------------------------------------------- server

namespace {

// The DECDHCP object: one request, one answer.
class DhcpApp : public session::Application {
public:
    explicit DhcpApp (DhcpServer *s) : server_ (s) {}

    void connect_received (session::SessionConnection &c, ByteView) override
    {
        // Only a node on a bootstrap address has any business here.
        if (c.remote ().area () != server_->bootstrap_area ()) {
            DN_INFO ("DECDHCP: connection from {} refused: not a bootstrap address",
                     c.remote ().str ());
            c.reject (session::NO_OBJ);
            return;
        }
        c.accept ();
    }

    void data_received (session::SessionConnection &c, ByteView data) override
    {
        std::string text (data.begin (), data.end ());
        std::string reply = server_->request (c.remote (), text);
        c.send_data (Bytes (reply.begin (), reply.end ()));
    }

private:
    DhcpServer *server_;
};

}   // namespace

DhcpServer::DhcpServer (Node *node, LiveConfig *live, DhcpTokens *tokens)
    : node_ (node), live_ (live), tokens_ (tokens)
{
}

void DhcpServer::start ()
{
    session::Session *s = node_->session ();
    if (!s || s->find_object ("DECDHCP")) return;
    s->add_object (0, "DECDHCP", [this] { return std::make_unique<DhcpApp> (this); });
    DN_INFO ("DECDHCP: handing out addresses to nodes in area {} that ask",
             node_->config ().dhcp_bootstrap_area ());
}

unsigned DhcpServer::bootstrap_area () const
{
    return node_->config ().dhcp_bootstrap_area ();
}

bool DhcpServer::in_use (Nodeid a) const
{
    if (a == node_->nicenode ().id) return true;
    if (const Nodeinfo *i = const_cast<Node *> (node_)->find_node (a, false);
        i && !i->name.empty ())
        return true;
    if (routing::BaseRouter *r = node_->routing ()) {
        if (r->find_adjacency (a)) return true;
        if (auto *l1 = dynamic_cast<routing::L1Router *> (r);
            l1 && a.area () == r->homearea () && l1->reachable (a.tid ()))
            return true;
    }
    for (const auto &t : tokens_->all ())
        for (const auto &g : t.given)
            if (g.address == a) return true;
    return false;
}

std::vector<std::pair<Nodeid, Nodeid>> DhcpServer::allowed () const
{
    std::vector<std::pair<Nodeid, Nodeid>> out;
    for (const auto &p : node_->config ().dhcp_pools ()) out.push_back ({ p.first, p.last });
    return out;
}

std::vector<Nodeid> DhcpServer::free_addresses (const DhcpTokens::Token &t) const
{
    std::vector<Nodeid> out;
    for (unsigned tid = t.first.tid (); tid <= t.last.tid (); ++tid) {
        Nodeid a (t.first.area (), tid);
        if (!in_use (a)) out.push_back (a);
    }
    return out;
}

std::vector<Nodeid> DhcpServer::free_addresses () const
{
    std::vector<Nodeid> out;
    for (const auto &p : node_->config ().dhcp_pools ())
        for (unsigned tid = p.first.tid (); tid <= p.last.tid (); ++tid) {
            Nodeid a (p.first.area (), tid);
            if (!in_use (a)) out.push_back (a);
        }
    return out;
}

std::string DhcpServer::request (Nodeid from, const std::string &text)
{
    const unsigned area = node_->config ().dhcp_bootstrap_area ();
    if (from.area () != area) {
        DN_INFO ("DECDHCP: request from {} refused: not in area {}", from.str (), area);
        return "ERR only a node on a bootstrap address (area " + std::to_string (area)
             + ") may ask";
    }
    std::vector<std::string> w = words (text);
    if (!w.empty () && (w[0] == "REQUEST" || w[0] == "request")) w.erase (w.begin ());
    if (w.size () != 3)
        return "ERR send REQUEST <name> <token> <hardware address>";
    std::string name;
    try { name = nodename (w[0]); }
    catch (const std::exception &e) { return std::string ("ERR ") + e.what (); }
    // Which system is asking: its Ethernet hardware address, which every
    // request must give.
    std::string hw = normal_hwaddr (w[2]);
    if (hw.empty ()) return "ERR " + w[2] + " is not a hardware address";

    DhcpTokens::Token *t = tokens_->check (w[1]);
    if (!t) {
        DN_WARN ("DECDHCP: {} asked as {} with a token that is not valid",
                 from.str (), name);
        return "ERR that token is not valid";
    }
    // The system, by its hardware address: one address each.  Asking
    // again, under whatever name, gets the same one.
    for (const auto &tok : tokens_->all ())
        for (const auto &g : tok.given) {
            if (g.hwaddr != hw) continue;
            if (tok.id != t->id)
                return "ERR this system (" + hw + ") already has " + g.address.str ()
                     + ", from token " + std::to_string (tok.id);
            DN_INFO ("DECDHCP: {} asked again, as {}: still {} {}", hw, name,
                     g.address.str (), g.node);
            return "OK " + g.address.str () + " " + g.node;
        }
    // A name this token gave to some other system: not this one's.
    for (const auto &g : t->given) {
        if (g.node != name) continue;
        if (g.hwaddr.empty ()) {
            // Given before hardware addresses were asked for: it is this
            // system's from now on.
            tokens_->set_hwaddr (t->id, g.address, hw);
            return "OK " + g.address.str () + " " + name;
        }
        return "ERR " + name + " is another system's (" + g.hwaddr + ")";
    }
    // The name already names a node.  If that is an address in this
    // token's pool that no token has given out and nobody is using, the
    // system is coming back for the address it has always had: it gets it.
    // Otherwise the name is another node's.
    Nodeid a;
    if (const Nodeinfo *i = node_->find_node (name); i && i->id.area () != area) {
        const Nodeid had = i->id;
        bool given = false;
        for (const auto &tok : tokens_->all ())
            for (const auto &g : tok.given)
                if (g.address == had) given = true;
        routing::BaseRouter *r = node_->routing ();
        const bool up = r && r->find_adjacency (had);
        const bool pooled = had.area () == t->first.area ()
                         && had.tid () >= t->first.tid () && had.tid () <= t->last.tid ();
        if (!pooled || given || up || had == node_->nicenode ().id) {
            if (up && pooled && !given)
                return "ERR " + name + " (" + had.str () + ") is still up; try again "
                       "when it has gone";
            return "ERR the name " + name + " is " + had.str () + "'s";
        }
        a = had;
        DN_INFO ("DECDHCP: {} is coming back for {}", name, had.str ());
    } else {
        std::vector<Nodeid> free = free_addresses (*t);
        if (free.empty ()) {
            DN_WARN ("DECDHCP: {} asked for an address, but token {}'s pool ({} to {}) "
                     "is used up", name, t->id, t->first.str (), t->last.str ());
            return "ERR no address is free in this token's pool";
        }
        a = free.front ();
    }
    if (std::string why = live_->set_node_name (a.str (), name); !why.empty ())
        return "ERR " + why;
    if (std::string why = tokens_->give (t->id, a, name, hw); !why.empty ())
        return "ERR " + why;
    DN_INFO ("DECDHCP: {} is now {} (token {}, for {}), asked from {}{}",
             a.str (), name, t->id, t->owner, from.str (),
             hw.empty () ? std::string () : ", hardware " + hw);
    return "OK " + a.str () + " " + name;
}

// ---------------------------------------------------------------- client

namespace {

class AskApp : public session::Application {
public:
    explicit AskApp (DhcpClient *c, std::string request)
        : client_ (c), request_ (std::move (request)) {}

    void connect_received (session::SessionConnection &c, ByteView) override
    {
        // Accepted: ask.
        c.send_data (Bytes (request_.begin (), request_.end ()));
    }
    void data_received (session::SessionConnection &c, ByteView data) override
    {
        client_->answered (std::string (data.begin (), data.end ()));
        c.disconnect ();
    }
    void disconnected (session::SessionConnection &, unsigned) override
    {
        client_->lost ();
    }

private:
    DhcpClient *client_;
    std::string request_;
};

}   // namespace

DhcpClient::DhcpClient (Node *node) : Element (node), node_ (node) {}

void DhcpClient::start ()
{
    started_ = std::chrono::steady_clock::now ();
    DN_INFO ("DECDHCP: no address yet; asking {} from {}",
             node_->config ().dhcp_server_address ().str (), node_->nicenode ().id.str ());
    node_->timers ().start (this, 2.0);
}

void DhcpClient::timeout ()
{
    if (done_) return;
    routing::BaseRouter *r = node_->routing ();
    const bool linked = r && r->adjacency_count () > 0;
    if (!linked) {
        // Nobody to ask after a while: perhaps another new node has this
        // bootstrap address.  Start again on another.
        if (std::chrono::steady_clock::now () - started_ > std::chrono::seconds (30)) {
            DN_INFO ("DECDHCP: no link yet; trying another bootstrap address");
            done_ = true;
            node_->restart_process ();
            return;
        }
    } else if (!asking_) {
        const Config &cfg = node_->config ();
        std::string req = "REQUEST " + cfg.dhcp_name () + " " + cfg.dhcp_token ();
        // Say which system this is.  The server insists.
        std::string hw = system_hwaddr ();
        if (hw.empty ()) {
            DN_ERROR ("DECDHCP: no hardware address to identify this system");
            done_ = true;
            return;
        }
        req += " " + hw;
        if (session::Session *s = node_->session ()) {
            if (s->connect (cfg.dhcp_server_address (), session::EndUser::named ("DECDHCP"),
                            session::EndUser::named ("DECDHCP"), {},
                            std::make_unique<AskApp> (this, req)))
                asking_ = true;
        }
    }
    node_->timers ().start (this, asking_ ? 10.0 : 2.0);
}

std::string random_hwaddr ()
{
    std::string hex = http::random_token (6);
    unsigned first = static_cast<unsigned> (std::stoul (hex.substr (0, 2), nullptr, 16));
    first = (first & 0xFC) | 0x02;       // unicast, locally administered
    char buf[3];
    std::snprintf (buf, sizeof buf, "%02x", first);
    return normal_hwaddr (std::string (buf) + hex.substr (2));
}

std::string DhcpClient::system_hwaddr () const
{
    // The first Ethernet circuit's hardware address.
    if (datalink::DatalinkLayer *dll = node_->datalink ())
        for (datalink::Datalink *dl : dll->circuits ())
            if (auto *bc = dynamic_cast<datalink::BcDatalink *> (dl)) {
                // Not one made up (--random-address, which marks it locally
                // administered): that changes every start.
                std::string a = bc->hwaddr ().str ();
                unsigned first = 0;
                try { first = static_cast<unsigned> (std::stoul (a.substr (0, 2), nullptr, 16)); }
                catch (...) {}
                if (bc->hwaddr () != Macaddr {} && !(first & 0x02)) return a;
            }
    // One given in the configuration.
    if (!node_->config ().dhcp_hwaddr ().empty ()) return node_->config ().dhcp_hwaddr ();
    // One made up before, and kept.
    const std::string kept = node_->config ().state_dir () + "/dhcp-hwaddr";
    if (std::ifstream f (kept); f) {
        std::string a;
        if (f >> a) {
            std::string norm = normal_hwaddr (a);
            if (!norm.empty ()) return norm;
        }
    }
#ifdef __linux__
    // This host's own network card: the first that is not the loopback.
    std::error_code ec;
    std::vector<std::string> names;
    for (const auto &e : std::filesystem::directory_iterator ("/sys/class/net", ec))
        names.push_back (e.path ().filename ().string ());
    std::sort (names.begin (), names.end ());
    for (const std::string &n : names) {
        if (n == "lo") continue;
        std::ifstream f ("/sys/class/net/" + n + "/address");
        std::string a;
        if (f >> a && a != "00:00:00:00:00:00") {
            std::string norm = normal_hwaddr (a);
            if (!norm.empty ()) return norm;
        }
    }
#endif
    // Nothing to say who this is: make an address up, once, and keep it so
    // the server knows this system again next time.  Locally administered
    // (the 02 bit), so it cannot be any real board's.
    std::string made = random_hwaddr ();
    if (std::string why = write_file_atomic (kept, made + "\n", 0644); !why.empty ()) {
        DN_ERROR ("DECDHCP: cannot keep a made-up hardware address: {}", why);
        return {};
    }
    DN_INFO ("DECDHCP: no hardware address here; using {} from now on (kept in {})",
             made, kept);
    return made;
}

void DhcpClient::answered (const std::string &reply)
{
    std::vector<std::string> w = words (reply);
    if (w.size () == 3 && w[0] == "OK") {
        std::string why;
        try {
            Nodeid a = Nodeid::parse (w[1]);
            std::string name = nodename (w[2]);
            why = write_file_atomic (node_->config ().dhcp_address_path (),
                                     a.str () + " " + name + "\n", 0644);
            if (why.empty ()) {
                DN_INFO ("DECDHCP: this node is {} ({}); restarting on it", a.str (), name);
                done_ = true;
                node_->timers ().stop (this);
                node_->restart_process ();
                return;
            }
        } catch (const std::exception &e) {
            why = e.what ();
        }
        DN_ERROR ("DECDHCP: cannot use the answer \"{}\": {}", reply, why);
        return;
    }
    // Refused: say why, and stop asking -- a bad token will not get better.
    DN_ERROR ("DECDHCP: {} said: {}", node_->config ().dhcp_server_address ().str (),
              reply);
    done_ = true;
    node_->timers ().stop (this);
}

void DhcpClient::lost ()
{
    asking_ = false;
}

}   // namespace decnet

#endif  // DN_WITH_DECDHCP
