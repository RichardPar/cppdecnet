#include "decnet/liveconfig.h"

#include "decnet/common/logging.h"
#include "decnet/config.h"
#include "decnet/dap/fal_users.h"
#include "decnet/datalink/datalink.h"
#include "decnet/datalink/bc.h"
#include "decnet/datalink/ethernet.h"
#include "decnet/datalink/multinet.h"
#include "decnet/mop/mop.h"
#include "decnet/node.h"
#include "decnet/routing/routing.h"
#include "decnet/routing/ptp.h"

#include <algorithm>
#include <atomic>
#include <ctime>
#include <cctype>
#include <cerrno>
#include <csignal>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <sstream>

#ifndef _WIN32
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace decnet {

namespace {

std::atomic<bool> restart_flag { false };

std::string upper (std::string s)
{
    for (char &c : s) c = static_cast<char> (std::toupper (static_cast<unsigned char> (c)));
    return s;
}

std::string trim (const std::string &s)
{
    std::size_t a = s.find_first_not_of (" \t\r\n");
    if (a == std::string::npos) return {};
    std::size_t b = s.find_last_not_of (" \t\r\n");
    return s.substr (a, b - a + 1);
}

}   // namespace

bool restart_requested () noexcept { return restart_flag.load (); }

std::string write_file_atomic (const std::string &path, const std::string &text,
                               unsigned mode)
{
    const std::string tmp = path + ".tmp";
#ifndef _WIN32
    int fd = ::open (tmp.c_str (), O_WRONLY | O_CREAT | O_TRUNC, mode);
    if (fd < 0) return "cannot write " + tmp + ": " + std::strerror (errno);
    // An existing temporary keeps its old mode: set it.
    ::fchmod (fd, mode);
    std::size_t done = 0;
    while (done < text.size ()) {
        ssize_t n = ::write (fd, text.data () + done, text.size () - done);
        if (n < 0) {
            if (errno == EINTR) continue;
            std::string why = std::strerror (errno);
            ::close (fd);
            return "cannot write " + tmp + ": " + why;
        }
        done += static_cast<std::size_t> (n);
    }
    ::fsync (fd);
    ::close (fd);
#else
    (void) mode;
    {
        std::ofstream f (tmp, std::ios::binary | std::ios::trunc);
        if (!f) return "cannot write " + tmp;
        f << text;
        if (!f) return "cannot write " + tmp;
    }
#endif
    std::error_code ec;
    std::filesystem::rename (tmp, path, ec);
    if (ec) return "cannot replace " + path + ": " + ec.message ();
    return {};
}

// ------------------------------------------------------------- MainFile

namespace {

// The main configuration file, edited in place: lines are changed,
// commented out or added at the end, and everything else -- comments,
// order, spacing -- is left as it was.
class MainFile {
public:
    explicit MainFile (std::string path) : path_ (std::move (path)) {}

    std::string load ()
    {
        lines_.clear ();
        std::ifstream f (path_);
        if (!f) return "cannot read " + path_;
        for (std::string l; std::getline (f, l);) lines_.push_back (l);
        return {};
    }

    // Write it back.  The old version goes to backup first.  Written in
    // place, not renamed, so the file keeps its owner and mode and its
    // directory need not be writable.
    std::string save (const std::string &backup)
    {
        {
            std::ifstream in (path_, std::ios::binary);
            std::ofstream out (backup, std::ios::binary | std::ios::trunc);
            if (in && out) out << in.rdbuf ();
        }
        std::ofstream f (path_, std::ios::trunc);
        if (!f) return "cannot write " + path_ + ": " + std::strerror (errno);
        for (const std::string &l : lines_) f << l << "\n";
        f.flush ();
        if (!f) return "cannot write " + path_;
        return {};
    }

    void set_node_name (Nodeid id, const std::string &name)
    {
        for (std::size_t i = 0; i < lines_.size (); ++i) {
            if (!is_node (i, id)) continue;
            auto t = spans (lines_[i]);
            if (t.size () >= 3 && !opt_or_comment (lines_[i], t[2]))
                lines_[i].replace (t[2].first, t[2].second - t[2].first, name);
            else
                lines_[i].insert (t[1].second, " " + name);
            return;
        }
        append ("node " + id.str () + " " + name);
    }

    void remove_node_name (Nodeid id)
    {
        for (std::size_t i = 0; i < lines_.size (); ++i) {
            if (!is_node (i, id)) continue;
            auto t = spans (lines_[i]);
            if (t.size () < 3 || opt_or_comment (lines_[i], t[2])) continue;
            // Only an address and a name: the line goes.  With more on it
            // (verification strings), only the name.
            if (t.size () == 3) comment_out (i);
            else lines_[i].erase (t[1].second, t[2].second - t[1].second);
        }
    }

    void add_circuit (const std::string &line) { append ("circuit " + line); }

    void remove_circuit (const std::string &name)
    {
        for (std::size_t i = 0; i < lines_.size (); ++i) {
            std::vector<std::string> w;
            try { w = split_config_line (lines_[i]); } catch (...) { continue; }
            if (w.size () >= 2 && w[0] == "circuit") {
                try { if (circname (w[1]) == name) comment_out (i); } catch (...) {}
            }
        }
    }

private:
    using Span = std::pair<std::size_t, std::size_t>;

    // Where the words of a line are.  Good enough for what is changed
    // here: commands, addresses and names, which are never quoted.
    static std::vector<Span> spans (const std::string &l)
    {
        std::vector<Span> out;
        std::size_t i = 0;
        while (i < l.size ()) {
            while (i < l.size () && std::isspace (static_cast<unsigned char> (l[i]))) ++i;
            if (i >= l.size ()) break;
            std::size_t b = i;
            while (i < l.size () && !std::isspace (static_cast<unsigned char> (l[i]))) ++i;
            out.push_back ({ b, i });
        }
        return out;
    }

    static bool opt_or_comment (const std::string &l, Span s)
    {
        return l.compare (s.first, 2, "--") == 0 || l[s.first] == '#';
    }

    bool is_node (std::size_t i, Nodeid id) const
    {
        std::vector<std::string> w;
        try { w = split_config_line (lines_[i]); } catch (...) { return false; }
        if (w.size () < 2 || w[0] != "node" || w[1][0] == '@') return false;
        try { return Nodeid::parse (w[1]) == id; } catch (...) { return false; }
    }

    void comment_out (std::size_t i)
    {
        lines_[i] = "# removed on the web " + today () + ": " + lines_[i];
    }

    void append (const std::string &line)
    {
        static const std::string marker =
            "# Added on the web configuration pages.";
        if (std::find (lines_.begin (), lines_.end (), marker) == lines_.end ()) {
            if (!lines_.empty () && !lines_.back ().empty ()) lines_.push_back ("");
            lines_.push_back (marker);
        }
        lines_.push_back (line);
    }

    static std::string today ()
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

    std::string              path_;
    std::vector<std::string> lines_;
};

}   // namespace

// ------------------------------------------------------------ LiveConfig

LiveConfig::LiveConfig (Node *node)
    : node_ (node),
      overlay_ (node->config ().overlay_path ()),
      users_ (node->config ().fal_web_users_path ())
{
    const Config &cfg = node->config ();
    std::error_code ec;
    std::filesystem::create_directories (cfg.state_dir (), ec);
    load ();
    // Which running circuits the main file gave: everything the overlay
    // did not add, and whatever it removes.
    for (const CircuitConfig &c : cfg.circuits ())
        if (!circuits_.count (c.name)) main_circuits_.insert (c.name);
    for (const std::string &n : removed_circuits_) main_circuits_.insert (n);
    for (const CircuitConfig &c : cfg.circuits ()) {
        // Type, device and the options as the line gave them.
        std::string d = c.type + " " + c.device;
        for (const auto &[opt, values] : c.raw.options) {
            if (values.empty ()) { d += " --" + opt; continue; }
            for (const std::string &v : values) d += " --" + opt + " " + v;
        }
        described_[c.name] = d;
    }

    // Write into the main file, if asked and allowed.
    if (cfg.write_config ()) {
        main_path_ = cfg.main_path ();
        if (main_path_.empty ()) {
            main_why_ = "the configuration was not read from a file";
#ifndef _WIN32
        } else if (::access (main_path_.c_str (), W_OK) != 0) {
            main_why_ = "decnetd may not write " + main_path_ + " ("
                      + std::strerror (errno) + "); give it to the user decnetd "
                        "runs as, or changes go in the overlay";
#endif
        } else {
            main_mode_ = true;
        }
        if (!main_why_.empty ()) DN_WARN ("web configuration: {}", main_why_);
    }
    if (main_mode_ && (!node_names_.empty () || !removed_names_.empty ()
                       || !circuits_.empty () || !removed_circuits_.empty ())) {
        // What the overlay held moves into the main file, once.
        MainFile f (main_path_);
        if (f.load ().empty ()) {
            for (const auto &[id, n] : node_names_) f.set_node_name (Nodeid (id), n);
            for (std::uint16_t id : removed_names_) f.remove_node_name (Nodeid (id));
            for (const auto &[n, line] : circuits_) f.add_circuit (line);
            for (const std::string &n : removed_circuits_) f.remove_circuit (n);
            if (f.save (backup_path ()).empty ()) {
                std::filesystem::rename (overlay_, overlay_ + ".merged", ec);
                DN_INFO ("web configuration: moved the overlay's changes into {}",
                         main_path_);
                for (const auto &[n, line] : circuits_) main_circuits_.insert (n);
                for (const std::string &n : removed_circuits_) main_circuits_.erase (n);
                circuits_.clear ();
                removed_circuits_.clear ();
            }
        }
    }
}

std::string LiveConfig::backup_path () const
{
    std::string base = std::filesystem::path (main_path_).filename ().string ();
    return node_->config ().state_dir () + "/" + base + ".prev";
}

std::string LiveConfig::saved_in () const
{
    return main_mode_ ? main_path_ : overlay_;
}

void LiveConfig::load ()
{
    if (std::ifstream f (overlay_); f) {
        std::string raw;
        while (std::getline (f, raw)) {
            std::vector<std::string> w;
            try { w = split_config_line (raw); } catch (...) { continue; }
            if (w.empty ()) continue;
            try {
                if (w[0] == "node" && w.size () >= 3)
                    node_names_[Nodeid::parse (w[1]).value ()] = nodename (w[2]);
                else if (w[0] == "remove" && w.size () == 3 && w[1] == "node")
                    removed_names_.insert (Nodeid::parse (w[2]).value ());
                else if (w[0] == "circuit" && w.size () >= 4) {
                    std::string line = trim (raw);
                    line = trim (line.substr (std::string ("circuit").size ()));
                    if (auto h = line.find (" #"); h != std::string::npos)
                        line = trim (line.substr (0, h));
                    circuits_[circname (w[1])] = line;
                } else if (w[0] == "remove" && w.size () == 3 && w[1] == "circuit")
                    removed_circuits_.insert (circname (w[2]));
            } catch (const std::exception &e) {
                DN_WARN ("{}: ignoring \"{}\": {}", overlay_, trim (raw), e.what ());
            }
        }
    }
    if (std::ifstream f (users_); f) {
        std::string raw;
        while (std::getline (f, raw)) {
            if (auto h = raw.find ('#'); h != std::string::npos) raw.erase (h);
            std::istringstream in (raw);
            ShareUser u;
            std::string access;
            if (!(in >> u.name >> u.hash >> u.directory >> access)) continue;
            u.name = upper (u.name);
            u.writable = access == "rw";
            share_users_.push_back (std::move (u));
        }
    }
}

std::string LiveConfig::save_overlay ()
{
    std::ostringstream o;
    o << "# web.conf -- changes made on the web configuration pages.\n"
         "#\n"
         "# decnetd writes this file; it is read after the main configuration\n"
         "# and wins over it.  Edits by hand are kept only until the next\n"
         "# change on the web.\n";
    if (!node_names_.empty () || !removed_names_.empty ()) o << "\n";
    for (const auto &[id, name] : node_names_)
        o << "node " << Nodeid (id).str () << " " << name << "\n";
    for (std::uint16_t id : removed_names_)
        o << "remove node " << Nodeid (id).str () << "\n";
    if (!circuits_.empty () || !removed_circuits_.empty ()) o << "\n";
    for (const auto &[name, line] : circuits_)
        o << "circuit " << line << "\n";
    for (const std::string &name : removed_circuits_)
        o << "remove circuit " << name << "\n";
    return write_file_atomic (overlay_, o.str (), 0644);
}

std::string LiveConfig::save_users ()
{
    std::ostringstream o;
    o << "# fal-web.users -- file-share users added on the web configuration\n"
         "# pages.  decnetd writes this file; dnfal reads it after the share's\n"
         "# own users file, so a user there wins over one here.\n"
         "#\n"
         "# user    password hash    directory    access\n";
    for (const ShareUser &u : share_users_)
        o << u.name << " " << u.hash << " " << u.directory << " "
          << (u.writable ? "rw" : "ro") << "\n";
    // Password hashes: readable by decnetd's user only.
    return write_file_atomic (users_, o.str (), 0600);
}

// ------------------------------------------------------------ node names

std::string LiveConfig::set_node_name (const std::string &address,
                                       const std::string &name)
{
    Nodeid id;
    std::string n;
    try {
        id = Nodeid::parse (trim (address));
        n = nodename (trim (name));
    } catch (const std::exception &e) {
        return e.what ();
    }
    if (!id) return "no such node address";
    std::string pend;
    std::string why = node_->set_operator_name (id, n);
    if (!why.empty ()) {
        // This node's own name is read once, at start.
        if (id != node_->nicenode ().id) return why;
        pend = "this node's name becomes " + n + " when decnetd restarts";
    }
    // Names are unique: the record gives this one to this address only.
    for (auto it = node_names_.begin (); it != node_names_.end ();)
        it = (it->second == n && it->first != id.value ())
           ? node_names_.erase (it) : std::next (it);
    node_names_[id.value ()] = n;
    removed_names_.erase (id.value ());
    std::string err;
    if (main_mode_) {
        MainFile f (main_path_);
        if ((err = f.load ()).empty ()) {
            f.set_node_name (id, n);
            err = f.save (backup_path ());
        }
    } else {
        err = save_overlay ();
    }
    if (!err.empty ()) return err;
    if (!pend.empty ()) pending_.push_back (pend);
    DN_INFO ("web configuration: node {} is now {}", id.str (), n);
    return {};
}

std::string LiveConfig::remove_node_name (const std::string &address)
{
    Nodeid id;
    try { id = Nodeid::parse (trim (address)); }
    catch (const std::exception &e) { return e.what (); }
    if (std::string why = node_->clear_operator_name (id); !why.empty ())
        return why;
    node_names_.erase (id.value ());
    std::string err;
    if (main_mode_) {
        MainFile f (main_path_);
        if ((err = f.load ()).empty ()) {
            f.remove_node_name (id);
            err = f.save (backup_path ());
        }
    } else {
        removed_names_.insert (id.value ());
        err = save_overlay ();
    }
    if (!err.empty ()) return err;
    DN_INFO ("web configuration: node {} no longer has a name", id.str ());
    return {};
}

// -------------------------------------------------------------- circuits

bool LiveConfig::live_capable (const std::string &type,
                               const std::string &device) const
{
    (void) device;
    // Everything a router can have; an endnode has its one circuit, fixed.
    datalink::DatalinkLayer *dll = node_->datalink ();
    if (!dll || !dll->dynamic_owner ()) return false;
    return type == "Multinet" || type == "Ethernet" || type == "DDCMP";
}

std::string LiveConfig::describe (const std::string &name) const
{
    auto it = described_.find (name);
    return it == described_.end () ? std::string () : it->second;
}

std::string LiveConfig::circuit_origin (const std::string &name) const
{
    if (circuits_.count (name)) return "web";
    if (main_circuits_.count (name)) return "config";
    return {};
}

std::set<std::string> LiveConfig::circuit_names () const
{
    std::set<std::string> out = main_circuits_;
    for (const auto &[n, line] : circuits_) out.insert (n);
    for (const std::string &n : removed_circuits_) out.erase (n);
    return out;
}

std::string LiveConfig::tls_server () const
{
    datalink::DatalinkLayer *dll = node_->datalink ();
    for (const std::string &n : circuit_names ()) {
        // Lines may share a name, and describe knows only the last.
        if (dll)
            for (const datalink::MultinetServer *srv : dll->servers (n))
                if (srv->shares_https ()) return n;
        const std::string how = describe (n);
        if (how.find (":server") != std::string::npos
            && how.find ("--tls") != std::string::npos) return n;
    }
    return {};
}

std::string LiveConfig::start_circuit (const CircuitConfig &c)
{
    datalink::DatalinkLayer *dll = node_->datalink ();
    routing::BaseRouter *router = node_->routing ();
    if (c.type == "Multinet" && datalink::is_multinet_server (c.device)) {
        if (std::string why = dll->add_server (c); !why.empty ()) return why;
        return {};
    }
    std::unique_ptr<datalink::Datalink> dl = datalink::DatalinkLayer::create (dll, c);
    if (!dl) return "could not make that circuit; see the log";
    datalink::Datalink *raw = dl.get ();
    if (auto *bc = dynamic_cast<datalink::BcDatalink *> (raw)) {
        // Every port first, then open: the receive thread reads the port
        // list without a lock, and pcap's filter is made from it.
        dll->add_circuit (std::move (dl));
        if (!router->add_lan_circuit (c, bc)) {
            dll->remove_circuit (c.name);       // never opened
            return "could not start that circuit; see the log";
        }
        if (c.mop && node_->mop ()) node_->mop ()->add_circuit (c.name, bc);
        bc->open ();
        auto *eth = dynamic_cast<datalink::Ethernet *> (bc);
        if (eth && !eth->is_open ()) {
            stop_circuit (c.name);
            return "could not open " + c.device + "; see the log";
        }
        return {};
    }
    dll->add_circuit (std::move (dl));
    if (!dll->dynamic_owner ()->add_dynamic_circuit (c, raw)) {
        dll->remove_circuit (c.name);           // nothing started yet
        return "could not start that circuit; see the log";
    }
    return {};
}

std::string LiveConfig::stop_circuit (const std::string &name)
{
    datalink::DatalinkLayer *dll = node_->datalink ();
    routing::BaseRouter *router = node_->routing ();
    if (!dll || !router || !dll->dynamic_owner ()) return "not on an end node";

    // A Multinet server line: its listener, and every circuit it made.
    if (auto servers = dll->servers (name); !servers.empty ()) {
        for (datalink::MultinetServer *srv : servers) {
            for (const std::string &c : std::set<std::string> (srv->live_circuits ())) {
                if (auto *p = dynamic_cast<datalink::PtpDatalink *> (dll->circuit (c)))
                    p->retire_link ();
                dll->dynamic_owner ()->retire_dynamic_circuit (c, dll->remove_circuit (c));
            }
            router->bury (dll->remove_server (srv));
        }
        return {};
    }
    datalink::Datalink *dl = dll->circuit (name);
    if (!dl) return {};                         // not running: nothing to stop
    if (auto *bc = dynamic_cast<datalink::BcDatalink *> (dl)) {
        // MOP first, then the routing circuit, which says goodbye while the
        // link is still open; then close the link.  All kept a while.
        if (node_->mop ())
            if (auto mc = node_->mop ()->remove_circuit (name)) router->bury (std::move (mc));
        std::unique_ptr<datalink::Datalink> owned = dll->remove_circuit (name);
        router->retire_lan_circuit (name, std::move (owned));
        bc->close ();
        return {};
    }
    if (dynamic_cast<datalink::AcceptedMultinet *> (dl))
        return name + " is a connection to a Multinet server; it goes when the "
               "caller disconnects";
    if (auto *ptp = dynamic_cast<datalink::PtpDatalink *> (dl)) {
        // Stop the link first, so nothing more arrives from it, then take
        // the routing circuit and its neighbour down and bury both.
        ptp->retire_link ();
        dll->dynamic_owner ()->retire_dynamic_circuit (name, dll->remove_circuit (name));
        return {};
    }
    return "cannot remove that kind of circuit while running";
}

bool LiveConfig::endnode () const
{
    const auto &r = node_->config ().routing ();
    return r && r->type == NodeType::endnode;
}

bool LiveConfig::full () const
{
    if (!endnode ()) return false;
    if (!circuits_.empty ()) return true;
    for (const std::string &n : main_circuits_)
        if (!removed_circuits_.count (n)) return true;
    return false;
}

std::string LiveConfig::add_circuit (const std::string &text)
{
    CircuitConfig c;
    std::string line = trim (text);
    try {
        // With this node's HTTPS port, which a TLS server line takes.
        const unsigned https = node_->config ().https_port ();
        std::string head = https ? "http --https-port " + std::to_string (https) + "\n"
                                 : std::string ();
        Config probe = Config::from_string (head + "circuit " + line, "web");
        if (probe.circuits ().size () != 1) return "not a circuit";
        c = probe.circuits ().front ();
        if (c.type == "Multinet") datalink::MultinetDevice::from (c);
    } catch (const std::exception &e) {
        std::string why = e.what ();
        if (why.rfind ("web:", 0) == 0)
            if (auto sp = why.find (": "); sp != std::string::npos) why.erase (0, sp + 2);
        return why;
    }
    if (c.type != "Multinet" && c.type != "Ethernet" && c.type != "DDCMP")
        return "circuit type must be Multinet, Ethernet or DDCMP";

    datalink::DatalinkLayer *dll = node_->datalink ();
    routing::BaseRouter *router = node_->routing ();
    const bool server = c.type == "Multinet" && datalink::is_multinet_server (c.device);
    bool running = (dll && dll->circuit (c.name))
                || (router && (router->circuit (c.name) || router->lan_circuit (c.name)));
    bool configured = main_circuits_.count (c.name) && !removed_circuits_.count (c.name);
    // Server lines may share a name; anything else may not.
    if (!server && (running || configured || circuits_.count (c.name)))
        return "there is already a circuit " + c.name;
    if (server && (running || (configured && (!dll || dll->servers (c.name).empty ()))))
        return "there is already a circuit " + c.name;

    // Two would stop an endnode from starting next time.
    if (full ())
        return "this node is an endnode, which has one connection: remove the one it has "
               "first, or make it a router";
    if (server && endnode ())
        return "this node is an endnode, and only a router can take connections from others";
    if (server && c.tls)
        if (std::string n = tls_server (); !n.empty ())
            return "this node takes incoming TLS connections already: circuit " + n;

    std::string pend;
    if (live_capable (c.type, c.device)) {
        if (std::string why = start_circuit (c); !why.empty ()) return why;
    } else {
        pend = "circuit " + c.name + " is added when decnetd restarts";
    }

    // Normalise the name in the saved line.
    std::size_t sp = line.find_first_of (" \t");
    std::string saved = c.name + (sp == std::string::npos ? "" : line.substr (sp));
    described_[c.name] = trim (sp == std::string::npos ? std::string () : line.substr (sp));
    std::string err;
    if (main_mode_) {
        MainFile f (main_path_);
        if ((err = f.load ()).empty ()) {
            f.add_circuit (saved);
            err = f.save (backup_path ());
        }
        if (err.empty ()) main_circuits_.insert (c.name);
    } else {
        circuits_[c.name] = saved;
        removed_circuits_.erase (c.name);
        err = save_overlay ();
    }
    if (!err.empty ()) return err;
    if (!pend.empty ()) pending_.push_back (pend);
    DN_INFO ("web configuration: circuit {} added{}", c.name,
             pend.empty () ? "" : " (on restart)");
    return {};
}

std::string LiveConfig::remove_circuit (const std::string &raw_name)
{
    std::string name;
    try { name = circname (trim (raw_name)); }
    catch (const std::exception &e) { return e.what (); }

    const std::string origin = circuit_origin (name);
    datalink::DatalinkLayer *dll = node_->datalink ();
    if (origin.empty ()) {
        if (dll && dll->circuit (name))
            return name + " is a connection to a Multinet server; it goes when "
                   "the caller disconnects";
        return "there is no circuit " + name;
    }
    if (origin == "config" && removed_circuits_.count (name))
        return name + " is already removed; it goes when decnetd restarts";

    std::string pend;
    if (dll && dll->dynamic_owner ()) {
        if (std::string why = stop_circuit (name); !why.empty ()) return why;
    } else {
        pend = "circuit " + name + " is removed when decnetd restarts";
    }

    std::string err;
    if (main_mode_) {
        MainFile f (main_path_);
        if ((err = f.load ()).empty ()) {
            f.remove_circuit (name);
            err = f.save (backup_path ());
        }
        if (err.empty ()) main_circuits_.erase (name);
    } else {
        if (origin == "web") circuits_.erase (name);
        if (main_circuits_.count (name)) removed_circuits_.insert (name);
        err = save_overlay ();
    }
    if (!err.empty ()) return err;
    described_.erase (name);
    if (!pend.empty ()) pending_.push_back (pend);
    DN_INFO ("web configuration: circuit {} removed{}", name,
             pend.empty () ? "" : " (on restart)");
    return {};
}

// ------------------------------------------------------ file-share users

std::string LiveConfig::add_share_user (const std::string &raw_name,
                                        const std::string &password,
                                        const std::string &raw_dir,
                                        bool writable,
                                        const std::string &configured,
                                        const std::string &root)
{
    std::string name = upper (trim (raw_name));
    if (name.empty () || name.size () > 12)
        return "a user name is 1 to 12 letters, digits, $ or _";
    for (char c : name)
        if (!std::isalnum (static_cast<unsigned char> (c)) && c != '$' && c != '_')
            return "a user name is 1 to 12 letters, digits, $ or _";
    if (password.empty ()) return "a user needs a password";
    if (password.size () > 128) return "that password is too long";

    std::string dir = trim (raw_dir);
    if (dir.empty ()) dir = ".";
    if (dir[0] == '/' || dir.find ("..") != std::string::npos)
        return "the directory must be inside the share, without \"..\"";
    for (char c : dir)
        if (std::isspace (static_cast<unsigned char> (c)) || c == '#')
            return "the directory may not contain spaces or #";
    std::error_code ec;
    if (!std::filesystem::is_directory (std::filesystem::path (root) / dir, ec))
        return "there is no directory " + dir + " in the share";

    for (const ShareUser &u : share_users_)
        if (u.name == name) return "there is already a user " + name;
    // The share's own file wins over this one, so a name it has would be
    // a user who could never log in with the password given here.
    if (!configured.empty ()) {
        try {
            const dap::FalUsers cfg = dap::FalUsers::load (configured, root);
            for (const dap::FalUser &u : cfg.users ())
                if (upper (u.name) == name)
                    return name + " is in the share's own users file already";
        } catch (const std::exception &e) {
            return std::string ("cannot read the share's users file: ") + e.what ();
        }
    }

    std::string hash = dap::hash_password (password);
    if (hash.empty () || hash.size () < 13) return "could not hash that password";
    share_users_.push_back ({ name, hash, dir, writable });
    if (std::string err = save_users (); !err.empty ()) {
        share_users_.pop_back ();
        return err;
    }
    DN_INFO ("web configuration: file-share user {} added ({}, {})", name, dir,
             writable ? "read and write" : "read only");
    return {};
}

std::string LiveConfig::remove_share_user (const std::string &raw_name)
{
    std::string name = upper (trim (raw_name));
    auto it = std::find_if (share_users_.begin (), share_users_.end (),
                            [&] (const ShareUser &u) { return u.name == name; });
    if (it == share_users_.end ()) return "there is no web user " + name;
    ShareUser gone = *it;
    share_users_.erase (it);
    if (std::string err = save_users (); !err.empty ()) {
        share_users_.push_back (gone);
        return err;
    }
    DN_INFO ("web configuration: file-share user {} removed", name);
    return {};
}

// --------------------------------------------------------------- restart

std::string request_restart ()
{
#ifdef _WIN32
    return "restarting decnetd is not supported on Windows";
#else
    restart_flag.store (true);
    // main waits for SIGTERM with sigwait; a pending blocked signal wakes
    // it, and it stops the node cleanly.
    ::kill (::getpid (), SIGTERM);
    return {};
#endif
}

std::string LiveConfig::restart ()
{
    DN_INFO ("web configuration: restart requested");
    node_->restart_process ();
    return {};
}

}   // namespace decnet
