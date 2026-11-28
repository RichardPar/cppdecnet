#include "decnet/liveconfig.h"

#include "decnet/common/logging.h"
#include "decnet/config.h"
#include "decnet/dap/fal_users.h"
#include "decnet/datalink/datalink.h"
#include "decnet/datalink/multinet.h"
#include "decnet/node.h"
#include "decnet/routing/routing.h"
#include "decnet/routing/ptp.h"

#include <algorithm>
#include <atomic>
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

// ------------------------------------------------------------ LiveConfig

LiveConfig::LiveConfig (Node *node)
    : node_ (node),
      overlay_ (node->config ().overlay_path ()),
      users_ (node->config ().fal_web_users_path ())
{
    std::error_code ec;
    std::filesystem::create_directories (node->config ().state_dir (), ec);
    load ();
    // Which running circuits the main file gave: everything the overlay
    // did not add, and whatever it removes.
    for (const CircuitConfig &c : node->config ().circuits ())
        if (!circuits_.count (c.name)) main_circuits_.insert (c.name);
    for (const std::string &n : removed_circuits_) main_circuits_.insert (n);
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
    // Names are unique: the overlay gives this one to this address only.
    for (auto it = node_names_.begin (); it != node_names_.end ();)
        it = (it->second == n && it->first != id.value ())
           ? node_names_.erase (it) : std::next (it);
    node_names_[id.value ()] = n;
    removed_names_.erase (id.value ());
    if (std::string err = save_overlay (); !err.empty ()) return err;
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
    removed_names_.insert (id.value ());
    if (std::string err = save_overlay (); !err.empty ()) return err;
    DN_INFO ("web configuration: node {} no longer has a name", id.str ());
    return {};
}

// -------------------------------------------------------------- circuits

bool LiveConfig::live_capable (const std::string &type,
                               const std::string &device) const
{
    datalink::DatalinkLayer *dll = node_->datalink ();
    if (!dll || !dll->dynamic_owner ()) return false;   // routers only
    // Point to point Multinet links, connect, listen or UDP.  Servers,
    // Ethernet and DDCMP wait for a restart.
    return type == "Multinet" && !datalink::is_multinet_server (device);
}

std::string LiveConfig::circuit_origin (const std::string &name) const
{
    if (circuits_.count (name)) return "web";
    if (main_circuits_.count (name)) return "config";
    return {};
}

std::string LiveConfig::add_circuit (const std::string &text)
{
    CircuitConfig c;
    std::string line = trim (text);
    try {
        Config probe = Config::from_string ("circuit " + line, "web");
        if (probe.circuits ().size () != 1) return "not a circuit";
        c = probe.circuits ().front ();
        if (c.type == "Multinet" && !datalink::is_multinet_server (c.device))
            datalink::MultinetDevice::parse (c.device);   // says what is wrong
    } catch (const std::exception &e) {
        std::string why = e.what ();
        if (why.rfind ("web:1: ", 0) == 0) why.erase (0, 7);
        return why;
    }
    if (c.type != "Multinet" && c.type != "Ethernet" && c.type != "DDCMP")
        return "circuit type must be Multinet, Ethernet or DDCMP";

    datalink::DatalinkLayer *dll = node_->datalink ();
    routing::BaseRouter *router = node_->routing ();
    bool running = (dll && dll->circuit (c.name))
                || (router && (router->circuit (c.name) || router->lan_circuit (c.name)));
    bool configured = main_circuits_.count (c.name) && !removed_circuits_.count (c.name);
    if (running || configured || circuits_.count (c.name))
        return "there is already a circuit " + c.name;

    std::string pend;
    if (live_capable (c.type, c.device)) {
        std::unique_ptr<datalink::Datalink> dl =
            datalink::DatalinkLayer::create (dll, c);
        if (!dl) return "could not make that circuit; see the log";
        datalink::Datalink *raw = dl.get ();
        dll->add_circuit (std::move (dl));
        if (!dll->dynamic_owner ()->add_dynamic_circuit (c, raw)) {
            dll->remove_circuit (c.name);       // nothing started yet
            return "could not start that circuit; see the log";
        }
    } else {
        pend = "circuit " + c.name + " is added when decnetd restarts";
    }

    // Normalise the name in the saved line.
    std::size_t sp = line.find_first_of (" \t");
    circuits_[c.name] = c.name + (sp == std::string::npos ? "" : line.substr (sp));
    removed_circuits_.erase (c.name);
    if (std::string err = save_overlay (); !err.empty ()) return err;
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
    routing::BaseRouter *router = node_->routing ();
    datalink::Datalink *dl = dll ? dll->circuit (name) : nullptr;
    if (origin.empty ()) {
        if (dl) return name + " is a connection to a Multinet server; it goes "
                       "when the caller disconnects";
        return "there is no circuit " + name;
    }
    if (origin == "config" && removed_circuits_.count (name))
        return name + " is already removed; it goes when decnetd restarts";

    std::string pend;
    auto *ptp = dynamic_cast<datalink::PtpDatalink *> (dl);
    bool multinet = dynamic_cast<datalink::Multinet *> (dl)
                 && !dynamic_cast<datalink::AcceptedMultinet *> (dl);
    if (ptp && multinet && router && router->circuit (name)
        && dll->dynamic_owner ()) {
        // Stop the link first, so nothing more arrives from it, then take
        // the routing circuit and its neighbour down and bury both.
        ptp->retire_link ();
        dll->dynamic_owner ()->retire_dynamic_circuit (name,
                                                       dll->remove_circuit (name));
    } else if (dl || (router && router->lan_circuit (name))) {
        pend = "circuit " + name + " is removed when decnetd restarts";
    }

    if (origin == "web") circuits_.erase (name);
    if (main_circuits_.count (name)) removed_circuits_.insert (name);
    if (std::string err = save_overlay (); !err.empty ()) return err;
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

std::string LiveConfig::restart ()
{
#ifdef _WIN32
    return "restarting from the web is not supported on Windows";
#else
    DN_INFO ("web configuration: restart requested");
    restart_flag.store (true);
    // main waits for SIGTERM with sigwait; a pending blocked signal wakes
    // it, and it stops the node cleanly.
    ::kill (::getpid (), SIGTERM);
    return {};
#endif
}

}   // namespace decnet
