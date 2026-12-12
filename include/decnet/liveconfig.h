// decnet/liveconfig.h -- changing the running node, and remembering it.
//
// The web configuration pages change the node while it runs: node names,
// file-share users, circuits.  Each change is applied to the node at once
// where that can be done safely, and saved where it survives a restart:
//
//   - <state>/web.conf, the overlay: node, circuit and "remove" lines that
//     Config::load_overlay applies over the main configuration file, which
//     is never written.
//   - <state>/fal-web.users: file-share users added on the web, in the
//     format of a dnfal users file.  dnfal reads it after the configured
//     users file (Config::finish_web), on every connection.
//
// What cannot be changed live -- an Ethernet circuit, a Multinet server
// line, this node's own name -- is saved and listed as waiting for a
// restart, which restart () brings about.
//
// Node thread only, like everything that touches the layers.

#ifndef DECNET_LIVECONFIG_H
#define DECNET_LIVECONFIG_H

#include "decnet/common/types.h"

#include <map>
#include <set>
#include <string>
#include <vector>

namespace decnet {

class Node;
struct CircuitConfig;

class LiveConfig {
public:
    explicit LiveConfig (Node *node);

    // ------------------------------------------------------- node names

    // Names the overlay gives, and addresses whose configured name it
    // takes away.
    const std::map<std::uint16_t, std::string> &node_names () const noexcept
    { return node_names_; }
    const std::set<std::uint16_t> &removed_names () const noexcept
    { return removed_names_; }

    // Each returns an empty string when done, or why not.
    std::string set_node_name (const std::string &address,
                               const std::string &name);
    std::string remove_node_name (const std::string &address);

    // --------------------------------------------------------- circuits

    // Circuit lines the overlay adds (name -> the line, without "circuit"),
    // and configured circuits it removes.
    const std::map<std::string, std::string> &circuits () const noexcept
    { return circuits_; }
    const std::set<std::string> &removed_circuits () const noexcept
    { return removed_circuits_; }

    // Can this circuit be added or removed without a restart?
    bool live_capable (const std::string &type, const std::string &device) const;

    // Is this an endnode that has its one circuit, so cannot have another?
    bool full () const;
    bool endnode () const;

    // line is a circuit line without "circuit": "NAME TYPE DEVICE [opts]".
    std::string add_circuit (const std::string &line);
    std::string remove_circuit (const std::string &name);

    // Where a running circuit came from: "config", "web", or "" for one
    // the node made itself (a Multinet server's connection).
    std::string circuit_origin (const std::string &name) const;
    // Every circuit line there is, from either file, less what was removed.
    // With server lines, which are not circuits of the routing layer.
    std::set<std::string> circuit_names () const;
    // The line taking Multinet over TLS callers, or empty.  One is enough:
    // they all come in on the HTTPS port.
    std::string tls_server () const;

    // A circuit's type, device and options as configured, or empty if the
    // configuration has no line for it.
    std::string describe (const std::string &name) const;

    // ----------------------------------------------- file-share users

    struct ShareUser {
        std::string name;               // upper case
        std::string hash;               // crypt(3); never shown
        std::string directory;          // as entered: relative to the root
        bool        writable = false;
    };
    const std::vector<ShareUser> &share_users () const noexcept
    { return share_users_; }

    // configured is the share's own users file, whose names may not be
    // reused here.
    std::string add_share_user (const std::string &name,
                                const std::string &password,
                                const std::string &directory, bool writable,
                                const std::string &configured,
                                const std::string &root);
    std::string remove_share_user (const std::string &name);

    // ---------------------------------------------------------- restart

    // Changes saved but waiting for decnetd to restart.
    const std::vector<std::string> &pending () const noexcept
    { return pending_; }

    // Stop decnetd so that its service manager starts it again, with the
    // overlay applied.  Returns why not, if it cannot.
    std::string restart ();

    const std::string &overlay_path () const noexcept { return overlay_; }
    const std::string &users_path () const noexcept { return users_; }

    // Where changes are saved: the main file (http --write-config, when
    // decnetd may write it) or the overlay.  why_not_main says why the
    // main file was asked for but is not used.
    bool writes_main () const noexcept { return main_mode_; }
    // The main file as it was before the last change, in main mode.
    std::string previous_path () const { return main_mode_ ? backup_path () : std::string (); }
    std::string saved_in () const;
    const std::string &why_not_main () const noexcept { return main_why_; }

private:
    std::string backup_path () const;
    // Bring a circuit up, or take one down, in the running node.
    std::string start_circuit (const CircuitConfig &c);
    std::string stop_circuit (const std::string &name);
    void load ();
    std::string save_overlay ();
    std::string save_users ();

    Node        *node_;
    std::string  overlay_, users_;

    std::map<std::uint16_t, std::string> node_names_;
    std::set<std::uint16_t>              removed_names_;
    std::map<std::string, std::string>   circuits_;
    std::set<std::string>                removed_circuits_;
    std::set<std::string>                main_circuits_;    // from the main file
    std::map<std::string, std::string>   described_;        // name -> type, device...
    std::vector<ShareUser>               share_users_;
    std::vector<std::string>             pending_;
    bool                                 main_mode_ = false;
    std::string                          main_path_, main_why_;
};

// Set once a restart has been asked for: decnetd's main then exits with
// restart_exit_code, which a service manager restarting on failure (as
// the installer's unit does) takes as a reason to start it again.
bool restart_requested () noexcept;
// Ask for that restart: set the flag and wake main.  Returns why not.
std::string request_restart ();
inline constexpr int restart_exit_code = 75;

// Write text to path through a temporary file and a rename, so a reader
// never sees half a file.  mode is the new file's permissions.  Returns
// why not, or empty.
std::string write_file_atomic (const std::string &path,
                               const std::string &text, unsigned mode);

}   // namespace decnet

#endif  // DECNET_LIVECONFIG_H
