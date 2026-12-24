// decnet/config.h -- the configuration file.
//
// Port of config.py.  Each line is a command followed by Unix style
// options.  The syntax is the same as PyDECnet's, parsed by a small option
// parser here instead of argparse.
//
//     circuit eth-0 Ethernet tap:/dev/tap0 --console Plugh
//     routing 9.54 --type l2router
//     node 9.54 SAMPLE
//     http --http-port 8102 --https-port 8443
//     api /tmp/decnetapi.sock --mode 660

#ifndef DECNET_CONFIG_H
#define DECNET_CONFIG_H

#include "decnet/common/types.h"

#include <map>
#include <optional>
#include <string>
#include <vector>

namespace decnet {

// One parsed configuration line, before a layer interprets it.
struct ConfigLine {
    std::string                                  command;   // "circuit"
    std::vector<std::string>                     positional;
    std::map<std::string, std::vector<std::string>> options; // "--console"
    std::string                                  source;    // file:line
};

// circuit <name> <type> <device> [options]
struct CircuitConfig {
    std::string name;
    std::string type;        // Ethernet, Multinet, DDCMP, GRE
    std::string device;
    unsigned    cost = 4;
    unsigned    t1 = 0;
    unsigned    t3 = 0;
    bool        mop = false;
    bool        random_address = false;
    // Broadcast circuits only: the designated router election priority and
    // the size of the router table.  Ports of --priority and --nr.
    unsigned    priority = 0;
    unsigned    maxrouters = 0;
    std::string console;
    std::string verify;
    // Multinet server mode (host:port:server) and Ethernet vxlan: only:
    // how many connections or VXLAN peers may be live at once (--max), and
    // which hosts may connect (--allow, comma separated, may be repeated;
    // empty means any).
    unsigned    max_connections = 16;
    std::vector<std::string> allow;
    // Multinet over TLS, with another cppdecnet (--tls).  A connect circuit
    // gives the other node's key fingerprint (--tls-peer SHA256:...) and a
    // token from one of its web accounts (--token); a server line checks
    // the tokens callers give against its own accounts, and makes a
    // circuit for each (MUL-0, MUL-1, ...).
    bool        tls = false;
    std::string tls_peer;
    std::string token;
    // A connect circuit with --tls --websocket goes as a WebSocket to
    // https://host/multinet, which a web proxy such as a Cloudflare tunnel
    // passes on.  Then --tls-peer may be left out: the certificate must be
    // one a browser would take for that name.  Server lines need nothing:
    // they take WebSocket callers too.
    bool        websocket = false;
    // Set on the circuits a Multinet server makes, not from the config:
    // send our routing init only once the neighbour's has been accepted,
    // so a neighbour that is refused never sees us as up.
    bool        wait_for_init = false;
    ConfigLine  raw;
};

// routing <id> --type <type> ...
struct RoutingConfig {
    Nodeid   id;
    NodeType type = NodeType::l2router;
    unsigned maxnodes = 1023;
    unsigned maxarea = 63;
    unsigned maxhops = 16;
    unsigned maxcost = 1022;
    unsigned maxvisits = 32;
    // The same limits for the area routing table.  Ports of --amaxhops and
    // --amaxcost, whose defaults differ from the level 1 ones.
    unsigned amaxhops = 16;
    unsigned amaxcost = 128;
    unsigned t1 = 600;
    unsigned bct1 = 10;
    // --routers-only: take no endnode as a neighbour, on any circuit.  For
    // a backbone that only routers connect to.  An extension.
    bool     routers_only = false;
};

// node <id> <name> [--inbound-verification x] [--outbound-verification y]
struct NodeConfig {
    Nodeid      id;
    std::string name;
    std::string inbound_verification;
    std::string outbound_verification;

    // True when this entry came from a fetched list rather than from the
    // configuration itself.  A later refresh may replace such a name; a
    // name the operator wrote is left alone.
    bool        from_source = false;
};

// node @<url> [--cache FILE] [--refresh SECONDS]
//
// A node name list fetched over HTTP rather than read from a file.  The
// cache is what the configuration actually loads, so the node starts with
// whatever names it had last time even when the fetch fails or the network
// is down; the fetch happens in the background and rewrites the cache.
struct NodeSourceConfig {
    std::string url;
    std::string cache;
    // How often to re-fetch.  The list changes by a couple of dozen entries
    // a year, so the default is weekly; a refresh whose validator still
    // matches costs one small exchange and no rewrite.  Zero fetches once
    // at startup only.
    unsigned    refresh = 604800;
};

// object --number N --name X --file PROG [--argument A]...
//
// An object run as a separate process.  --module is not supported.
struct ObjectConfig {
    unsigned                 number = 0;
    std::string              name;
    std::string              file;
    std::vector<std::string> arguments;
};

// chost <NAME> --file PROG [--argument A]... [--description TEXT]
//       [--term TYPE]
//
// A local program offered to SET HOST: a CTERM (object 42) connection runs
// it on a pseudo terminal.  With one chost line a connection goes straight
// to the program; with several the user picks one from a menu.  An
// extension: PyDECnet has no CTERM host.
struct ChostConfig {
    std::string              name;          // upper case
    std::string              file;
    std::vector<std::string> arguments;
    std::string              description;
    std::string              term = "vt100";    // $TERM for the program
};

// nsp [--max-connections N] [--qmax N]
struct NspConfig {
    unsigned max_connections = 4095;
    // Unacknowledged data segments allowed in flight at once.
    unsigned qmax = 20;

    // NSP retransmission timing.  The timer follows the measured round trip
    // time to each node.
    //
    // weight: each measurement contributes 1/(weight+1) to the estimate.
    // delay_factor: the timeout is the estimate multiplied by this.
    unsigned weight = 3;
    double   delay_factor = 2.0;

    // The least a round trip measurement counts as, in seconds.  One second
    // suits DDCMP, where latency grows with packet length; a neighbour on the
    // same Ethernet answers in milliseconds, and the floor is then the whole
    // of the retransmit timeout.  lan_min_delay applies to a node that is a
    // direct adjacency on a broadcast circuit, min_delay to everything else.
    double   min_delay = 1.0;
    double   lan_min_delay = 1.0;

    // How many times a packet is sent before the link is given up on.
    unsigned retransmits = 5;
};

// logging <type> [--sink-node N] [--events E] [--sink-file F] ...
//
// One event sink.  Local sinks are console, file and monitor; a remote sink
// is another node's event logger.  Lines naming the same sink node share
// one connection.
struct LoggingConfig {
    std::string type;            // console, file, monitor
    std::string sink_node;       // empty for a local sink
    std::string sink_username;
    std::string sink_password;
    std::string sink_account;
    std::string sink_file = "events.dat";
    std::string events;          // event list, empty for the default
};

// Where the API socket is when the "api" line names none and $DECNETAPI is
// unset: /tmp/decnetapi.sock, as PyDECnet has it, or decnetapi.sock in the
// temporary directory on Windows.  Clients use it to find the server.
std::string default_api_socket ();

class Config {
public:
    // Read a PyDECnet configuration file.  Throws std::runtime_error with a
    // file:line prefix on a syntax error, as config.py does.
    static Config from_file (const std::string &path);

    // Parse already read text; used by the unit tests.
    static Config from_string (const std::string &text,
                               const std::string &source = "<string>");

    const std::vector<CircuitConfig> &circuits () const noexcept { return circuits_; }
    const std::vector<NodeConfig>    &nodes    () const noexcept { return nodes_; }
    const std::vector<NodeSourceConfig> &node_sources () const noexcept
    { return node_sources_; }

    // node @neighbours [--refresh seconds]: learn names from the network.
    bool learn_names () const noexcept { return learn_names_; }
    unsigned learn_refresh () const noexcept { return learn_refresh_; }
    const std::vector<ObjectConfig>  &objects  () const noexcept { return objects_; }
    const std::vector<ChostConfig>   &chosts   () const noexcept { return chosts_; }
    const std::vector<LoggingConfig> &logging  () const noexcept { return logging_; }
    const NspConfig &nsp () const noexcept { return nsp_; }
    const std::optional<RoutingConfig> &routing () const noexcept { return routing_; }

    const std::string &identification () const noexcept { return identification_; }
    const std::string &node_name () const noexcept { return node_name_; }

    // HTTP port.  Zero means not configured.
    unsigned http_port () const noexcept { return http_port_; }

    // HTTPS: the port (zero for none), and the certificate and key files.
    // Empty files mean a self-signed pair kept in the state directory.
    // --http-port without --https-port gets default_https_port.  With
    // HTTPS, every page needs a signed-in account and plain HTTP only
    // redirects there; the configuration pages are offered only over it.
    static constexpr unsigned default_https_port = 8443;
    unsigned https_port () const noexcept { return https_port_; }
    const std::string &https_cert () const noexcept { return https_cert_; }
    const std::string &https_key () const noexcept { return https_key_; }

    // Where the web configuration keeps what it changes: the overlay file
    // (web.conf), the web accounts, extra file-share users and the
    // self-signed certificate.  /var/lib/decnet unless --state says.
    const std::string &state_dir () const noexcept { return state_dir_; }
    std::string overlay_path () const { return state_dir_ + "/web.conf"; }
    std::string fal_web_users_path () const
    { return state_dir_ + "/fal-web.users"; }

    // What the setup wizard on the web pages chose: routing, node and
    // circuit lines, read only when the main file has no routing line of
    // its own.  The main file is never written, so a node installed with
    // only an http line is set up here.
    std::string setup_path () const { return state_dir_ + "/setup.conf"; }
    // The main file gives this node no address, and the web pages can set
    // it up: the wizard is offered.
    bool needs_setup () const noexcept { return web_config () && !routing_; }
    // The address came from setup_path.
    bool set_up_on_web () const noexcept { return set_up_on_web_; }

    // Networks the first web admin account may be created from, while
    // there is none (--setup-from, CIDR).  Empty means the networks this
    // node's own interfaces are on, and the loopback.
    const std::vector<std::string> &setup_from () const noexcept
    { return setup_from_; }

    // True once web configuration is possible: HTTPS is configured.
    bool web_config () const noexcept { return https_port_ != 0; }

    // areas @FILE: the numbering plan, which country or region each range
    // of addresses is for (decnet/areaplan.h).  Empty without one.
    const std::string &areas_path () const noexcept { return areas_path_; }

    // http --write-config: the web configuration writes its changes into
    // the main configuration file itself (keeping its comments) rather
    // than an overlay, when decnetd may write that file.
    bool write_config () const noexcept { return write_config_; }

    // The file this configuration was read from, if it was (from_file).
    const std::string &main_path () const noexcept { return main_path_; }

    // ---------------------------------------------- MOP AUTOCONFIG client
    //
    // routing mop --type endnode
    // The address comes from a MOP AUTOCONFIG server on an Ethernet circuit
    // with --mop (built with MOPAUTO=yes).  The answer is kept in
    // <state>/mop-address and used from then on, renewed while running.
    // Without one, start on a temporary address in area 63, ask, store the
    // answer and restart on it.  The name is the file's NAME, the one a
    // node line gives the address, or else N<hex address> (N74A0).
    bool mop_client () const noexcept { return mop_client_; }
    bool mop_bootstrapping () const noexcept { return mop_bootstrapping_; }
    std::string mop_address_path () const { return state_dir_ + "/mop-address"; }
    // The hardware address to ask from where a circuit has none of its
    // own, made up once and kept: DEC load servers know a station by it.
    std::string mop_hwaddr_path () const { return state_dir_ + "/mop-hwaddr"; }
    // Take the stored address, or a temporary one.  from_file does this;
    // tests may call it after from_string.
    void finish_mop_client ();

    // ------------------------------------------------------------ DECDHCP
    //
    // Server: dhcp --pool FIRST-LAST [--pool ...] [--bootstrap-area 63]
    // Hands out addresses from the pools to nodes that ask the DECDHCP
    // object with a token made on the web configuration pages.  A node
    // asking has no address yet, so it comes in on a temporary one in the
    // bootstrap area, which may reach only DECDHCP.
    //
    // Client: routing dhcp --type endnode
    //         dhcp --server ADDR --name NAME --token TOKEN
    // Without a stored address, start on a bootstrap address, ask the
    // server, store what it gives (<state>/dhcp-address) and restart.
    struct DhcpPool { Nodeid first, last; };
    const std::vector<DhcpPool> &dhcp_pools () const noexcept { return dhcp_pools_; }
    bool dhcp_server () const noexcept { return !dhcp_pools_.empty (); }
    unsigned dhcp_bootstrap_area () const noexcept { return dhcp_area_; }

    bool dhcp_client () const noexcept { return dhcp_client_; }
    // Starting on a bootstrap address, to ask for a real one.
    bool dhcp_bootstrapping () const noexcept { return dhcp_bootstrapping_; }
    Nodeid dhcp_server_address () const noexcept { return dhcp_server_addr_; }
    const std::string &dhcp_name () const noexcept { return dhcp_name_; }
    const std::string &dhcp_token () const noexcept { return dhcp_token_; }
    // dhcp --hwaddr: what identifies this system, when it has no Ethernet
    // circuit of its own to say.
    const std::string &dhcp_hwaddr () const noexcept { return dhcp_hwaddr_; }
    std::string dhcp_address_path () const { return state_dir_ + "/dhcp-address"; }

    // For a DECDHCP client: take the stored address, or a bootstrap one.
    // from_file does this; tests may call it after from_string.
    void finish_dhcp_client ();

    // Apply an overlay file over what is already loaded: the web
    // configuration's changes.  A node line replaces any entry for the
    // same address or name, a circuit line any circuit of the same name,
    // and "remove node ADDR" and "remove circuit NAME" take one away.
    // A file that is not there is not an error.
    void load_overlay (const std::string &path);

    // Apply the setup wizard's file (setup_path) to a configuration with
    // no routing line.  Only routing, node and circuit lines.  A file that
    // is not there is not an error.
    void load_setup (const std::string &path);

    // After everything is loaded: file-share objects that already check a
    // users file also read the web's own (fal_web_users_path).
    void finish_web ();

    // API socket path and file mode.  An empty path means not configured.
    const std::string &api_socket () const noexcept { return api_socket_; }
    unsigned api_mode () const noexcept { return api_mode_; }

    // api --on-demand: circuits stay down until an API client connects, and
    // go down again api_idle () seconds after the last one has gone.
    bool api_on_demand () const noexcept { return api_on_demand_; }
    unsigned api_idle () const noexcept { return api_idle_; }

    // Lines no layer has claimed.  Kept rather than rejected so PyDECnet
    // configuration files load.
    const std::vector<ConfigLine> &unhandled () const noexcept { return unhandled_; }

private:
    void apply (ConfigLine line);
    // A Multinet --tls server line is on the HTTPS port: check that, and
    // fill the port in where it is left out.
    void finish_tls_servers ();

    // Read a file and apply each of its lines with a component name in
    // front, which is what "node @file" means: the file holds the arguments
    // of a node line, not whole configuration lines.  Port of the prefix
    // argument to config.py's scanconfig.
    void include_prefixed (const std::string &path, const std::string &prefix);

    // Directory of the file being read.  "@file" includes are relative to it,
    // as in config.py.
    std::string base_dir_;

    // Set while reading a fetched list's cache, so the entries it creates
    // are marked as coming from a source rather than from the operator.
    bool        in_source_include_ = false;

    std::vector<CircuitConfig>   circuits_;
    std::vector<NodeConfig>      nodes_;
    std::vector<NodeSourceConfig> node_sources_;
    bool                          learn_names_ = false;
    unsigned                      learn_refresh_ = 3600;
    std::vector<ObjectConfig>    objects_;
    std::vector<ChostConfig>     chosts_;
    std::vector<LoggingConfig>   logging_;
    NspConfig                    nsp_;
    std::optional<RoutingConfig> routing_;
    std::vector<ConfigLine>      unhandled_;
    std::string                  identification_;
    std::string                  node_name_;
    unsigned                     http_port_ = 0;
    unsigned                     https_port_ = 0;
    bool                         https_port_given_ = false;
    std::string                  https_cert_, https_key_;
    std::string                  state_dir_ = "/var/lib/decnet";
    std::vector<std::string>     setup_from_;
    bool                         in_overlay_ = false;
    bool                         set_up_on_web_ = false;
    bool                         write_config_ = false;
    std::string                  main_path_;
    std::string                  areas_path_;
    std::vector<DhcpPool>        dhcp_pools_;
    unsigned                     dhcp_area_ = 63;
    bool                         dhcp_client_ = false;
    bool                         mop_client_ = false;
    bool                         mop_bootstrapping_ = false;
    bool                         dhcp_bootstrapping_ = false;
    Nodeid                       dhcp_server_addr_;
    std::string                  dhcp_name_, dhcp_token_, dhcp_hwaddr_;
    std::string                  api_socket_;
    unsigned                     api_mode_ = 0666;
    bool                         api_on_demand_ = false;
    unsigned                     api_idle_ = 7200;      // two hours
};

// Split a config file line into words, honouring quotes and '#' comments.
// Exposed because the tests exercise it directly.
std::vector<std::string> split_config_line (const std::string &line);

// Turn a word list into a ConfigLine, separating --options from positionals.
ConfigLine parse_config_line (const std::vector<std::string> &words,
                              const std::string &source);

}   // namespace decnet

#endif  // DECNET_CONFIG_H
