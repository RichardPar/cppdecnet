// decnet/dhcp.h -- DECDHCP: handing out node addresses.
//
// Phase IV has no way for a node to get an address: each one must know
// its own before it starts.  DECDHCP fills the gap for cppdecnet nodes,
// in three steps:
//
//   1. A new node (routing dhcp) starts on a temporary address in the
//      bootstrap area, 63.<random>, and dials a Multinet server.  The
//      server lets it in quarantined: it is never routed to or advertised,
//      and it may reach only the DECDHCP object here, and FAL (to copy
//      the helpers from the file share).
//
//   2. It connects to DECDHCP (a named object, "0=DECDHCP") and sends
//
//          REQUEST <name> <token> <hardware address>
//
//      The hardware address (the Ethernet controller's own, as NCP SHOW
//      LINE CHARACTERISTICS gives it) must be given: it identifies the
//      system, which gets one address, the same each time it asks.
//
//      The token was made on the web configuration pages for the person
//      setting the node up.  The server takes the first free address in
//      its pool, gives it the name (saved like any web change) and answers
//
//          OK <address> <name>        or        ERR <why>
//
//      Each token has a pool of its own, inside the configured range: it
//      may give one address per node name from it.  Asking again with a
//      name it already gave gets the same answer.
//
//   3. The new node stores the address (<state>/dhcp-address) and restarts
//      on it.  From then on it is an ordinary node.
//
// Node thread only.
//
// Built in only with DN_WITH_DECDHCP (make DECDHCP=yes, or CMake's
// CPPDECNET_DECDHCP): without it this header declares nothing, and a dhcp
// line or routing dhcp in the configuration is an error.

#ifndef DECNET_DHCP_H
#define DECNET_DHCP_H

#ifdef DN_WITH_DECDHCP

#include "decnet/common/element.h"
#include "decnet/common/timers.h"
#include "decnet/common/types.h"

#include <chrono>
#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace decnet {

class Node;
class LiveConfig;

namespace session { class SessionConnection; }

// The tokens, kept in <state>/dhcp-tokens.  Each is for one person, and
// has a pool of its own inside the configured range: the addresses it may
// give out, one per node name.  Pools of different tokens do not overlap.
// A token is checked against a hash of its secret.  The token itself is
// kept too, so an admin can see it again on the web pages; the file is
// readable by decnetd's user only.
class DhcpTokens {
public:
    struct Given {
        Nodeid      address;
        std::string node;
        std::string hwaddr;             // the system's, if it said: 08-00-2B-...
    };
    struct Token {
        unsigned    id = 0;
        std::string owner;              // who it is for
        std::string created;            // date
        std::string hash;               // of the secret
        std::string token;              // "<id>-<secret>"; empty if made before it was kept
        Nodeid      first, last;        // its pool
        std::vector<Given> given;       // what it has given out
    };

    explicit DhcpTokens (std::string path);

    const std::vector<Token> &all () const noexcept { return tokens_; }

    // A new token for owner, with the pool first..last, as the person types
    // it: "<id>-<secret>".  Empty and why set if it cannot be made.
    // allowed is the configured range the pool must lie inside.
    std::string create (const std::string &owner, Nodeid first, Nodeid last,
                        const std::vector<std::pair<Nodeid, Nodeid>> &allowed,
                        std::string &why);
    std::string revoke (unsigned id);

    // The token this string is, or null.
    Token *check (const std::string &token);
    std::string give (unsigned id, Nodeid address, const std::string &node,
                      const std::string &hwaddr = {});
    // Record a system's hardware address against what a token gave.
    std::string set_hwaddr (unsigned id, Nodeid address, const std::string &hwaddr);

private:
    std::string save ();
    std::string        path_;
    std::vector<Token> tokens_;
    unsigned           next_ = 1;
};

// The DECDHCP object's work.
class DhcpServer {
public:
    DhcpServer (Node *node, LiveConfig *live, DhcpTokens *tokens);

    // Register the DECDHCP object with session control.
    void start ();

    // Answer one request from a node at from.
    std::string request (Nodeid from, const std::string &text);

    // Addresses nobody has (no name, not reachable, not given), in the
    // configured range, or in one token's pool.
    std::vector<Nodeid> free_addresses () const;
    std::vector<Nodeid> free_addresses (const DhcpTokens::Token &t) const;

    // The configured range, as pairs.
    std::vector<std::pair<Nodeid, Nodeid>> allowed () const;

    DhcpTokens &tokens () noexcept { return *tokens_; }
    unsigned bootstrap_area () const;

private:
    bool in_use (Nodeid a) const;

    Node       *node_;
    LiveConfig *live_;
    DhcpTokens *tokens_;
};

// A node asking for its address (routing dhcp, bootstrapping).
class DhcpClient : public Element, public Timer {
public:
    explicit DhcpClient (Node *node);

    void start ();
    void dispatch (Work &) override {}
    void timeout () override;
    Element *timer_owner () noexcept override { return this; }

    // The answer arrived.
    void answered (const std::string &reply);

    // What identifies this system to the server, the first there is: the
    // Ethernet circuit's hardware address, the dhcp line's --hwaddr, one
    // made up before and kept in <state>/dhcp-hwaddr, the host's own
    // network card (Linux), or else one made up now, at random, and kept
    // there for next time.
    std::string system_hwaddr () const;
    void lost ();

private:
    Node *node_;
    bool  asking_ = false;      // a connection is open
    bool  done_ = false;
    std::chrono::steady_clock::time_point started_;
};

// A made-up hardware address, 02-xx-xx-xx-xx-xx style: unicast and
// locally administered, so it is no real board's.
std::string random_hwaddr ();

}   // namespace decnet

#endif  // DN_WITH_DECDHCP

#endif  // DECNET_DHCP_H
