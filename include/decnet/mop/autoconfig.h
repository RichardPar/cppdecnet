// decnet/mop/autoconfig.h -- MOP AUTOCONFIG: Phase IV addresses handed out
// by MOP load.
//
// A station on the LAN asks for the program CONFIG_xxxx by MOP load
// (protocol 60-01), xxxx being its present address as four hex digits of
// the 16-bit address (29.150 is 7496), or FFFF for none.  This node, as
// load server, makes the file on the spot: the address it is to have, from
// a range set on the web MOP tab, leased to the station's MAC address
// until an expiry (or never).  Asking again with its address renews the
// lease, but only from the MAC address that goes with that address
// (AA-00-04-00-xx-xx): the MAC and the Phase IV address must match.  With
// FFFF, a station that has a lease gets it back.  A station not given the
// address it asked for gets another, and the file says CHANGED.
//
// The settings and the leases are kept in <state>/mop-autoconfig:
//
//     settings enabled 29.160-29.199 604800      (or disabled; never)
//     lease 08-00-2b-12-34-56 29.160 1797465600 1796860800 1796860800 file
//
// a lease being MAC, address, expiry (0 for never), granted and renewed,
// in seconds since 1970, and how the station was last sent it: file,
// parameters (a DEC Parameter Load), decnet (the ADDRESS object), or - if it has not said it got it.
//
// Built only with DN_WITH_MOPAUTO (make MOPAUTO=yes).  Node thread only.

#ifndef DECNET_MOP_AUTOCONFIG_H
#define DECNET_MOP_AUTOCONFIG_H

#ifdef DN_WITH_MOPAUTO

#include "decnet/common/types.h"

#include <functional>
#include <optional>
#include <string>
#include <vector>

namespace decnet::mop {

struct AutoConfigSettings {
    bool      enabled = false;
    Nodeid    first, last;              // in one area; none until set
    long long lease = 7 * 24 * 3600;    // seconds; 0 is never

    bool has_range () const noexcept { return static_cast<bool> (first); }
    bool in_range (Nodeid a) const noexcept
    {
        return has_range () && a.area () == first.area ()
            && a.tid () >= first.tid () && a.tid () <= last.tid ();
    }
};

// How a station was sent its address.
enum class LoadKind { unknown, file, parameters, decnet };

struct Lease {
    Macaddr   mac;                      // the station's own, when first given
    Nodeid    address;
    long long expires = 0;              // 0: never
    long long granted = 0, renewed = 0;
    LoadKind  loaded = LoadKind::unknown;   // the last load it finished

    bool live (long long now) const noexcept { return expires == 0 || expires > now; }
};

// What the program name asked for: whether it is a CONFIG_xxxx name at
// all, and the address it gave (none for FFFF).
struct ConfigRequest {
    bool                  ok = false;
    std::optional<Nodeid> current;
};

class AutoConfig {
public:
    // What the node knows of the network.  in_use: is the address taken by
    // something a lease does not account for (an adjacency, a node name)?
    // self: this node's own address, never given out.
    struct Hooks {
        std::function<bool (Nodeid)> in_use;
        std::function<Nodeid ()>     self;
    };

    AutoConfig (std::string path, Hooks hooks = {});

    const AutoConfigSettings &settings () const noexcept { return settings_; }
    const std::vector<Lease> &leases () const noexcept { return leases_; }

    // Each returns empty when done and saved, or why not.
    std::string set_settings (const AutoConfigSettings &s);
    std::string set_enabled (bool on);
    std::string release (Macaddr mac);

    // The lease for a station at from asking with current: renewed, or
    // newly given.  Nothing, and why set, if none can be given.
    std::optional<Lease> allocate (Macaddr from, std::optional<Nodeid> current,
                                   std::string &why, long long now = clock ());
    // The station on address has all of what it was sent.
    void loaded (Nodeid address, LoadKind how);
    // The same for a system already on DECnet, at present on address at,
    // whose hardware address is hw: the ADDRESS object.  The address it is
    // on does not count unless it is leased to it.
    std::optional<Lease> allocate_to (Macaddr hw, Nodeid at, std::string &why,
                                      long long now = clock ());
    // Could allocate give one?  For deciding whether to volunteer; changes
    // nothing.
    bool can_allocate (Macaddr from, std::optional<Nodeid> current,
                       long long now = clock ()) const;

    // Addresses in the range no live lease, nor anything else, has.
    std::size_t free_count (long long now = clock ()) const;
    std::size_t range_size () const noexcept;

    // "CONFIG_74A0" (any case) asks for a config; anything else is not one.
    static ConfigRequest parse_program (const std::string &name);
    // "CONFIG_74A0", or "CONFIG_FFFF" for none.
    static std::string program_name (std::optional<Nodeid> current);
    // A range as typed: "29.160-29.199", "29.160-199" or "29.5".
    static std::string parse_range (const std::string &text, Nodeid &first, Nodeid &last);
    // The file a station is sent.  name is the address's node name, if
    // any; asked, the address the station asked for, which if it is not the
    // one given adds a CHANGED line.
    static std::string file_text (const Lease &l, const std::string &name,
                                  Nodeid server, const std::string &server_name,
                                  std::optional<Nodeid> asked = std::nullopt);
    // A time as the file and the pages give it: "2026-12-18T21:00:00Z".
    static std::string iso_time (long long t);

    static long long clock ();

private:
    // Where allocate would put from, and the lease it would replace; no
    // change made.
    struct Plan {
        Nodeid address;
        int    renew = -1;              // index of the lease renewed, or -1
    };
    std::optional<Plan> plan (Macaddr from, std::optional<Nodeid> current,
                              long long now, std::string &why) const;
    bool free_for (Nodeid a, Macaddr from, long long now, bool claimed) const;
    int lease_on (Nodeid a) const;
    int lease_of (Macaddr m) const;
    std::string save ();

    std::string             path_;
    Hooks                   hooks_;
    AutoConfigSettings      settings_;
    std::vector<Lease>      leases_;
};

}   // namespace decnet::mop

#endif  // DN_WITH_MOPAUTO

#endif  // DECNET_MOP_AUTOCONFIG_H
