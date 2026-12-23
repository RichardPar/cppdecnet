// decnet/http/auth.h -- who may use the web configuration pages.
//
// Web accounts, kept in <state>/web-users, one per line:
//
//     # name    role     password hash   allocation              token
//     RICHARD   system   $y$j9T$...                              token=3f9a:...
//     ALICE     zone     $y$j9T$...      1,2                     token=...
//     BOB       user     $y$j9T$...      1.100-1.200,1.300-1.310 token=...
//
// Each account has a token, for another cppdecnet node to give when it
// connects by Multinet over TLS: the node may then be any the account
// covers (a user's ranges, a zone admin's areas, anything for a system
// account).  The file keeps the token's first four characters, to tell
// tokens apart on the pages, and its SHA-256; the token itself is shown
// once, when it is made.  Accounts from before tokens have none until one
// is made.
//
// Three roles, following how DECnet addresses are handed out:
//
//   system     the whole node: circuits, shares, DECDHCP, restart, every
//              name and every account.
//   zone       a zone admin, for one or more areas (1.*, 2.*): names of
//              nodes in them, and the users whose ranges lie in them,
//              who they may make, remove and allocate.
//   user       one or more ranges of addresses inside an area
//              (1.100-1.200): names of the nodes in them.
//
// Users' ranges never overlap: each address belongs to one user at most.
// Every account may see every page, monitoring and configuration; the
// allocation only limits what it may change.  Lines written before the
// roles were these read "admin" as system and "viewer" as a user with no
// range.
//
// A login makes a session: a random token in a cookie, which the server
// keeps in memory, with a second random token every form must carry back
// (so a page elsewhere cannot make the browser change things).  Sessions
// end on logout, after two hours unused, or after twelve hours.
//
// Node thread only, like the pages that use them.

#ifndef DECNET_HTTP_AUTH_H
#define DECNET_HTTP_AUTH_H

#include "decnet/common/types.h"

#include <chrono>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace decnet::http {

// count random bytes, as hex.  From the system's secure generator.
std::string random_token (std::size_t bytes = 24);

// Compare without stopping at the first difference.
bool same_secret (const std::string &a, const std::string &b) noexcept;

// In order of reach: a higher role may do whatever a lower one may.
enum class Role { user, zone, system };
// As written in the file and in forms: "system", "zone", "user".
const char *role_name (Role r) noexcept;
// As shown on the pages: "System", "Zone admin", "User".
const char *role_title (Role r) noexcept;
// A role as a form or the file gives it, the old names too.
std::optional<Role> parse_role (const std::string &s);

// Addresses first to last, inclusive, in one area.
struct AddressRange {
    Nodeid first, last;
    bool contains (Nodeid a) const noexcept { return first <= a && a <= last; }
    bool overlaps (const AddressRange &o) const noexcept
    { return first <= o.last && o.first <= last; }
    // "1.100-1.200", or "1.5" for one address.
    std::string str () const;
};

struct WebAccount {
    std::string name;                   // upper case
    Role        role = Role::user;
    std::string hash;
    std::vector<unsigned>     areas;    // a zone admin's
    std::vector<AddressRange> ranges;   // a user's
    std::string token_hint;             // the token's first characters
    std::string token_hash;             // its SHA-256, hex; empty if none

    // May this account change things about the node at a?
    bool covers (Nodeid a) const noexcept;
    // Does this account look after other: a system account every other
    // account, a zone admin each user with a range, all of it in the
    // zone admin's areas.
    bool manages (const WebAccount &other) const noexcept;
    // Does r lie inside what this account covers?
    bool covers (const AddressRange &r) const noexcept;
    // As written: "1,2", "1.100-1.200,1.300-1.310", or empty.
    std::string allocation () const;
};

// An allocation as typed for role: areas ("1, 2") for a zone admin,
// ranges for a user ("1.100-1.200, 1.300-310, 1.5"; the last address may
// leave out the area).  Nothing for system.  Empty and why set if it is
// not one.
struct Allocation {
    std::vector<unsigned>     areas;
    std::vector<AddressRange> ranges;
};
Allocation parse_allocation (Role role, const std::string &text, std::string &why);

// An invitation to make an account, with its role and allocation decided
// already: whoever has its code chooses a name (one may be suggested) and
// a password, once, before it expires.  Kept in <state>/web-invites, beside
// web-users, by its code's first characters and SHA-256, like a token:
//
//     # code            role  expires     by       allocation     name
//     3f9a:9c2e...      user  1797465600  ALICE    1.100-1.200    name=BOB
//
// A user's may say pick=N for the allocation: whoever uses it chooses a
// region of the numbering plan (decnet/areaplan.h), and is given N
// addresses there.
struct Invite {
    std::string hint;                   // the code's first characters
    std::string hash;                   // its SHA-256, hex: names it in forms
    Role        role = Role::user;
    std::vector<unsigned>     areas;
    std::vector<AddressRange> ranges;
    std::string by;                     // the account that made it
    std::string name;                   // the account name suggested, or empty
    long long   expires = 0;            // seconds since 1970
    unsigned    pick = 0;               // addresses to give in a region they choose

    // The account it will make, without name or password: for covers,
    // manages and allocation.
    WebAccount as_account () const;
    std::string allocation () const { return as_account ().allocation (); }
};

class WebAccounts {
public:
    // Accounts in path; invites in web-invites in the same directory.
    explicit WebAccounts (std::string path);

    const std::vector<WebAccount> &all () const noexcept { return accounts_; }
    bool empty () const noexcept { return accounts_.empty (); }
    const WebAccount *find (const std::string &name) const;

    // The account if name and password match, else nothing.
    std::optional<WebAccount> check (const std::string &name,
                                     const std::string &password) const;

    // Each returns empty when done and saved, or why not.  A zone admin
    // needs at least one area.  A user's ranges may not overlap another
    // user's.
    // add sets token, if given, to the new account's token.
    std::string add (const std::string &name, const std::string &password,
                     Role role, const Allocation &alloc = {},
                     std::string *token = nullptr);
    std::string remove (const std::string &name);
    std::string set_role (const std::string &name, Role role,
                          const Allocation &alloc = {});
    std::string set_password (const std::string &name,
                              const std::string &password);

    // A new token for account name, replacing any it had.
    std::string new_token (const std::string &name, std::string &token);
    // The account token belongs to, or null.
    const WebAccount *by_token (const std::string &token) const;

    // How many system accounts: the last one may not go.
    std::size_t systems () const;

    // ------------------------------------------------------- invites
    static constexpr long long invite_life = 7 * 24 * 3600;     // seconds, unless said
    static constexpr long long invite_life_max = 30 * 24 * 3600;

    // The invites not yet used, cancelled or expired.
    std::vector<Invite> invites () const;
    // A new invite, made by account by, for role and alloc, suggesting
    // name if not empty: code is set to the code, shown once.  It works for
    // life seconds (at most invite_life_max).  Empty when done and saved,
    // or why not.  Its ranges are held for it: no account or other invite
    // may have them while it waits.
    std::string invite (Role role, const Allocation &alloc, const std::string &by,
                        const std::string &name, std::string &code,
                        long long life = invite_life, unsigned pick = 0);
    // The live invite with this code, or nothing.
    std::optional<Invite> find_invite (const std::string &code) const;
    // The invite whose hash is given goes.
    std::string cancel_invite (const std::string &hash);
    // Use the invite: account name with password, as the invite says.
    // The invite is gone once it has worked.  token as add gives it.
    // chosen is the allocation for one with pick set, needed then.
    std::string accept_invite (const std::string &code, const std::string &name,
                               const std::string &password, std::string *token = nullptr,
                               const Allocation &chosen = {});
    // Is a in no user's ranges, nor held for a live invite?
    bool unallocated (Nodeid a) const;

    // An account name as stored: upper case.
    static std::string normal (const std::string &name);

private:
    std::string save ();
    std::string save_invites ();
    static std::string check_name (const std::string &name);
    static std::string check_password (const std::string &password);
    // Why role and alloc will not do for account name, or empty.  The
    // ranges held by waiting invites count as taken.
    std::string check_allocation (const std::string &name, Role role,
                                  const Allocation &alloc) const;

    std::string             path_;
    std::string             invites_path_;
    std::vector<WebAccount> accounts_;
    std::vector<Invite>     invites_;
};

struct Session {
    std::string token;                  // the cookie
    std::string csrf;                   // what forms carry
    std::string user;
    Role        role = Role::user;
    std::string allocation;             // as WebAccount::allocation says
    std::chrono::steady_clock::time_point created, used;
    // What the last change did, shown once on the page it returns to.
    std::string note, error;
    // A Multinet over TLS circuit line with a token just made, for another
    // node to copy: shown once, like note.
    std::string connect_line;
    // The link to an invite just made, shown once, like connect_line.
    std::string invite_link;
};

class Sessions {
public:
    // A new session for this account.
    const Session &open (const WebAccount &who);
    // The live session with this token, touched, or null.
    Session *find (const std::string &token);
    void close (const std::string &token);
    // When an account goes or changes: its sessions end.
    void close_user (const std::string &user);

    static constexpr auto idle_limit = std::chrono::hours (2);
    static constexpr auto life_limit = std::chrono::hours (12);

private:
    void sweep ();
    std::map<std::string, Session> by_token_;
};

// Failed logins by client address: after five within ten minutes, that
// address may not try again for five minutes.
// Failed logins, counted for one account name from one address.  Many
// people may share an address (CGNAT, an office, a Cloudflare tunnel's
// visitors from one network), so an address is never locked out as a
// whole: five failures for an account lock out further tries at that
// account from that address, and nobody else.
class LoginThrottle {
public:
    bool allowed (const std::string &addr, const std::string &account);
    void failed (const std::string &addr, const std::string &account);
    void succeeded (const std::string &addr, const std::string &account);

private:
    struct Entry {
        unsigned fails = 0;
        std::chrono::steady_clock::time_point first, locked_until;
    };
    static std::string key (const std::string &addr, const std::string &account);
    // Forget what no longer counts, so made-up names cannot fill memory.
    void prune (std::chrono::steady_clock::time_point now);
    std::map<std::string, Entry> entries_;
};

// Is the client address (as Endpoint::str gives it, port and all) on the
// home network?  networks holds CIDR blocks ("192.168.10.0/24"); empty
// means the networks this host's own interfaces are on.  The loopback
// always is.
bool on_home_network (const std::string &client,
                      const std::vector<std::string> &networks);

// Who a request is really from.  peer is the connection's address, as
// Endpoint::str gives it.  A connection from this host's loopback that
// carries a CF-Connecting-IP header (cf_ip) came through a Cloudflare
// tunnel's cloudflared, and the visitor is that address, given the
// connection's port.  From anywhere else the header is ignored, since anyone
// can send it: peer is returned unchanged, as it is when cf_ip is empty or
// not an address.
std::string client_address (const std::string &peer, const std::string &cf_ip);

// Is peer (as Endpoint::str gives it) this host's loopback?
bool from_loopback (const std::string &peer);

}   // namespace decnet::http

#endif  // DECNET_HTTP_AUTH_H
