// decnet/http/auth.h -- who may use the web configuration pages.
//
// Web accounts, kept in <state>/web-users, one per line:
//
//     # name    role     password hash
//     RICHARD   admin    $y$j9T$...
//     ALICE     viewer   $y$j9T$...
//
// An admin may change the configuration and manage accounts; a viewer may
// look at the configuration pages.  The monitoring pages need no account.
//
// A login makes a session: a random token in a cookie, which the server
// keeps in memory, with a second random token every form must carry back
// (so a page elsewhere cannot make the browser change things).  Sessions
// end on logout, after two hours unused, or after twelve hours.
//
// Node thread only, like the pages that use them.

#ifndef DECNET_HTTP_AUTH_H
#define DECNET_HTTP_AUTH_H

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

enum class Role { viewer, admin };
const char *role_name (Role r) noexcept;

struct WebAccount {
    std::string name;                   // upper case
    Role        role = Role::viewer;
    std::string hash;
};

class WebAccounts {
public:
    explicit WebAccounts (std::string path);

    const std::vector<WebAccount> &all () const noexcept { return accounts_; }
    bool empty () const noexcept { return accounts_.empty (); }
    const WebAccount *find (const std::string &name) const;

    // The account if name and password match, else nothing.
    std::optional<WebAccount> check (const std::string &name,
                                     const std::string &password) const;

    // Each returns empty when done and saved, or why not.
    std::string add (const std::string &name, const std::string &password,
                     Role role);
    std::string remove (const std::string &name);
    std::string set_role (const std::string &name, Role role);
    std::string set_password (const std::string &name,
                              const std::string &password);

    std::size_t admins () const;

    // An account name as stored: upper case.
    static std::string normal (const std::string &name);

private:
    std::string save ();
    static std::string check_name (const std::string &name);
    static std::string check_password (const std::string &password);

    std::string             path_;
    std::vector<WebAccount> accounts_;
};

struct Session {
    std::string token;                  // the cookie
    std::string csrf;                   // what forms carry
    std::string user;
    Role        role = Role::viewer;
    std::chrono::steady_clock::time_point created, used;
    // What the last change did, shown once on the page it returns to.
    std::string note, error;
    // A DECDHCP token just made, and who for: shown once, with the setup
    // lines for a new node, then forgotten.
    std::string new_token, new_token_owner;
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
class LoginThrottle {
public:
    bool allowed (const std::string &addr);
    void failed (const std::string &addr);
    void succeeded (const std::string &addr);

private:
    struct Entry {
        unsigned fails = 0;
        std::chrono::steady_clock::time_point first, locked_until;
    };
    std::map<std::string, Entry> by_addr_;
};

// Is the client address (as Endpoint::str gives it, port and all) on the
// home network?  networks holds CIDR blocks ("192.168.10.0/24"); empty
// means the networks this host's own interfaces are on.  The loopback
// always is.
bool on_home_network (const std::string &client,
                      const std::vector<std::string> &networks);

}   // namespace decnet::http

#endif  // DECNET_HTTP_AUTH_H
