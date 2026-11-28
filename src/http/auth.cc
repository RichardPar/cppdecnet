#include "decnet/http/auth.h"

#include "decnet/common/logging.h"
#include "decnet/dap/fal_users.h"
#include "decnet/liveconfig.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstring>
#include <fstream>
#include <sstream>
#include <stdexcept>

#ifdef DN_HAVE_OPENSSL
#include <openssl/rand.h>
#endif
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <bcrypt.h>
#else
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <netinet/in.h>
#include <sys/random.h>
#endif

namespace decnet::http {

namespace {

std::string upper (std::string s)
{
    for (char &c : s) c = static_cast<char> (std::toupper (static_cast<unsigned char> (c)));
    return s;
}

}   // namespace

// ---------------------------------------------------------------- tokens

std::string random_token (std::size_t bytes)
{
    std::vector<unsigned char> b (bytes);
    bool ok = false;
#ifdef DN_HAVE_OPENSSL
    ok = RAND_bytes (b.data (), static_cast<int> (b.size ())) == 1;
#endif
#ifdef _WIN32
    if (!ok)
        ok = BCryptGenRandom (nullptr, b.data (), static_cast<ULONG> (b.size ()),
                              BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0;
#else
    if (!ok) {
        std::size_t got = 0;
        while (got < b.size ()) {
            ssize_t n = ::getrandom (b.data () + got, b.size () - got, 0);
            if (n <= 0) break;
            got += static_cast<std::size_t> (n);
        }
        ok = got == b.size ();
    }
#endif
    // Nothing secure to be had: no token rather than a guessable one.
    if (!ok) throw std::runtime_error ("no secure random numbers available");
    static const char hex[] = "0123456789abcdef";
    std::string out;
    out.reserve (bytes * 2);
    for (unsigned char c : b) {
        out += hex[c >> 4];
        out += hex[c & 15];
    }
    return out;
}

bool same_secret (const std::string &a, const std::string &b) noexcept
{
    if (a.size () != b.size ()) return false;
    unsigned char d = 0;
    for (std::size_t i = 0; i < a.size (); ++i)
        d |= static_cast<unsigned char> (a[i] ^ b[i]);
    return d == 0;
}

const char *role_name (Role r) noexcept
{
    return r == Role::admin ? "admin" : "viewer";
}

// ------------------------------------------------------------- accounts

WebAccounts::WebAccounts (std::string path) : path_ (std::move (path))
{
    std::ifstream f (path_);
    std::string raw;
    while (std::getline (f, raw)) {
        if (auto h = raw.find ('#'); h != std::string::npos) raw.erase (h);
        std::istringstream in (raw);
        WebAccount a;
        std::string role;
        if (!(in >> a.name >> role >> a.hash)) continue;
        a.name = upper (a.name);
        a.role = role == "admin" ? Role::admin : Role::viewer;
        accounts_.push_back (std::move (a));
    }
}

const WebAccount *WebAccounts::find (const std::string &name) const
{
    std::string n = upper (name);
    for (const WebAccount &a : accounts_)
        if (a.name == n) return &a;
    return nullptr;
}

std::optional<WebAccount> WebAccounts::check (const std::string &name,
                                              const std::string &password) const
{
    const WebAccount *a = find (name);
    // Hash something either way, so a wrong name takes as long as a wrong
    // password.
    static const std::string dummy = dap::hash_password ("not a password");
    if (!a) {
        dap::check_password (password, dummy);
        return std::nullopt;
    }
    if (!dap::check_password (password, a->hash)) return std::nullopt;
    return *a;
}

std::string WebAccounts::check_name (const std::string &name)
{
    if (name.empty () || name.size () > 16)
        return "an account name is 1 to 16 letters, digits, $ or _";
    for (char c : name)
        if (!std::isalnum (static_cast<unsigned char> (c)) && c != '$' && c != '_')
            return "an account name is 1 to 16 letters, digits, $ or _";
    return {};
}

std::string WebAccounts::check_password (const std::string &password)
{
    if (password.size () < 8) return "a password is at least 8 characters";
    if (password.size () > 128) return "that password is too long";
    return {};
}

std::string WebAccounts::add (const std::string &raw, const std::string &password,
                              Role role)
{
    std::string name = upper (raw);
    if (std::string why = check_name (name); !why.empty ()) return why;
    if (find (name)) return "there is already an account " + name;
    if (std::string why = check_password (password); !why.empty ()) return why;
    std::string hash = dap::hash_password (password);
    if (hash.size () < 13) return "could not hash that password";
    accounts_.push_back ({ name, role, hash });
    if (std::string err = save (); !err.empty ()) {
        accounts_.pop_back ();
        return err;
    }
    DN_INFO ("web configuration: account {} added ({})", name, role_name (role));
    return {};
}

std::string WebAccounts::normal (const std::string &name) { return upper (name); }

std::size_t WebAccounts::admins () const
{
    return static_cast<std::size_t> (std::count_if (
        accounts_.begin (), accounts_.end (),
        [] (const WebAccount &a) { return a.role == Role::admin; }));
}

std::string WebAccounts::remove (const std::string &raw)
{
    std::string name = upper (raw);
    auto it = std::find_if (accounts_.begin (), accounts_.end (),
                            [&] (const WebAccount &a) { return a.name == name; });
    if (it == accounts_.end ()) return "there is no account " + name;
    if (it->role == Role::admin && admins () == 1)
        return "that is the last admin account";
    WebAccount gone = *it;
    accounts_.erase (it);
    if (std::string err = save (); !err.empty ()) {
        accounts_.push_back (gone);
        return err;
    }
    DN_INFO ("web configuration: account {} removed", name);
    return {};
}

std::string WebAccounts::set_role (const std::string &raw, Role role)
{
    std::string name = upper (raw);
    for (WebAccount &a : accounts_) {
        if (a.name != name) continue;
        if (a.role == Role::admin && role != Role::admin && admins () == 1)
            return "that is the last admin account";
        Role was = a.role;
        a.role = role;
        if (std::string err = save (); !err.empty ()) {
            a.role = was;
            return err;
        }
        DN_INFO ("web configuration: account {} is now {}", name, role_name (role));
        return {};
    }
    return "there is no account " + name;
}

std::string WebAccounts::set_password (const std::string &raw,
                                       const std::string &password)
{
    std::string name = upper (raw);
    if (std::string why = check_password (password); !why.empty ()) return why;
    for (WebAccount &a : accounts_) {
        if (a.name != name) continue;
        std::string hash = dap::hash_password (password);
        if (hash.size () < 13) return "could not hash that password";
        std::string was = a.hash;
        a.hash = hash;
        if (std::string err = save (); !err.empty ()) {
            a.hash = was;
            return err;
        }
        DN_INFO ("web configuration: password for account {} changed", name);
        return {};
    }
    return "there is no account " + name;
}

std::string WebAccounts::save ()
{
    std::ostringstream o;
    o << "# web-users -- accounts for the web configuration pages.\n"
         "# decnetd writes this file.\n"
         "#\n"
         "# name    role    password hash\n";
    for (const WebAccount &a : accounts_)
        o << a.name << " " << role_name (a.role) << " " << a.hash << "\n";
    return write_file_atomic (path_, o.str (), 0600);
}

// ------------------------------------------------------------- sessions

const Session &Sessions::open (const WebAccount &who)
{
    sweep ();
    Session s;
    s.token = random_token ();
    s.csrf = random_token ();
    s.user = who.name;
    s.role = who.role;
    s.created = s.used = std::chrono::steady_clock::now ();
    auto [it, ok] = by_token_.emplace (s.token, std::move (s));
    return it->second;
}

Session *Sessions::find (const std::string &token)
{
    if (token.empty ()) return nullptr;
    sweep ();
    auto it = by_token_.find (token);
    if (it == by_token_.end ()) return nullptr;
    it->second.used = std::chrono::steady_clock::now ();
    return &it->second;
}

void Sessions::close (const std::string &token) { by_token_.erase (token); }

void Sessions::close_user (const std::string &user)
{
    std::erase_if (by_token_, [&] (const auto &kv) { return kv.second.user == user; });
}

void Sessions::sweep ()
{
    auto now = std::chrono::steady_clock::now ();
    std::erase_if (by_token_, [&] (const auto &kv) {
        return now - kv.second.used > idle_limit
            || now - kv.second.created > life_limit;
    });
}

// ------------------------------------------------------------- throttle

bool LoginThrottle::allowed (const std::string &addr)
{
    auto it = by_addr_.find (addr);
    if (it == by_addr_.end ()) return true;
    return std::chrono::steady_clock::now () >= it->second.locked_until;
}

void LoginThrottle::failed (const std::string &addr)
{
    auto now = std::chrono::steady_clock::now ();
    Entry &e = by_addr_[addr];
    if (e.fails == 0 || now - e.first > std::chrono::minutes (10)) {
        e.fails = 0;
        e.first = now;
    }
    if (++e.fails >= 5) {
        e.locked_until = now + std::chrono::minutes (5);
        e.fails = 0;
        DN_WARN ("web configuration: too many failed logins from {}", addr);
    }
}

void LoginThrottle::succeeded (const std::string &addr) { by_addr_.erase (addr); }

// --------------------------------------------------------- home network

namespace {

// An address as bytes, with its family's length: 4 or 16.
struct Ip {
    std::array<unsigned char, 16> b {};
    unsigned len = 0;
};

std::optional<Ip> parse_ip (std::string s)
{
    if (!s.empty () && s.front () == '[') {
        s.erase (0, 1);
        if (auto e = s.find (']'); e != std::string::npos) s.erase (e);
    }
    if (s.rfind ("::ffff:", 0) == 0 && s.find ('.') != std::string::npos)
        s.erase (0, 7);
    Ip ip;
    if (s.find (':') == std::string::npos) {
        if (inet_pton (AF_INET, s.c_str (), ip.b.data ()) != 1) return std::nullopt;
        ip.len = 4;
    } else {
        if (auto pct = s.find ('%'); pct != std::string::npos) s.erase (pct);
        if (inet_pton (AF_INET6, s.c_str (), ip.b.data ()) != 1) return std::nullopt;
        ip.len = 16;
    }
    return ip;
}

bool in_block (const Ip &a, const Ip &net, unsigned bits)
{
    if (a.len != net.len || bits > a.len * 8) return false;
    unsigned full = bits / 8, rest = bits % 8;
    if (std::memcmp (a.b.data (), net.b.data (), full) != 0) return false;
    if (rest == 0) return true;
    unsigned char mask = static_cast<unsigned char> (0xff << (8 - rest));
    return (a.b[full] & mask) == (net.b[full] & mask);
}

unsigned mask_bits (const unsigned char *m, unsigned len)
{
    unsigned n = 0;
    for (unsigned i = 0; i < len; ++i)
        for (int bit = 7; bit >= 0; --bit)
            if (m[i] & (1u << bit)) ++n;
    return n;
}

}   // namespace

bool on_home_network (const std::string &client,
                      const std::vector<std::string> &networks)
{
    // Endpoint::str is "address:port", without brackets even for IPv6, so
    // the port is whatever follows the last colon.
    std::string addr = client;
    if (auto c = addr.rfind (':'); c != std::string::npos) addr.erase (c);
    auto ip = parse_ip (addr);
    if (!ip) return false;

    // The loopback: the node itself.
    if (ip->len == 4 && ip->b[0] == 127) return true;
    if (ip->len == 16) {
        static const unsigned char lo[16] = { 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1 };
        if (std::memcmp (ip->b.data (), lo, 16) == 0) return true;
    }

    if (!networks.empty ()) {
        for (const std::string &n : networks) {
            std::string a = n;
            unsigned bits = 0;
            if (auto sl = a.find ('/'); sl != std::string::npos) {
                try { bits = static_cast<unsigned> (std::stoul (a.substr (sl + 1))); }
                catch (...) { continue; }
                a.erase (sl);
            } else {
                bits = a.find (':') == std::string::npos ? 32 : 128;
            }
            auto net = parse_ip (a);
            if (net && in_block (*ip, *net, bits)) return true;
        }
        return false;
    }

#ifndef _WIN32
    // The networks this host's interfaces are on.
    ifaddrs *list = nullptr;
    if (getifaddrs (&list) != 0) return false;
    bool found = false;
    for (ifaddrs *i = list; i && !found; i = i->ifa_next) {
        if (!i->ifa_addr || !i->ifa_netmask) continue;
        Ip net;
        unsigned bits = 0;
        if (i->ifa_addr->sa_family == AF_INET) {
            auto *sa = reinterpret_cast<sockaddr_in *> (i->ifa_addr);
            auto *ma = reinterpret_cast<sockaddr_in *> (i->ifa_netmask);
            std::memcpy (net.b.data (), &sa->sin_addr, 4);
            net.len = 4;
            bits = mask_bits (reinterpret_cast<unsigned char *> (&ma->sin_addr), 4);
        } else if (i->ifa_addr->sa_family == AF_INET6) {
            auto *sa = reinterpret_cast<sockaddr_in6 *> (i->ifa_addr);
            auto *ma = reinterpret_cast<sockaddr_in6 *> (i->ifa_netmask);
            std::memcpy (net.b.data (), &sa->sin6_addr, 16);
            net.len = 16;
            bits = mask_bits (reinterpret_cast<unsigned char *> (&ma->sin6_addr), 16);
        } else {
            continue;
        }
        found = in_block (*ip, net, bits);
    }
    freeifaddrs (list);
    return found;
#else
    return false;
#endif
}

}   // namespace decnet::http
