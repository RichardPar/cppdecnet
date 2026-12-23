#include "decnet/http/auth.h"

#include "decnet/common/tls.h"

#include "decnet/common/logging.h"
#include "decnet/dap/fal_users.h"
#include "decnet/liveconfig.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstring>
#include <ctime>
#include <filesystem>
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
    switch (r) {
    case Role::system: return "system";
    case Role::zone:   return "zone";
    case Role::user:   break;
    }
    return "user";
}

const char *role_title (Role r) noexcept
{
    switch (r) {
    case Role::system: return "System";
    case Role::zone:   return "Zone admin";
    case Role::user:   break;
    }
    return "User";
}

std::optional<Role> parse_role (const std::string &raw)
{
    std::string s = raw;
    for (char &c : s) c = static_cast<char> (std::tolower (static_cast<unsigned char> (c)));
    if (s == "system" || s == "admin") return Role::system;
    if (s == "zone" || s == "zone admin" || s == "zoneadmin") return Role::zone;
    if (s == "user" || s == "viewer") return Role::user;
    return std::nullopt;
}

// ----------------------------------------------------------- allocations

std::string AddressRange::str () const
{
    return first == last ? first.str () : first.str () + "-" + last.str ();
}

bool WebAccount::covers (Nodeid a) const noexcept
{
    switch (role) {
    case Role::system:
        return true;
    case Role::zone:
        return std::find (areas.begin (), areas.end (), a.area ()) != areas.end ();
    case Role::user:
        for (const AddressRange &r : ranges)
            if (r.contains (a)) return true;
        return false;
    }
    return false;
}

bool WebAccount::covers (const AddressRange &r) const noexcept
{
    switch (role) {
    case Role::system:
        return true;
    case Role::zone:
        return covers (r.first);        // a range is inside one area
    case Role::user:
        for (const AddressRange &mine : ranges)
            if (mine.contains (r.first) && mine.contains (r.last)) return true;
        return false;
    }
    return false;
}

bool WebAccount::manages (const WebAccount &other) const noexcept
{
    if (other.name == name) return false;
    if (role == Role::system) return true;
    if (role != Role::zone || other.role != Role::user || other.ranges.empty ())
        return false;
    for (const AddressRange &r : other.ranges)
        if (!covers (r)) return false;
    return true;
}

std::string WebAccount::allocation () const
{
    std::string out;
    if (role == Role::zone) {
        for (unsigned a : areas) {
            if (!out.empty ()) out += ",";
            out += std::to_string (a);
        }
    } else if (role == Role::user) {
        for (const AddressRange &r : ranges) {
            if (!out.empty ()) out += ",";
            out += r.str ();
        }
    }
    return out;
}

Allocation parse_allocation (Role role, const std::string &text, std::string &why)
{
    Allocation out;
    why.clear ();
    if (role == Role::system) return out;
    // Items separated by commas or spaces.
    std::vector<std::string> items;
    std::string cur;
    for (char c : text) {
        if (c == ',' || std::isspace (static_cast<unsigned char> (c))) {
            if (!cur.empty ()) items.push_back (cur);
            cur.clear ();
        } else {
            cur += c;
        }
    }
    if (!cur.empty ()) items.push_back (cur);
    if (items.size () > 32) { why = "at most 32 areas or ranges"; return {}; }

    for (const std::string &it : items) {
        if (role == Role::zone) {
            unsigned a = 0;
            bool digits = !it.empty () && it.size () <= 2;
            for (char c : it) digits = digits && std::isdigit (static_cast<unsigned char> (c));
            if (digits) a = static_cast<unsigned> (std::stoul (it));
            if (!digits || a < 1 || a > 63) {
                why = "\"" + it + "\" is not an area: a zone admin's areas are numbers 1 to 63";
                return {};
            }
            if (std::find (out.areas.begin (), out.areas.end (), a) == out.areas.end ())
                out.areas.push_back (a);
            continue;
        }
        // A user's: FIRST-LAST, or one address.  LAST may be just a
        // node number, in FIRST's area.
        AddressRange r;
        try {
            auto dash = it.find ('-');
            std::string a = it.substr (0, dash);
            if (a.find ('.') == std::string::npos) throw std::invalid_argument ("x");
            r.first = Nodeid::parse (a);
            if (dash == std::string::npos) {
                r.last = r.first;
            } else {
                std::string b = it.substr (dash + 1);
                if (b.find ('.') == std::string::npos)
                    b = std::to_string (r.first.area ()) + "." + b;
                r.last = Nodeid::parse (b);
            }
        } catch (const std::exception &) {
            why = "\"" + it + "\" is not a range: write it as 1.100-1.200, 1.100-200 or 1.5";
            return {};
        }
        if (r.first.area () < 1 || r.first.tid () < 1) {
            why = "\"" + it + "\": addresses start at 1.1";
            return {};
        }
        if (r.first.area () != r.last.area ()) {
            why = "\"" + it + "\": a range is inside one area";
            return {};
        }
        if (r.last < r.first) {
            why = "\"" + it + "\": the range runs from low to high";
            return {};
        }
        for (const AddressRange &o : out.ranges)
            if (o.overlaps (r)) {
                why = "\"" + it + "\" overlaps " + o.str ();
                return {};
            }
        out.ranges.push_back (r);
    }
    std::sort (out.areas.begin (), out.areas.end ());
    std::sort (out.ranges.begin (), out.ranges.end (),
               [] (const AddressRange &a, const AddressRange &b) { return a.first < b.first; });
    return out;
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
        std::string role, alloc, word;
        if (!(in >> a.name >> role >> a.hash)) continue;
        while (in >> word) {
            if (word.rfind ("token=", 0) == 0) {
                std::string t = word.substr (6);
                if (auto c = t.find (':'); c != std::string::npos) {
                    a.token_hint = t.substr (0, c);
                    a.token_hash = t.substr (c + 1);
                }
            } else if (alloc.empty ()) {
                alloc = word;
            }
        }
        a.name = upper (a.name);
        // Anything unknown gets the least: a user with nothing to change.
        a.role = parse_role (role).value_or (Role::user);
        std::string why;
        Allocation al = parse_allocation (a.role, alloc, why);
        if (!why.empty ())
            DN_WARN ("web configuration: account {} in {}: {}; it has no allocation",
                     a.name, path_, why);
        a.areas = std::move (al.areas);
        a.ranges = std::move (al.ranges);
        accounts_.push_back (std::move (a));
    }

    invites_path_ = (std::filesystem::path (path_).parent_path () / "web-invites").string ();
    std::ifstream fi (invites_path_);
    while (std::getline (fi, raw)) {
        if (auto h = raw.find ('#'); h != std::string::npos) raw.erase (h);
        std::istringstream in (raw);
        Invite v;
        std::string code, role, alloc, word;
        if (!(in >> code >> role >> v.expires >> v.by)) continue;
        auto c = code.find (':');
        if (c == std::string::npos) continue;
        v.hint = code.substr (0, c);
        v.hash = code.substr (c + 1);
        auto r = parse_role (role);
        if (!r) continue;
        v.role = *r;
        while (in >> word) {
            if (word.rfind ("name=", 0) == 0) v.name = upper (word.substr (5));
            else if (word.rfind ("pick=", 0) == 0)
                v.pick = static_cast<unsigned> (std::strtoul (word.c_str () + 5, nullptr, 10));
            else if (alloc.empty ()) alloc = word;
        }
        std::string why;
        Allocation al = parse_allocation (v.role, alloc, why);
        if (!why.empty ()) continue;
        v.areas = std::move (al.areas);
        v.ranges = std::move (al.ranges);
        invites_.push_back (std::move (v));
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

std::string WebAccounts::check_allocation (const std::string &name, Role role,
                                           const Allocation &alloc) const
{
    if (role == Role::zone && alloc.areas.empty ())
        return "a zone admin needs at least one area";
    if (role != Role::user) return {};
    const long long now = static_cast<long long> (std::time (nullptr));
    for (const Invite &v : invites_) {
        if (v.expires <= now) continue;
        for (const AddressRange &r : alloc.ranges)
            for (const AddressRange &theirs : v.ranges)
                if (r.overlaps (theirs))
                    return r.str () + " overlaps " + theirs.str ()
                         + ", which is held for an invite " + v.by + " made";
    }
    for (const WebAccount &o : accounts_) {
        if (o.name == name || o.role != Role::user) continue;
        for (const AddressRange &r : alloc.ranges)
            for (const AddressRange &theirs : o.ranges)
                if (r.overlaps (theirs))
                    return r.str () + " overlaps " + theirs.str () + ", which is "
                         + o.name + "'s";
    }
    return {};
}

std::string WebAccounts::add (const std::string &raw, const std::string &password,
                              Role role, const Allocation &alloc,
                              std::string *token_out)
{
    std::string name = upper (raw);
    if (std::string why = check_name (name); !why.empty ()) return why;
    if (find (name)) return "there is already an account " + name;
    if (std::string why = check_password (password); !why.empty ()) return why;
    if (std::string why = check_allocation (name, role, alloc); !why.empty ()) return why;
    std::string hash = dap::hash_password (password);
    if (hash.size () < 13) return "could not hash that password";
    WebAccount a { name, role, hash, {}, {}, {}, {} };
    if (role == Role::zone) a.areas = alloc.areas;
    if (role == Role::user) a.ranges = alloc.ranges;
    // Its token, for a node of its to connect with.
    std::string token = random_token (16);
    if (std::string h = tls::sha256_hex (token); !token.empty () && !h.empty ()) {
        a.token_hint = token.substr (0, 4);
        a.token_hash = h;
        if (token_out) *token_out = token;
    }
    accounts_.push_back (a);
    if (std::string err = save (); !err.empty ()) {
        accounts_.pop_back ();
        return err;
    }
    DN_INFO ("web configuration: account {} added ({}{}{})", name, role_name (role),
             a.allocation ().empty () ? "" : " ", a.allocation ());
    return {};
}

std::string WebAccounts::normal (const std::string &name) { return upper (name); }

std::string WebAccounts::new_token (const std::string &name, std::string &token)
{
    std::string n = upper (name);
    auto it = std::find_if (accounts_.begin (), accounts_.end (),
                            [&] (const WebAccount &a) { return a.name == n; });
    if (it == accounts_.end ()) return "there is no account " + n;
    std::string t = random_token (16);
    std::string h = tls::sha256_hex (t);
    if (t.empty () || h.empty ())
        return "this decnetd cannot make tokens: it was built without OpenSSL";
    WebAccount before = *it;
    it->token_hint = t.substr (0, 4);
    it->token_hash = h;
    if (std::string err = save (); !err.empty ()) {
        *it = before;
        return err;
    }
    DN_INFO ("web configuration: account {} has a new token", n);
    token = t;
    return {};
}

const WebAccount *WebAccounts::by_token (const std::string &token) const
{
    if (token.empty ()) return nullptr;
    std::string h = tls::sha256_hex (token);
    if (h.empty ()) return nullptr;
    const WebAccount *found = nullptr;
    // Every account is looked at, the same way, whichever matches.
    for (const WebAccount &a : accounts_)
        if (same_secret (a.token_hash, h) && !a.token_hash.empty ()) found = &a;
    return found;
}

std::size_t WebAccounts::systems () const
{
    return static_cast<std::size_t> (std::count_if (
        accounts_.begin (), accounts_.end (),
        [] (const WebAccount &a) { return a.role == Role::system; }));
}

std::string WebAccounts::remove (const std::string &raw)
{
    std::string name = upper (raw);
    auto it = std::find_if (accounts_.begin (), accounts_.end (),
                            [&] (const WebAccount &a) { return a.name == name; });
    if (it == accounts_.end ()) return "there is no account " + name;
    if (it->role == Role::system && systems () == 1)
        return "that is the last system account";
    WebAccount gone = *it;
    accounts_.erase (it);
    if (std::string err = save (); !err.empty ()) {
        accounts_.push_back (gone);
        return err;
    }
    DN_INFO ("web configuration: account {} removed", name);
    return {};
}

std::string WebAccounts::set_role (const std::string &raw, Role role,
                                   const Allocation &alloc)
{
    std::string name = upper (raw);
    for (WebAccount &a : accounts_) {
        if (a.name != name) continue;
        if (a.role == Role::system && role != Role::system && systems () == 1)
            return "that is the last system account";
        if (std::string why = check_allocation (name, role, alloc); !why.empty ())
            return why;
        WebAccount was = a;
        a.role = role;
        a.areas = role == Role::zone ? alloc.areas : std::vector<unsigned> {};
        a.ranges = role == Role::user ? alloc.ranges : std::vector<AddressRange> {};
        if (std::string err = save (); !err.empty ()) {
            a = was;
            return err;
        }
        DN_INFO ("web configuration: account {} is now {}{}{}", name, role_name (role),
                 a.allocation ().empty () ? "" : " ", a.allocation ());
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
         "#\n"
         "# role is system, zone (a zone admin, for the areas listed) or user\n"
         "# (for the address ranges listed).\n"
         "#\n"
         "# A token is for another node to connect by Multinet over TLS:\n"
         "# its first characters and its SHA-256.\n"
         "#\n"
         "# name    role    password hash    allocation    token\n";
    for (const WebAccount &a : accounts_) {
        o << a.name << " " << role_name (a.role) << " " << a.hash;
        if (std::string al = a.allocation (); !al.empty ()) o << " " << al;
        if (!a.token_hash.empty ())
            o << " token=" << a.token_hint << ":" << a.token_hash;
        o << "\n";
    }
    return write_file_atomic (path_, o.str (), 0600);
}

// -------------------------------------------------------------- invites

WebAccount Invite::as_account () const
{
    WebAccount a;
    a.name = name;
    a.role = role;
    a.areas = areas;
    a.ranges = ranges;
    return a;
}

std::vector<Invite> WebAccounts::invites () const
{
    const long long now = static_cast<long long> (std::time (nullptr));
    std::vector<Invite> out;
    for (const Invite &v : invites_)
        if (v.expires > now) out.push_back (v);
    return out;
}

std::string WebAccounts::invite (Role role, const Allocation &alloc,
                                 const std::string &by, const std::string &raw_name,
                                 std::string &code, long long life, unsigned pick)
{
    if (life <= 0 || life > invite_life_max)
        return "an invite lasts from a few minutes to 30 days";
    std::string name = upper (raw_name);
    if (!name.empty ()) {
        if (std::string why = check_name (name); !why.empty ()) return why;
        if (find (name)) return "there is already an account " + name;
        for (const Invite &v : invites ())
            if (v.name == name) return "there is already an invite for " + name;
    }
    if (pick > 1023 || (pick && (role != Role::user || !alloc.ranges.empty ())))
        return "a region to choose is only for a user with no range";
    if (role == Role::user && alloc.ranges.empty () && !pick)
        return "an invite for a user needs a range, as 1.100-1.200";
    if (std::string why = check_allocation ({}, role, alloc); !why.empty ()) return why;
    std::string c = random_token (16);
    std::string h = tls::sha256_hex (c);
    if (c.empty () || h.empty ())
        return "this decnetd cannot make invites: it was built without OpenSSL";
    Invite v;
    v.hint = c.substr (0, 4);
    v.hash = h;
    v.role = role;
    if (role == Role::zone) v.areas = alloc.areas;
    if (role == Role::user) v.ranges = alloc.ranges;
    v.pick = pick;
    v.by = upper (by);
    v.name = name;
    v.expires = static_cast<long long> (std::time (nullptr)) + life;
    invites_.push_back (v);
    if (std::string err = save_invites (); !err.empty ()) {
        invites_.pop_back ();
        return err;
    }
    DN_INFO ("web configuration: {} made an invite ({}{}{}{}{})", v.by, role_name (role),
             v.allocation ().empty () ? "" : " ", v.allocation (),
             name.empty () ? "" : " for ", name);
    code = c;
    return {};
}

std::optional<Invite> WebAccounts::find_invite (const std::string &code) const
{
    if (code.empty ()) return std::nullopt;
    std::string h = tls::sha256_hex (code);
    if (h.empty ()) return std::nullopt;
    const long long now = static_cast<long long> (std::time (nullptr));
    std::optional<Invite> found;
    for (const Invite &v : invites_)
        if (same_secret (v.hash, h) && v.expires > now) found = v;
    return found;
}

std::string WebAccounts::cancel_invite (const std::string &hash)
{
    auto it = std::find_if (invites_.begin (), invites_.end (),
                            [&] (const Invite &v) { return v.hash == hash; });
    if (hash.empty () || it == invites_.end ()) return "there is no such invite";
    Invite gone = *it;
    invites_.erase (it);
    if (std::string err = save_invites (); !err.empty ()) {
        invites_.push_back (gone);
        return err;
    }
    DN_INFO ("web configuration: invite {} cancelled", gone.hint);
    return {};
}

std::string WebAccounts::accept_invite (const std::string &code, const std::string &name,
                                        const std::string &password, std::string *token,
                                        const Allocation &chosen)
{
    auto v = find_invite (code);
    if (!v) return "that invite is not recognised: it may have been used, cancelled "
                   "or have expired";
    if (v->pick && chosen.ranges.empty ()) return "choose a region";
    // Out of the way, so its own ranges are not held against it.
    auto it = std::find_if (invites_.begin (), invites_.end (),
                            [&] (const Invite &x) { return x.hash == v->hash; });
    invites_.erase (it);
    const Allocation alloc = v->pick ? chosen : Allocation { v->areas, v->ranges };
    if (std::string why = add (name, password, v->role, alloc, token); !why.empty ()) {
        invites_.push_back (*v);
        return why;
    }
    if (std::string err = save_invites (); !err.empty ())
        DN_WARN ("web configuration: invite {} used but still on file: {}", v->hint, err);
    return {};
}

bool WebAccounts::unallocated (Nodeid a) const
{
    auto has = [a] (const std::vector<AddressRange> &ranges) {
        return std::any_of (ranges.begin (), ranges.end (),
                            [a] (const AddressRange &r) { return r.contains (a); });
    };
    for (const WebAccount &o : accounts_)
        if (has (o.ranges)) return false;
    for (const Invite &v : invites ())
        if (has (v.ranges)) return false;
    return true;
}

std::string WebAccounts::save_invites ()
{
    const long long now = static_cast<long long> (std::time (nullptr));
    invites_.erase (std::remove_if (invites_.begin (), invites_.end (),
                                    [now] (const Invite &v) { return v.expires <= now; }),
                    invites_.end ());
    std::ostringstream o;
    o << "# web-invites -- invitations to make a web account.\n"
         "# decnetd writes this file.\n"
         "#\n"
         "# The code's first characters and SHA-256; the role and allocation the\n"
         "# account will have; when it expires (seconds since 1970); who made it.\n"
         "#\n"
         "# code    role    expires    by    allocation    name=suggested\n";
    for (const Invite &v : invites_) {
        o << v.hint << ":" << v.hash << " " << role_name (v.role) << " " << v.expires
          << " " << v.by;
        if (std::string al = v.allocation (); !al.empty ()) o << " " << al;
        if (v.pick) o << " pick=" << v.pick;
        if (!v.name.empty ()) o << " name=" << v.name;
        o << "\n";
    }
    return write_file_atomic (invites_path_, o.str (), 0600);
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
    s.allocation = who.allocation ();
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

namespace {
constexpr auto throttle_window = std::chrono::minutes (10);    // failures counted in
constexpr auto throttle_lock   = std::chrono::minutes (5);
constexpr unsigned throttle_fails = 5;
constexpr std::size_t throttle_prune_at = 4096;                 // entries
}

std::string LoginThrottle::key (const std::string &addr, const std::string &account)
{
    // Account names are case blind; a name too long to be one is still
    // one name, cut short.
    return addr + " " + upper (account.substr (0, 64));
}

void LoginThrottle::prune (std::chrono::steady_clock::time_point now)
{
    for (auto it = entries_.begin (); it != entries_.end ();)
        if (now >= it->second.locked_until && now - it->second.first > throttle_window)
            it = entries_.erase (it);
        else
            ++it;
}

bool LoginThrottle::allowed (const std::string &addr, const std::string &account)
{
    auto it = entries_.find (key (addr, account));
    if (it == entries_.end ()) return true;
    return std::chrono::steady_clock::now () >= it->second.locked_until;
}

void LoginThrottle::failed (const std::string &addr, const std::string &account)
{
    auto now = std::chrono::steady_clock::now ();
    if (entries_.size () >= throttle_prune_at) prune (now);
    Entry &e = entries_[key (addr, account)];
    if (e.fails == 0 || now - e.first > throttle_window) {
        e.fails = 0;
        e.first = now;
    }
    if (++e.fails >= throttle_fails) {
        e.locked_until = now + throttle_lock;
        e.fails = 0;
        DN_WARN ("web configuration: too many failed logins for \"{}\" from {}",
                 upper (account.substr (0, 64)), addr);
    }
}

void LoginThrottle::succeeded (const std::string &addr, const std::string &account)
{
    entries_.erase (key (addr, account));
}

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

bool is_loopback (const Ip &ip)
{
    if (ip.len == 4) return ip.b[0] == 127;
    static const unsigned char lo[16] = { 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1 };
    return ip.len == 16 && std::memcmp (ip.b.data (), lo, 16) == 0;
}

}   // namespace

std::string client_address (const std::string &peer, const std::string &cf_ip)
{
    if (cf_ip.empty ()) return peer;
    std::string addr = peer, port;
    if (auto c = addr.rfind (':'); c != std::string::npos) {
        port = addr.substr (c + 1);
        addr.erase (c);
    }
    auto from = parse_ip (addr);
    if (!from || !is_loopback (*from)) return peer;
    // Only a plain address: nothing a log line or a later parse could
    // take for something else.
    std::string v = cf_ip;
    while (!v.empty () && (v.back () == ' ' || v.back () == '\t')) v.pop_back ();
    if (v.empty () || v.size () > 45 || !parse_ip (v)
        || v.find_first_not_of ("0123456789abcdefABCDEF:.") != std::string::npos)
        return peer;
    return v + ":" + port;
}

bool from_loopback (const std::string &peer)
{
    std::string addr = peer;
    if (auto c = addr.rfind (':'); c != std::string::npos) addr.erase (c);
    auto ip = parse_ip (addr);
    return ip && is_loopback (*ip);
}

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
    if (is_loopback (*ip)) return true;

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
