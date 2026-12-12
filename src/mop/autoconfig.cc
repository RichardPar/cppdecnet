// src/mop/autoconfig.cc -- MOP AUTOCONFIG's settings, leases and the file
// a station is sent.  See decnet/mop/autoconfig.h.

#include "decnet/mop/autoconfig.h"

#ifdef DN_WITH_MOPAUTO

#include "decnet/common/logging.h"
#include "decnet/liveconfig.h"          // write_file_atomic

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <ctime>
#include <fstream>
#include <sstream>

namespace decnet::mop {

namespace {

const char *const prefix = "CONFIG_";

const char *kind_text (LoadKind k)
{
    return k == LoadKind::file ? "file" : k == LoadKind::parameters ? "parameters"
         : k == LoadKind::decnet ? "decnet" : "-";
}

std::string expiry_text (long long t)
{
    return t == 0 ? std::string ("never") : AutoConfig::iso_time (t);
}

}   // namespace

long long AutoConfig::clock () { return static_cast<long long> (std::time (nullptr)); }

std::string AutoConfig::iso_time (long long t)
{
    std::time_t tt = static_cast<std::time_t> (t);
    std::tm tm {};
#ifdef _WIN32
    gmtime_s (&tm, &tt);
#else
    gmtime_r (&tt, &tm);
#endif
    char buf[32];
    std::strftime (buf, sizeof buf, "%Y-%m-%dT%H:%M:%SZ", &tm);
    return buf;
}

// ------------------------------------------------------------- the file

AutoConfig::AutoConfig (std::string path, Hooks hooks)
    : path_ (std::move (path)), hooks_ (std::move (hooks))
{
    std::ifstream f (path_);
    std::string raw;
    while (std::getline (f, raw)) {
        if (auto h = raw.find ('#'); h != std::string::npos) raw.erase (h);
        std::istringstream in (raw);
        std::string kind;
        if (!(in >> kind)) continue;
        try {
            if (kind == "settings") {
                std::string on, range, lease;
                if (!(in >> on >> range >> lease)) continue;
                AutoConfigSettings s;
                s.enabled = on == "enabled";
                if (range != "-" && !parse_range (range, s.first, s.last).empty ())
                    s.first = s.last = Nodeid ();
                s.lease = lease == "never" ? 0 : std::stoll (lease);
                if (s.lease < 0) s.lease = 0;
                settings_ = s;
            } else if (kind == "lease") {
                std::string mac, addr;
                Lease l;
                if (!(in >> mac >> addr >> l.expires >> l.granted >> l.renewed)) continue;
                // Not there in a file from before it was kept.
                if (std::string how; in >> how)
                    l.loaded = how == "file" ? LoadKind::file
                             : how == "parameters" ? LoadKind::parameters
                             : how == "decnet" ? LoadKind::decnet
                                                   : LoadKind::unknown;
                l.mac = Macaddr::parse (mac);
                l.address = Nodeid::parse (addr);
                if (lease_of (l.mac) < 0 && lease_on (l.address) < 0)
                    leases_.push_back (l);
            }
        } catch (const std::exception &e) {
            DN_WARN ("MOP AUTOCONFIG: {}: line \"{}\" skipped: {}", path_, raw, e.what ());
        }
    }
}

std::string AutoConfig::save ()
{
    std::ostringstream o;
    o << "# mop-autoconfig -- MOP AUTOCONFIG's settings and leases.\n"
         "# decnetd writes this file; change the settings on the web MOP tab.\n"
         "#\n"
         "# settings enabled|disabled FIRST-LAST LEASE-SECONDS|never\n"
         "# lease MAC ADDRESS EXPIRES(0 = never) GRANTED RENEWED LOADED  (seconds since 1970;\n"
         "#   loaded by file, parameters, decnet or -)\n";
    o << "settings " << (settings_.enabled ? "enabled" : "disabled") << " "
      << (settings_.has_range () ? settings_.first.str () + "-" + settings_.last.str ()
                                 : std::string ("-"))
      << " " << (settings_.lease ? std::to_string (settings_.lease) : std::string ("never"))
      << "\n";
    for (const Lease &l : leases_)
        o << "lease " << l.mac.str () << " " << l.address.str () << " " << l.expires
          << " " << l.granted << " " << l.renewed << " " << kind_text (l.loaded) << "\n";
    return write_file_atomic (path_, o.str (), 0600);
}

// ---------------------------------------------------------- settings

std::string AutoConfig::parse_range (const std::string &raw, Nodeid &first, Nodeid &last)
{
    std::string text;
    for (char c : raw) if (!std::isspace (static_cast<unsigned char> (c))) text += c;
    const std::string bad = "\"" + raw + "\" is not a range: write it as 29.160-29.199, "
                            "29.160-199 or 29.5";
    Nodeid a, b;
    try {
        auto dash = text.find ('-');
        std::string x = text.substr (0, dash);
        if (x.find ('.') == std::string::npos) return bad;
        a = Nodeid::parse (x);
        if (dash == std::string::npos) {
            b = a;
        } else {
            std::string y = text.substr (dash + 1);
            if (y.find ('.') == std::string::npos) y = std::to_string (a.area ()) + "." + y;
            b = Nodeid::parse (y);
        }
    } catch (const std::exception &) {
        return bad;
    }
    if (a.area () < 1 || a.tid () < 1) return "addresses start at 1.1";
    if (a.area () != b.area ()) return "a range is inside one area";
    if (b < a) return "the range runs from low to high";
    first = a;
    last = b;
    return {};
}

std::string AutoConfig::set_settings (const AutoConfigSettings &s)
{
    if (s.enabled && !s.has_range ()) return "give it a range of addresses first";
    if (s.has_range () && (s.first.area () != s.last.area () || s.last < s.first))
        return "that is not a range";
    if (s.lease < 0) return "a lease cannot be negative";
    AutoConfigSettings was = settings_;
    settings_ = s;
    if (std::string err = save (); !err.empty ()) {
        settings_ = was;
        return err;
    }
    DN_INFO ("MOP AUTOCONFIG: {}, range {}, leases {}",
             s.enabled ? "enabled" : "disabled",
             s.has_range () ? s.first.str () + "-" + s.last.str () : std::string ("none"),
             s.lease ? std::to_string (s.lease) + " seconds" : std::string ("never expire"));
    return {};
}

std::string AutoConfig::set_enabled (bool on)
{
    AutoConfigSettings s = settings_;
    s.enabled = on;
    return set_settings (s);
}

std::string AutoConfig::release (Macaddr mac)
{
    int i = lease_of (mac);
    if (i < 0) return "there is no lease for " + mac.str ();
    Lease gone = leases_[i];
    leases_.erase (leases_.begin () + i);
    if (std::string err = save (); !err.empty ()) {
        leases_.push_back (gone);
        return err;
    }
    DN_INFO ("MOP AUTOCONFIG: lease of {} to {} released", gone.address.str (), mac.str ());
    return {};
}

// ---------------------------------------------------------- allocation

int AutoConfig::lease_on (Nodeid a) const
{
    for (std::size_t i = 0; i < leases_.size (); ++i)
        if (leases_[i].address == a) return static_cast<int> (i);
    return -1;
}

int AutoConfig::lease_of (Macaddr m) const
{
    for (std::size_t i = 0; i < leases_.size (); ++i)
        if (leases_[i].mac == m) return static_cast<int> (i);
    return -1;
}

std::size_t AutoConfig::range_size () const noexcept
{
    return settings_.has_range () ? settings_.last.tid () - settings_.first.tid () + 1 : 0;
}

// May from have a, as far as leases and the network go?  claimed: from
// is already a's (its lease, or its DECnet address), so that the station
// itself being up there does not count against it.
bool AutoConfig::free_for (Nodeid a, Macaddr from, long long now, bool claimed) const
{
    if (!settings_.in_range (a)) return false;
    if (hooks_.self && a == hooks_.self ()) return false;
    if (int l = lease_on (a); l >= 0 && leases_[l].live (now) && leases_[l].mac != from)
        return false;
    if (!claimed && hooks_.in_use && hooks_.in_use (a)) return false;
    return true;
}

std::optional<AutoConfig::Plan> AutoConfig::plan (Macaddr from, std::optional<Nodeid> current,
                                                  long long now, std::string &why) const
{
    why.clear ();
    if (!settings_.enabled) { why = "MOP AUTOCONFIG is disabled"; return std::nullopt; }
    if (!settings_.has_range ()) { why = "no address range is set"; return std::nullopt; }

    // A renewal: its present address, asked for from the MAC address that
    // goes with it (AA-00-04-00-xx-xx), which a station running with the
    // address has.  From any other MAC address the address it named does
    // not count -- nobody renews an address they are not using -- and it
    // is answered as if it had none, below; the file then says the address
    // changed.  The lease on it is renewed, or, with none (the leases
    // lost), the address is taken back.  One outside the range gets a new
    // address, below.
    if (current && from == Macaddr::from_nodeid (*current)) {
        if (settings_.in_range (*current) && !(hooks_.self && *current == hooks_.self ())) {
            if (int l = lease_on (*current); l >= 0) return Plan { *current, l };
            if (free_for (*current, from, now, true)) return Plan { *current, -1 };
        }
    }
    // Its own lease, still good, or lapsed but nobody else's since.
    if (int m = lease_of (from); m >= 0) {
        Nodeid a = leases_[m].address;
        if (free_for (a, from, now, leases_[m].live (now))) return Plan { a, m };
    }
    // The lowest address nobody has had, then the lowest whose lease has
    // lapsed.
    for (int pass = 0; pass < 2; ++pass) {
        for (unsigned t = settings_.first.tid (); t <= settings_.last.tid (); ++t) {
            Nodeid a (settings_.first.area (), t);
            int l = lease_on (a);
            if (pass == 0 ? l >= 0 : (l < 0 || leases_[l].live (now))) continue;
            if (free_for (a, from, now, false)) return Plan { a, -1 };
        }
    }
    why = "every address in " + settings_.first.str () + "-" + settings_.last.str ()
        + " is taken";
    return std::nullopt;
}

bool AutoConfig::can_allocate (Macaddr from, std::optional<Nodeid> current, long long now) const
{
    std::string why;
    return plan (from, current, now, why).has_value ();
}

std::optional<Lease> AutoConfig::allocate (Macaddr from, std::optional<Nodeid> current,
                                           std::string &why, long long now)
{
    auto p = plan (from, current, now, why);
    if (p && current && p->address != *current)
        DN_INFO ("MOP AUTOCONFIG: {} asked for {}, which it may not have; given {}",
                 from.str (), current->str (), p->address.str ());
    if (!p) {
        DN_INFO ("MOP AUTOCONFIG: nothing for {} (asked {}): {}", from.str (),
                 current ? current->str () : std::string ("none"), why);
        return std::nullopt;
    }
    const long long expires = settings_.lease ? now + settings_.lease : 0;
    std::vector<Lease> was = leases_;
    Lease out;
    if (p->renew >= 0) {
        Lease &l = leases_[p->renew];
        l.expires = expires;
        l.renewed = now;
        out = l;
    } else {
        // One lease to a station, one station to an address.
        leases_.erase (std::remove_if (leases_.begin (), leases_.end (),
                                       [&] (const Lease &l) {
                                           return l.mac == from || l.address == p->address;
                                       }),
                       leases_.end ());
        out = Lease { from, p->address, expires, now, now, LoadKind::unknown };
        leases_.push_back (out);
    }
    if (std::string err = save (); !err.empty ()) {
        leases_ = std::move (was);
        why = "the lease could not be saved: " + err;
        DN_ERROR ("MOP AUTOCONFIG: {}", why);
        return std::nullopt;
    }
    DN_INFO ("MOP AUTOCONFIG: {} {} to {}, until {}", p->renew >= 0 ? "renewed" : "gave",
             out.address.str (), from.str (), expiry_text (out.expires));
    return out;
}

std::optional<Lease> AutoConfig::allocate_to (Macaddr hw, Nodeid at, std::string &why,
                                              long long now)
{
    // On its own lease, it renews it, lapsed or not.  That is asked for
    // from the DECnet MAC address, as by MOP: its being up there must not
    // count against it.
    if (const int l = lease_on (at); l >= 0 && leases_[l].mac == hw && settings_.in_range (at))
        return allocate (Macaddr::from_nodeid (at), at, why, now);
    return allocate (hw, std::nullopt, why, now);
}

void AutoConfig::loaded (Nodeid address, LoadKind how)
{
    const int i = lease_on (address);
    if (i < 0 || leases_[i].loaded == how) return;
    leases_[i].loaded = how;
    // Only for the pages: the lease itself is saved already.
    if (std::string err = save (); !err.empty ())
        DN_WARN ("MOP AUTOCONFIG: {}", err);
}

std::size_t AutoConfig::free_count (long long now) const
{
    if (!settings_.has_range ()) return 0;
    std::size_t n = 0;
    for (unsigned t = settings_.first.tid (); t <= settings_.last.tid (); ++t)
        if (free_for (Nodeid (settings_.first.area (), t), Macaddr (), now, false)) ++n;
    return n;
}

// ----------------------------------------------------- names and file

ConfigRequest AutoConfig::parse_program (const std::string &name)
{
    ConfigRequest r;
    const std::size_t n = std::char_traits<char>::length (prefix);
    if (name.size () != n + 4) return r;
    for (std::size_t i = 0; i < n; ++i)
        if (std::toupper (static_cast<unsigned char> (name[i])) != prefix[i]) return r;
    unsigned v = 0;
    for (std::size_t i = n; i < name.size (); ++i) {
        int c = std::toupper (static_cast<unsigned char> (name[i]));
        if (!std::isxdigit (c)) return r;
        v = v * 16 + static_cast<unsigned> (std::isdigit (c) ? c - '0' : c - 'A' + 10);
    }
    r.ok = true;
    if (v != 0xffff && v != 0) r.current = Nodeid (static_cast<std::uint16_t> (v));
    return r;
}

std::string AutoConfig::program_name (std::optional<Nodeid> current)
{
    char buf[16];
    std::snprintf (buf, sizeof buf, "%s%04X", prefix,
                   current ? static_cast<unsigned> (current->value ()) : 0xffffu);
    return buf;
}

std::string AutoConfig::file_text (const Lease &l, const std::string &name,
                                   Nodeid server, const std::string &server_name,
                                   std::optional<Nodeid> asked)
{
    std::string f = "ADDRESS " + l.address.str () + "\r\n";
    // It asked for another, and was not given it.
    if (asked && *asked != l.address) f += "CHANGED " + asked->str () + "\r\n";
    if (!name.empty ()) f += "NAME " + name + "\r\n";
    f += "EXPIRES " + (l.expires ? iso_time (l.expires) : std::string ("NEVER")) + "\r\n";
    f += "SERVER " + server.str ();
    if (!server_name.empty ()) f += " " + server_name;
    f += "\r\n";
    return f;
}

}   // namespace decnet::mop

#endif  // DN_WITH_MOPAUTO
