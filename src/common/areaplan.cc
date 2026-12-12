// src/common/areaplan.cc -- the numbering plan; see decnet/areaplan.h.

#include "decnet/areaplan.h"

#include "decnet/common/logging.h"

#include <algorithm>
#include <fstream>
#include <sstream>
#include <stdexcept>

namespace decnet {

namespace {

std::string trimmed (const std::string &s)
{
    const char *const blank = " \t\r\n";
    auto a = s.find_first_not_of (blank);
    if (a == std::string::npos) return {};
    return s.substr (a, s.find_last_not_of (blank) - a + 1);
}

// A CSV field without its quotes, "" inside them being one.
std::string unquoted (const std::string &field)
{
    std::string s = trimmed (field);
    if (s.size () < 2 || s.front () != '"' || s.back () != '"') return s;
    std::string out;
    for (std::size_t i = 1; i + 1 < s.size (); ++i) {
        if (s[i] == '"' && i + 2 < s.size () && s[i + 1] == '"') ++i;
        out += s[i];
    }
    return trimmed (out);
}

}   // namespace

std::string Region::areas () const
{
    return one_area () ? std::to_string (first.area ())
                       : std::to_string (first.area ()) + "-" + std::to_string (last.area ());
}

AreaPlan::AreaPlan (std::string path) : path_ (std::move (path)) { refresh (); }

void AreaPlan::refresh ()
{
    std::error_code ec, ec2;
    const auto when = std::filesystem::last_write_time (path_, ec);
    const auto size = std::filesystem::file_size (path_, ec2);
    const bool there = !ec && !ec2;
    if (there && read_ && when == when_ && size == size_) return;

    std::ostringstream text;
    std::ifstream f;
    if (there) f.open (path_);
    if (!there || !f || (size && !(text << f.rdbuf ()))) {
        const std::string why = "cannot read " + path_;
        // Said once, not at every look.
        if (problems_.size () != 1 || problems_[0] != why) DN_WARN ("areas: {}", why);
        problems_ = { why };
        read_ = false;
        return;
    }
    read_ = true;
    when_ = when;
    size_ = size;
    parse (text.str ());
    for (const std::string &p : problems_) DN_WARN ("areas: {}: {}", path_, p);
    DN_INFO ("areas: {} regions from {}", regions_.size (), path_);
}

void AreaPlan::parse (const std::string &text)
{
    regions_.clear ();
    problems_.clear ();
    std::istringstream in (text.rfind ("\xef\xbb\xbf", 0) == 0 ? text.substr (3) : text);
    std::string raw;
    unsigned n = 0;
    bool first_line = true;
    while (std::getline (in, raw)) {
        ++n;
        std::string line = trimmed (raw);
        if (line.empty () || line[0] == '#') continue;
        const bool heading = first_line;
        first_line = false;
        auto bad = [&] (const std::string &why) {
            problems_.push_back ("line " + std::to_string (n) + ": " + why);
        };

        auto comma = line.rfind (',');
        bool open = true;
        if (comma != std::string::npos && unquoted (line.substr (comma + 1)) == "closed") {
            open = false;
            line.erase (comma);
            comma = line.rfind (',');
        }
        const std::string range = comma == std::string::npos
                                ? std::string () : unquoted (line.substr (comma + 1));
        if (heading && range.find_first_of ("0123456789") == std::string::npos) continue;
        if (comma == std::string::npos) { bad ("not NAME,FIRST-LAST"); continue; }

        Region r;
        r.open = open;
        r.name = unquoted (line.substr (0, comma));
        if (r.name.empty ()) { bad ("no name"); continue; }
        const auto dash = range.find ('-');
        try {
            if (dash == std::string::npos) throw std::invalid_argument ("no dash");
            const std::string a = trimmed (range.substr (0, dash));
            const std::string b = trimmed (range.substr (dash + 1));
            if (a.find ('.') == std::string::npos || b.find ('.') == std::string::npos)
                throw std::invalid_argument ("no area");
            r.first = Nodeid::parse (a);
            r.last  = Nodeid::parse (b);
        } catch (const std::exception &) {
            bad ("\"" + range + "\" is not a range, as 16.1-16.1023");
            continue;
        }
        if (r.first.area () < 1 || r.first.tid () < 1 || r.last.tid () < 1) {
            bad (range + ": areas and nodes start at 1");
            continue;
        }
        if (r.last < r.first) { bad (range + ": the range runs from low to high"); continue; }
        auto o = std::find_if (regions_.begin (), regions_.end (), [&] (const Region &x) {
            return x.first <= r.last && r.first <= x.last;
        });
        if (o != regions_.end ()) {
            bad (r.name + " overlaps " + o->name + ", " + o->range ());
            continue;
        }
        regions_.push_back (std::move (r));
    }
}

std::string AreaPlan::names (unsigned area) const
{
    std::string out;
    for (const Region &r : regions_)
        if (r.first.area () <= area && area <= r.last.area ())
            out += (out.empty () ? "" : ", ") + r.name;
    return out;
}

const Region *AreaPlan::find (const std::string &range) const
{
    for (const Region &r : regions_)
        if (r.range () == range) return &r;
    return nullptr;
}

}   // namespace decnet
