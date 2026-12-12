// decnet/areaplan.h -- which country or region each range of addresses is
// for: the network's numbering plan.
//
// "areas @FILE" in the configuration.  The file is CSV, a line for each
// range:
//
//     COUNTRY_OR_REGION,RANGE
//     Germany,16.1-16.1023
//     "Reserved, for later",53.1-63.1023
//
// The range comes after the last comma, so a name may have commas in it,
// quoted or not.  A range may be part of an area, or run over several; two
// may not overlap.  ",closed" after the range keeps the region off the list
// someone invited chooses from.  A heading, blank lines and lines starting with # are
// passed over.
//
// It is only for the web pages and their accounts: names beside area
// numbers, and choosing a region for an invite.  Nothing here gives out or
// refuses an address, so a mistake in the file never stops the node: a bad
// line is left out, and said in problems ().  The file is read again when
// it has changed.  Node thread only.

#ifndef DECNET_AREAPLAN_H
#define DECNET_AREAPLAN_H

#include "decnet/common/types.h"

#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

namespace decnet {

struct Region {
    std::string name;
    Nodeid      first, last;
    bool        open = true;        // may someone invited choose it?

    bool contains (Nodeid a, Nodeid b) const noexcept
    { return first <= a && a <= b && b <= last; }
    // Is all of area, 1 to 1023, in it?
    bool has_all_of (unsigned area) const noexcept
    { return contains (Nodeid (area, 1), Nodeid (area, 1023)); }
    bool one_area () const noexcept { return first.area () == last.area (); }
    // "16.1-16.1023": no two regions share one, so forms name them by it.
    std::string range () const { return first.str () + "-" + last.str (); }
    // "16", or "53-63".
    std::string areas () const;
};

class AreaPlan {
public:
    explicit AreaPlan (std::string path);

    // Read the file again if it has changed.  One that cannot be read
    // leaves what was read before.
    void refresh ();
    // Take text as the file's.
    void parse (const std::string &text);

    const std::vector<Region> &regions () const noexcept { return regions_; }
    const std::vector<std::string> &problems () const noexcept { return problems_; }

    // The regions with addresses in area, "A, B"; empty if none.
    std::string names (unsigned area) const;
    // The region with this range (), or null.
    const Region *find (const std::string &range) const;

private:
    std::string              path_;
    std::vector<Region>      regions_;      // in the file's order
    std::vector<std::string> problems_;
    bool                     read_ = false;
    std::filesystem::file_time_type when_ {};
    std::uintmax_t           size_ = 0;
};

}   // namespace decnet

#endif
