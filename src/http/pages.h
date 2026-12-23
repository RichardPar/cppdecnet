// src/http/pages.h -- what server.cc and webconfig.cc share: the look of
// a page, and reading file-share objects from the configuration.  Private
// to the HTTP server.

#ifndef DECNET_SRC_HTTP_PAGES_H
#define DECNET_SRC_HTTP_PAGES_H

#include "decnet/config.h"

#include <string>
#include <vector>

namespace decnet {
class Node;
}
namespace decnet::http {
struct Session;
}

namespace decnet::http::detail {

std::string escape (const std::string &s);

// A whole page: the browser tab's title, the header from site_head, and
// the body inside main.
std::string page (const std::string &title, const std::string &head,
                  const std::string &body);

// The site header for a page of n's, with the tab active marked.  With
// nav false, only the node's name: for the sign-in pages, before any
// other page can be seen.  With who, the account signed in and a button
// to sign out.
std::string site_head (const Node *n, const char *active, bool nav = true,
                       const Session *who = nullptr);

// The row under Files: what is shared, and (when signed in) managing it.
std::string files_nav (bool manage_active, bool can_manage);

// A page that is only a message.
std::string message_page (const std::string &title, const std::string &text,
                          const std::string &head = std::string ());

// The web account a Multinet over TLS circuit's caller gave the token of,
// or empty for any other circuit.  Node thread.
std::string tls_account (const Node *n, const std::string &circuit);

// A coloured badge for a state value.
std::string badge (const std::string &v);

// A file-share object from the configuration, and what its dnfal
// arguments say.
struct FalSetup {
    const ObjectConfig *object = nullptr;
    std::string root;
    std::string users;              // the users file, if any
    std::vector<std::string> extra_users;   // more, merged after it
    bool        rw = false, trace = false;
    unsigned    ostype = 7, filesys = 3;
};

bool is_fal (const ObjectConfig &o);
FalSetup fal_setup (const ObjectConfig &o);

}   // namespace decnet::http::detail

#endif
