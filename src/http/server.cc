// src/http/server.cc -- the monitoring pages.  Port of http.py and html.py.

#include <cctype>
#include "decnet/http/server.h"
#include "decnet/http/auth.h"
#include "decnet/http/tls.h"
#include "decnet/liveconfig.h"
#include "decnet/dhcp.h"
#include "pages.h"

#include "decnet/common/logging.h"
#include "decnet/common/websocket.h"
#include "decnet/common/work.h"
#include "decnet/areaplan.h"
#include "decnet/config.h"
#include "decnet/dap/fal_users.h"
#include "decnet/datalink/multinet.h"
#include "decnet/nice/nml.h"
#include "decnet/nice/packets.h"
#include "decnet/node.h"
#include "decnet/routing/l1router.h"
#include "decnet/routing/lan.h"
#include "decnet/routing/routing.h"
#include "decnet/session/session.h"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <filesystem>
#include <chrono>
#include <future>
#include <system_error>

#ifndef _WIN32
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace decnet::http {

// Shared with webconfig.cc through pages.h.
namespace detail {

// The entity kinds a page is offered for, in the order NCP lists them.
struct PageDef {
    std::uint8_t kind;
    const char  *slug;
    const char  *title;
};

constexpr PageDef pages[] = {
    { nice::Entity::node,    "nodes",    "Nodes"    },
    { nice::Entity::circuit, "circuits", "Circuits" },
    { nice::Entity::line,    "lines",    "Lines"    },
    { nice::Entity::area,    "areas",    "Areas"    },
    { nice::Entity::module,  "modules",  "Modules"  },
    { nice::Entity::logging, "logging",  "Logging"  },
};

struct InfoDef {
    unsigned    code;
    const char *slug;
    const char *title;
};

constexpr InfoDef infos[] = {
    { nice::info_summary,  "summary",  "Summary"         },
    { nice::info_status,   "status",   "Status"          },
    { nice::info_char,     "char",     "Characteristics" },
    { nice::info_counters, "counters", "Counters"        },
};

std::string escape (const std::string &s)
{
    std::string out;
    out.reserve (s.size ());
    for (char c : s) {
        switch (c) {
        case '&':  out += "&amp;";  break;
        case '<':  out += "&lt;";   break;
        case '>':  out += "&gt;";   break;
        case '"':  out += "&quot;"; break;
        case '\'': out += "&#39;";  break;
        default:   out += c;        break;
        }
    }
    return out;
}

// Everything before the first "=", and everything after it.
std::pair<std::string, std::string> split_at (const std::string &s, char c)
{
    std::size_t n = s.find (c);
    if (n == std::string::npos) return { s, std::string () };
    return { s.substr (0, n), s.substr (n + 1) };
}

// The look of every page.  Self contained (no fonts or scripts from
// elsewhere: the node may have no route to the internet), light or dark to
// suit the browser.
const char *style = R"(
:root {
  --bg: #f7f8fb; --panel: #ffffff; --ink: #1c2433; --muted: #6b7486;
  --line: #e8ebf1; --head: #fafbfd; --accent: #2f6fde; --accent-ink: #ffffff;
  --ok: #1f9d55; --ok-bg: #e5f6ec; --warn: #b7791f; --warn-bg: #fdf3e1;
  --off: #8a93a5; --off-bg: #eef0f4; --bad: #c53030; --bad-bg: #fde8e8;
    --shadow: 0 1px 2px rgba(20,33,61,.04);
  --mono: ui-monospace, "SF Mono", "JetBrains Mono", Menlo, Consolas,
          "DejaVu Sans Mono", monospace;
  --sans: system-ui, -apple-system, "Segoe UI", Roboto, "Helvetica Neue",
          Arial, sans-serif;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #0f141c; --panel: #171e2a; --ink: #e4e9f2; --muted: #8d97aa;
    --line: #263042; --head: #1c2433; --accent: #5b8ff9; --accent-ink: #0f141c;
    --ok: #48c78e; --ok-bg: #143326; --warn: #e9b85a; --warn-bg: #3a2d12;
    --off: #8d97aa; --off-bg: #222b3a; --bad: #f07178; --bad-bg: #3b1b1f;
    --shadow: none;
  }
}
* { box-sizing: border-box; }
html { background: var(--bg); }
body { margin: 0; font: 15px/1.45 var(--sans); color: var(--ink);
       background: var(--bg); -webkit-font-smoothing: antialiased; }
a { color: var(--accent); text-decoration: none; }
a:hover { text-decoration: underline; }

header.bar { background: var(--panel); color: var(--ink); padding: 14px 28px 0;
             border-bottom: 1px solid var(--line); position: sticky; top: 0;
             z-index: 5; }
.brand { display: flex; align-items: center; gap: 12px; flex-wrap: wrap; }
.logo { width: 32px; height: 32px; flex: none; display: block; }
.brand a { color: var(--ink); }
.brand a.name { display: flex; align-items: baseline; gap: 8px; }
.brand a.name:hover { text-decoration: none; }
.brand .net { font-size: 12px; font-weight: 600; letter-spacing: 1px;
              color: var(--muted); }
.brand .name b { font-size: 17px; font-weight: 650; }
.brand .addr { font: 12.5px var(--mono); padding: 2px 9px; border-radius: 999px;
               background: var(--off-bg); color: var(--muted); }
.brand .soft { margin-left: auto; font-size: 12.5px; color: var(--muted); }
details.user { margin: 0 0 0 auto; position: relative; }
.brand .soft + details.user { margin-left: 0; }
details.user > summary { display: flex; align-items: center; gap: 8px; cursor: pointer;
                         list-style: none; padding: 3px 8px 3px 3px;
                         border-radius: 999px; font-size: 13.5px; font-weight: 600; }
details.user > summary::-webkit-details-marker { display: none; }
details.user > summary:hover, details.user[open] > summary { background: var(--off-bg); }
.avatar { width: 28px; height: 28px; border-radius: 50%; display: grid;
          place-items: center; background: var(--accent); color: var(--accent-ink);
          font-size: 13px; font-weight: 650; }
details.user .menu { position: absolute; right: 0; top: calc(100% + 6px); min-width: 190px;
                     background: var(--panel); border: 1px solid var(--line);
                     border-radius: 12px; box-shadow: 0 8px 28px rgba(0,0,0,.16);
                     padding: 6px; z-index: 10; }
.menu .who { padding: 8px 10px 10px; border-bottom: 1px solid var(--line); margin-bottom: 4px; }
.menu .who b { display: block; font-size: 14px; }
.menu .who span { color: var(--muted); font-size: 12px; }
.menu a, .menu button { display: block; width: 100%; text-align: left; padding: 8px 10px;
                        border-radius: 8px; color: var(--ink); font: 14px var(--sans);
                        background: none; border: 0; cursor: pointer; }
.menu a:hover, .menu button:hover { background: var(--off-bg); text-decoration: none; }
.menu form { margin: 0; }
nav.tabs { display: flex; gap: 22px; margin-top: 10px; overflow-x: auto;
           scrollbar-width: none; }
nav.tabs::-webkit-scrollbar { display: none; }
nav.tabs a { color: var(--muted); padding: 8px 0 10px; font-weight: 550;
             font-size: 14px; white-space: nowrap;
             border-bottom: 2px solid transparent; margin-bottom: -1px; }
nav.tabs a:hover { color: var(--ink); text-decoration: none; }
nav.tabs a.on { color: var(--accent); border-bottom-color: var(--accent); }

main { max-width: 1200px; margin: 0 auto; padding: 28px 28px 56px; }
h1 { font-size: 24px; font-weight: 650; letter-spacing: -.01em; margin: 4px 0 18px; }
.toolbar { display: flex; align-items: center; gap: 14px; flex-wrap: wrap;
           margin-bottom: 18px; }
.toolbar h1 { margin: 0; }
.seg { display: inline-flex; background: var(--off-bg); border-radius: 10px;
       padding: 3px; margin-left: auto; }
.seg a { padding: 6px 12px; border-radius: 8px; color: var(--muted);
         font-size: 13.5px; font-weight: 550; }
.seg a:hover { color: var(--ink); text-decoration: none; }
.seg a.on { background: var(--panel); color: var(--ink); box-shadow: 0 1px 2px rgba(0,0,0,.12); }

.grid { display: grid; gap: 16px;
        grid-template-columns: repeat(auto-fill, minmax(340px, 1fr)); }
.card { background: var(--panel); border-radius: 14px; box-shadow: var(--shadow);
        overflow: hidden; border: 1px solid var(--line); }
.card-head { display: flex; align-items: center; gap: 8px; padding: 13px 16px 11px;
             border-bottom: 1px solid var(--line); }
h2.entity { margin: 0; font-size: 15.5px; font-weight: 650; margin-right: auto;
            font-family: var(--mono); }
h2.entity .kind { font: 500 11px var(--sans); text-transform: uppercase;
                  letter-spacing: .8px; color: var(--muted); display: block;
                  margin-bottom: 1px; }
.card .none { padding: 12px 16px; margin: 0; }

.badge { font-size: 12px; font-weight: 600; padding: 3px 9px;
         border-radius: 999px; white-space: nowrap; color: var(--off);
         background: var(--off-bg); }
.badge::before { content: ""; display: inline-block; width: 7px; height: 7px;
                 border-radius: 50%; background: currentColor;
                 margin-right: 6px; vertical-align: 1px; }
.badge.ok   { color: var(--ok);   background: var(--ok-bg); }
.badge.warn { color: var(--warn); background: var(--warn-bg); }
.badge.bad  { color: var(--bad);  background: var(--bad-bg); }

table { border-collapse: collapse; width: 100%; }
td, th { padding: 8px 16px; text-align: left; vertical-align: top;
         border-bottom: 1px solid var(--line); }
tr:last-child td, tr:last-child th { border-bottom: 0; }
th { font-weight: 500; color: var(--muted); width: 46%; font-size: 13.5px; }
td { font: 13.5px var(--mono); word-break: break-word; }
table.counters td { text-align: right; font-variant-numeric: tabular-nums; }
table.counters th { width: auto; }
tbody tr:hover td, tbody tr:hover th { background: var(--head); }

.none { color: var(--muted); font-style: italic; }
.note { display: flex; align-items: center; gap: 14px; flex-wrap: wrap;
        margin-top: 22px; padding: 12px 16px; border-radius: 12px;
        background: var(--panel); border: 1px dashed var(--line); }
.note p { margin: 0; }
a.button { display: inline-block; padding: 7px 14px; border-radius: 9px;
           background: var(--accent); color: var(--accent-ink);
           font-weight: 600; font-size: 13.5px; }
a.button:hover { filter: brightness(1.08); text-decoration: none; }

.hero { display: grid; gap: 16px; margin-bottom: 26px;
        grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); }
.hero .card table th { width: 34%; }
.section { font-size: 12px; font-weight: 650; text-transform: uppercase;
           letter-spacing: .9px; color: var(--muted); margin: 30px 0 12px; }
.tiles { display: grid; gap: 14px;
         grid-template-columns: repeat(auto-fill, minmax(210px, 1fr)); }
a.tile { display: block; padding: 16px 18px; border-radius: 12px;
         background: var(--panel); border: 1px solid var(--line);
         box-shadow: var(--shadow); color: var(--ink);
         transition: transform .12s ease, border-color .12s ease; }
a.tile:hover { transform: translateY(-2px); border-color: var(--accent);
               text-decoration: none; }
a.tile b { display: block; font-size: 15.5px; margin-bottom: 3px; }
a.tile span { color: var(--muted); font-size: 13px; }
table.status td:first-child { font-weight: 600; white-space: nowrap; }
table.status td:nth-child(2) { white-space: nowrap; }
table.status th { width: auto; }
@media (max-width: 640px) {
  header.bar { padding: 12px 16px 0; position: static; }
  nav.tabs { gap: 16px; }
  main { padding: 18px 14px 36px; }
  .grid { grid-template-columns: 1fr; }
  .brand .soft { display: none; }
  details.user .acct { display: none; }
  td, th { padding: 7px 12px; }
  .seg { margin-left: 0; }
}
.card.wide { grid-column: 1 / -1; }
.card.wide > table:not(.list) th { width: 200px; }
table.list thead th { font-size: 11px; font-weight: 650; text-transform: uppercase;
                      letter-spacing: .7px; background: var(--head); width: auto; }
table.list td { white-space: nowrap; }
table.list td:first-child { font-weight: 600; }
table.list td .none { font-family: var(--sans); font-size: 12.5px; }
table.list td.dir { white-space: normal; }
/* the DECDHCP page: figures, the address map, pools */
.stats { display: grid; gap: 12px; margin-bottom: 16px;
         grid-template-columns: repeat(auto-fill, minmax(160px, 1fr)); }
.stat { background: var(--panel); border: 1px solid var(--line); border-radius: 12px;
        box-shadow: var(--shadow); padding: 12px 16px; }
.stat b { display: block; font: 650 26px/1.15 var(--sans);
          font-variant-numeric: tabular-nums; }
.stat span { color: var(--muted); font-size: 12.5px; }
section.card.wide + section.card.wide { margin-top: 16px; }
.chip { display: inline-block; width: 10px; height: 10px; border-radius: 3px;
        margin-right: 7px; background: hsl(var(--h, 220) 62% 52%); }
.amap { display: grid; gap: 6px; padding: 14px 16px 10px;
        grid-template-columns: repeat(auto-fill, minmax(96px, 1fr)); }
.cell { position: relative; min-height: 50px; padding: 7px 9px; border-radius: 8px;
        border: 1px solid var(--line); background: var(--panel); }
.cell b { display: block; font: 600 13px var(--mono); }
.cell span { display: block; font: 12px var(--mono); color: var(--muted);
             overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.cell i, i.dot { position: absolute; top: 9px; right: 9px; width: 7px; height: 7px;
                 border-radius: 50%; background: var(--ok); }
i.dot { position: static; display: inline-block; margin-right: 6px; }
.cell.given, .key.given { background: hsl(var(--h, 220) 70% 50% / .18);
                          border-color: hsl(var(--h, 220) 60% 50% / .6); }
.cell.given span { color: var(--ink); font-weight: 600; }
.cell.free, .key.free { background: hsl(var(--h, 220) 70% 50% / .05);
                        border: 1px dashed hsl(var(--h, 220) 60% 50% / .75); }
.cell.spare, .key.spare { background: transparent; border-style: dotted; }
.cell.spare b { color: var(--muted); font-weight: 500; }
.cell.taken, .key.taken { background: var(--off-bg); }
.cell.self, .key.self { background: var(--accent); border-color: var(--accent); }
.cell.self b, .cell.self span { color: var(--accent-ink); }
.legend { display: flex; flex-wrap: wrap; gap: 6px 18px; padding: 4px 16px 14px;
          font-size: 12.5px; color: var(--muted); }
.legend > span { display: inline-flex; align-items: center; }
.legend .key.given { background: hsl(0 0% 50% / .3); border-color: hsl(0 0% 50% / .65); }
.legend .key.free { background: transparent; border: 1px dashed hsl(0 0% 50% / .8); }
.key { display: inline-block; width: 14px; height: 14px; border-radius: 4px;
       border: 1px solid var(--line); margin-right: 6px; }
.meter { display: inline-block; width: 96px; height: 7px; border-radius: 99px;
         background: var(--off-bg); overflow: hidden; margin-right: 9px;
         vertical-align: 1px; }
.meter > i { display: block; height: 100%; background: hsl(var(--h, 220) 62% 52%); }
/* a selected DECDHCP pool: its token and the steps */
tr.sel td { background: var(--head); }
.howto h3 { font-size: 14px; font-weight: 650; margin: 18px 0 6px; }
.howto h3:first-child { margin-top: 0; }
.howto p { margin: 8px 0; }
pre.code.token { font-size: 15px; font-weight: 650; display: inline-block;
                 padding: 8px 14px; margin: 0 0 4px; user-select: all; }
ol.steps { margin: 0; padding-left: 22px; }
ol.steps li { margin: 6px 0 10px; }
ol.steps pre.code { margin: 6px 0 0; overflow-x: auto; }
a.btn { display: inline-block; font: 600 12.5px var(--sans); border-radius: 8px;
        padding: 5px 10px; color: var(--accent); text-decoration: none;
        box-shadow: inset 0 0 0 1px var(--line); }
a.btn:hover { text-decoration: none; filter: brightness(1.08); }
/* the configuration pages */
.pad { padding: 14px 16px; }
.narrow { max-width: 460px; margin: 0 auto; }
.small { font-size: 12.5px; }
code { font: 12.5px var(--mono); background: var(--head); padding: 1px 5px;
       border-radius: 5px; }
form.row { display: flex; flex-wrap: wrap; gap: 10px 12px; align-items: flex-end;
           margin: 10px 0 4px; }
form.stack { display: flex; flex-direction: column; gap: 12px; }
form.inline { display: inline-flex; gap: 6px; align-items: center; margin: 0; }
form label { display: flex; flex-direction: column; gap: 4px; font-size: 12.5px;
             color: var(--muted); font-weight: 550; }
input, select, textarea { font: 14px var(--sans); color: var(--ink);
                          background: var(--panel); border: 1px solid var(--line);
                          border-radius: 8px; padding: 7px 10px; min-width: 0; }
textarea.mono { font: 13px var(--mono); width: 100%; box-sizing: border-box;
                resize: vertical; }
textarea.copy { margin-top: 8px; word-break: break-all; }
form.row input, form.row select { width: 170px; }
form.row input[type=number] { width: 100px; }
input:focus, select:focus, textarea:focus { outline: 2px solid var(--accent); outline-offset: -1px; }
button.btn { font: 600 13.5px var(--sans); border: 0; border-radius: 8px;
             padding: 8px 14px; background: var(--accent); color: var(--accent-ink);
             cursor: pointer; }
button.btn:hover { filter: brightness(1.08); }
button.btn.ghost { background: transparent; color: var(--accent);
                   box-shadow: inset 0 0 0 1px var(--line); }
button.btn.danger { background: var(--bad); color: #fff; }
button.btn.small { padding: 5px 10px; font-size: 12.5px; }
.flash { padding: 10px 14px; border-radius: 10px; margin: 0 0 14px;
         font-weight: 550; }
.flash.ok { background: var(--ok-bg); color: var(--ok); }
.flash.bad { background: var(--bad-bg); color: var(--bad); }
.seg.sub { margin: 0 0 16px; display: flex; width: max-content; max-width: 100%; overflow-x: auto; }
.toolbar .counts { color: var(--muted); font-size: 13.5px; }
.card-foot { padding: 12px 16px 14px; border-top: 1px solid var(--line);
             background: var(--head); }
.card-foot h3 { margin: 0 0 2px; font-size: 13px; font-weight: 650; }
.card-foot form.row { margin-top: 6px; }
.card-head .meta { color: var(--muted); font-size: 12.5px; }
table.list td.addr { font-family: var(--mono); white-space: normal; }
table.list td.addr .also { font-family: var(--sans); color: var(--muted);
                           font-size: 12.5px; }
details.choice { border-top: 1px solid var(--line); padding: 0 16px; }
.card-head + details.choice { border-top: 0; }
details.choice > summary { cursor: pointer; padding: 12px 0; list-style: none;
                           display: flex; gap: 10px; align-items: baseline; flex-wrap: wrap; }
details.choice > summary::-webkit-details-marker { display: none; }
details.choice > summary::before { content: "\25b8"; color: var(--accent); }
details.choice[open] > summary::before { content: "\25be"; }
details.choice > summary { gap: 2px 8px; align-items: baseline; }
details.choice > summary span { color: var(--muted); font-size: 13px; flex-basis: 100%; padding-left: 20px; }
details.choice > summary:hover b { color: var(--accent); }
details.choice form { padding: 2px 0 4px 20px; }
details.choice p.none { padding: 6px 0 14px 20px; }
form label.tick { flex-direction: row; align-items: center; gap: 8px; max-width: 260px; }
form.row label.tick input { width: auto; }
details.manage > summary { cursor: pointer; color: var(--accent); font-weight: 600;
                           font-size: 13px; list-style: none; user-select: none; }
details.manage > summary::-webkit-details-marker { display: none; }
.mono { font-family: var(--mono); font-size: 13px; overflow-wrap: anywhere; }
details.manage > summary::after { content: " \25be"; }
details.manage[open] > summary::after { content: " \25b4"; }
details.manage .forms { display: flex; flex-direction: column; gap: 8px;
                        margin-top: 8px; }
details.manage .forms input[type=text] { width: 200px; }
pre.code { font: 12.5px var(--mono); background: var(--head); padding: 10px 12px;
           border-radius: 8px; white-space: pre-wrap; margin: 8px 0; }
ul.pending { margin: 10px 0; padding-left: 34px; }
ul.pending li { margin: 4px 0; }
.card + .card, section.card + section.card { margin-top: 0; }
main > section.card { margin-bottom: 16px; }
footer { text-align: center; color: var(--muted); font-size: 12px;
         padding: 0 0 28px; }
)";

// Split formatter output into name and value.  Parameters are
// "Name = value".  Counters are the count right aligned in 11 columns
// followed by the description, possibly with qualifier lines.
std::pair<std::string, std::string> split_param (const std::string &line)
{
    std::size_t eq = line.find (" = ");
    if (eq != std::string::npos)
        return { line.substr (0, eq), line.substr (eq + 3) };

    // A counter: leading spaces, the count, a space, then the description.
    std::size_t start = line.find_first_not_of (' ');
    if (start == std::string::npos) return { line, std::string () };
    std::size_t sp = line.find (' ', start);
    if (sp == std::string::npos) return { line.substr (start), std::string () };
    return { line.substr (sp + 1), line.substr (start, sp - start) };
}

// Newlines in a counter's qualifier list become line breaks.
std::string breaks (const std::string &s)
{
    std::string out;
    for (char c : s) {
        if (c == '\n') out += "<br>";
        else out += c;
    }
    return out;
}

// The site header: who this is, and the tabs, the one for active marked.
// brand is the node name, addr and soft what is shown beside it; any may
// be empty on an error page, where the node may not be answering.
// The mark: a D struck through its stem, white on a rounded tile.  Drawn
// here, not fetched, as everything on these pages is.
const char *logo_svg =
    "<svg class=\"logo\" viewBox=\"0 0 40 40\" aria-hidden=\"true\">"
    "<rect width=\"40\" height=\"40\" rx=\"10\" fill=\"#2f6fde\"/>"
    "<path d=\"M14 10h6.5a10 10 0 0 1 0 20H14z\" fill=\"none\" "
    "stroke=\"#ffffff\" stroke-width=\"3.2\" stroke-linejoin=\"round\"/>"
    "<path d=\"M8.5 20h11\" stroke=\"#bcd6ff\" stroke-width=\"3.2\" "
    "stroke-linecap=\"round\"/></svg>";

// The same mark as the browser tab icon, as a data: URL.
const char *favicon =
    "<link rel=\"icon\" href=\"data:image/svg+xml,"
    "%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 40 40'%3E"
    "%3Crect width='40' height='40' rx='10' fill='%2323407a'/%3E"
    "%3Cpath d='M14 10h6.5a10 10 0 0 1 0 20H14z' fill='none' stroke='white' "
    "stroke-width='3.6' stroke-linejoin='round'/%3E"
    "%3Cpath d='M8.5 20h11' stroke='%237fb2ff' stroke-width='3.6' "
    "stroke-linecap='round'/%3E%3C/svg%3E\">";

std::string header (const std::string &brand, const std::string &addr,
                    const std::string &soft, const char *active,
                    bool config_tab, bool nav = true,
                    const Session *who = nullptr)
{
    std::string h = "<header class=\"bar\"><div class=\"brand\">";
    h += logo_svg;
    h += "<a class=\"name\" href=\"/\"><span class=\"net\">DECnet</span><b>";
    h += escape (brand.empty () ? std::string ("DECnet") : brand);
    h += "</b></a>";
    if (!addr.empty ()) {
        h += "<span class=\"addr\">";
        h += escape (addr);
        h += "</span>";
    }
    if (!soft.empty ()) {
        h += "<span class=\"soft\">";
        h += escape (soft);
        h += "</span>";
    }
    if (who) {
        // The account: a small avatar and the name, opening a menu of what
        // belongs to it.  No script: a details element.  Sign out is a
        // post with the session's form token, so a link elsewhere cannot
        // sign anyone out.
        std::string initial = who->user.empty () ? std::string ("?")
                            : std::string (1, static_cast<char> (
                                  std::toupper (static_cast<unsigned char> (who->user[0]))));
        h += "<details class=\"user\"><summary><span class=\"avatar\">";
        h += escape (initial);
        h += "</span><span class=\"acct\">";
        h += escape (who->user);
        h += "</span></summary><div class=\"menu\"><div class=\"who\"><b>";
        h += escape (who->user);
        h += "</b><span>";
        h += role_title (who->role);
        if (!who->allocation.empty ()) {
            h += " \xc2\xb7 ";
            h += escape (who->allocation);
        }
        h += "</span></div>";
        if (who->role >= Role::zone) h += "<a href=\"/accounts\">Accounts</a>";
        h += "<a href=\"/config/password\">Your password</a>"
             "<form method=\"post\" action=\"/logout\"><input type=\"hidden\" "
             "name=\"csrf\" value=\"";
        h += escape (who->csrf);
        h += "\"><input type=\"hidden\" name=\"action\" value=\"logout\">"
             "<button>Sign out</button></form></div></details>";
    }
    h += "</div>\n";
    if (!nav) return h + "</header>\n";
    // Few tabs: the entity pages are one "Network" tab, with their own
    // row of choices under the title (see entity_page).
    auto tab = [&] (const char *href, const char *label, bool on) {
        h += "<a href=\"";
        h += href;
        h += on ? "\" class=\"on\">" : "\">";
        h += label;
        h += "</a>";
    };
    bool network = false;
    if (active)
        for (const PageDef &d : pages)
            if (std::strcmp (active, d.slug) == 0) network = true;
    h += "<nav class=\"tabs\">";
    tab ("/", "Overview", active && !*active);
    tab ("/circuits", "Network", network);
    tab ("/files", "Files", active && std::strcmp (active, "files") == 0);
    if (config_tab)
        tab ("/config", "Settings", active && std::strcmp (active, "config") == 0);
    h += "</nav></header>\n";
    return h;
}

// A whole page: title for the browser tab, head the header from header(),
// then the body inside main.
std::string page (const std::string &title, const std::string &head,
                  const std::string &body)
{
    std::string out = "<!doctype html>\n<html lang=\"en\"><head>"
                      "<meta charset=\"utf-8\">"
                      "<meta name=\"viewport\" content=\"width=device-width, "
                      "initial-scale=1\">";
    out += favicon;
    out += "<title>";
    out += escape (title);
    out += "</title><style>";
    out += style;
    out += "</style></head><body>\n";
    out += head.empty () ? header ("", "", "", nullptr, false) : head;
    out += "<main>\n";
    out += body;
    out += "</main>\n<footer>DECnet Phase IV &middot; NICE over HTTP</footer>\n"
           "</body></html>\n";
    return out;
}

// The badge class for a state value: running things green, things that
// are off grey, things on their way amber.
const char *badge_class (const std::string &v)
{
    if (v == "On" || v == "Reachable" || v == "Running" || v == "Up to date")
        return "ok";
    if (v == "Unreachable" || v == "Off") return "off";
    if (v == "Failed") return "bad";
    return "warn";
}

std::string badge (const std::string &v)
{
    std::string b = "<span class=\"badge ";
    b += badge_class (v);
    b += "\">";
    b += escape (v);
    b += "</span>";
    return b;
}

// "Circuit = MUL-0" as a small kind label over the name.
std::string entity_title (const std::string &s)
{
    std::size_t eq = s.find (" = ");
    if (eq == std::string::npos) return escape (s);
    return "<span class=\"kind\">" + escape (s.substr (0, eq)) + "</span>"
         + escape (s.substr (eq + 3));
}

// The header for a page of this node's, with tab active marked.
std::string site_head (const Node *n, const char *active, bool nav,
                       const Session *who)
{
    if (!n) return header ("", "", "", active, false, nav, who);
    // No address yet: nothing to name it by.
    if (n->config ().needs_setup ())
        return header ("New node", "", n->software_identification (), active,
                       true, nav, who);
    return header (n->name (), n->nicenode ().id.str (),
                   n->software_identification (), active,
                   n->config ().web_config (), nav, who);
}

std::string files_nav (bool manage_active, bool can_manage)
{
    if (!can_manage) return std::string ();
    return std::string ("<div class=\"seg sub\"><a href=\"/files\"")
         + (manage_active ? ">" : " class=\"on\">") + "Shared</a>"
           "<a href=\"/config/shares\""
         + (manage_active ? " class=\"on\">" : ">") + "Manage</a></div>\n";
}

// A page that is only a message, for errors.
std::string message_page (const std::string &title, const std::string &text,
                          const std::string &head)
{
    return page (title, head,
                 "<h1>" + escape (title) + "</h1>\n<div class=\"card\">"
                 "<p class=\"none\">" + escape (text) + "</p></div>\n");
}

// Read every known entity of kind at level info, as NCP would: each one's
// name and its formatted parameter lines, in NCP's order.
struct EntityLines {
    std::string              name;
    std::vector<std::string> lines;
};

std::vector<EntityLines> read_all (const Node *node, std::uint8_t kind,
                                   unsigned info)
{
    std::vector<EntityLines> out;
    if (!node) return out;
    nice::NiceRequest req;
    req.function    = nice::fn_read;
    req.entity_type = kind;
    req.info        = info;
    req.entity      = nice::ReqEntity::make_wild (kind, nice::ReqEntity::known);
    nice::ReplyDict replies (kind, const_cast<Node *> (node));
    if (const_cast<Node *> (node)->nice_read (req, replies) != 0) return out;
    nice::ParamDefs defs = nice::params_for (kind);
    for (const auto &group : replies.sorted (req))
        for (const nice::NiceReply *rep : group)
            if (rep) out.push_back ({ rep->entity.str (), rep->params.format (defs) });
    return out;
}

// The value of parameter name in formatted lines, or empty.
std::string value_of (const std::vector<std::string> &lines,
                      const std::string &name)
{
    for (const std::string &l : lines) {
        auto [k, v] = split_param (l);
        if (k == name) return v;
    }
    return {};
}

// ------------------------------------------------------- file access

// A FAL object from the configuration, and what its arguments say.  The
// arguments are dnfal's; see tools/dnfal.cc.
bool is_fal (const ObjectConfig &o)
{
    std::string name = o.name;
    for (char &c : name) c = static_cast<char> (std::toupper (static_cast<unsigned char> (c)));
    std::string base = std::filesystem::path (o.file).filename ().string ();
    return o.number == 17 || name == "FAL" || base == "dnfal";
}

FalSetup fal_setup (const ObjectConfig &o)
{
    FalSetup f;
    f.object = &o;
    for (const std::string &a : o.arguments) {
        if (a == "rw")                       f.rw = true;
        else if (a == "trace")               f.trace = true;
        else if (a.rfind ("users=", 0) == 0) {
            // The first is the configured file; any after it are extras,
            // the web configuration's own among them.
            if (f.users.empty ()) f.users = a.substr (6);
            else                  f.extra_users.push_back (a.substr (6));
        }
        else if (a.rfind ("ostype=", 0) == 0) {
            try { f.ostype = static_cast<unsigned> (std::stoul (a.substr (7))); }
            catch (...) {}
        } else if (a.rfind ("filesys=", 0) == 0) {
            try { f.filesys = static_cast<unsigned> (std::stoul (a.substr (8))); }
            catch (...) {}
        } else if (f.root.empty ())          f.root = a;
    }
    return f;
}

// Is the users file somewhere a FAL user could read it?  The root, or any
// directory below it that the file gives someone, contains it.  Only the
// root is checked when the file cannot be read.
bool users_file_exposed (const FalSetup &f)
{
    namespace fs = std::filesystem;
    if (f.users.empty () || f.root.empty ()) return false;
    std::error_code ec;
    fs::path file = fs::weakly_canonical (f.users, ec);
    if (ec) return false;
    auto under = [&] (const std::string &dir) {
        std::error_code e;
        fs::path d = fs::weakly_canonical (dir, e);
        if (e) return false;
        auto [a, b] = std::mismatch (d.begin (), d.end (), file.begin (),
                                     file.end ());
        return a == d.end ();
    };
    if (under (f.root)) return true;
    try {
        // Named, not a temporary: a range-for over a member of a temporary
        // would outlive it.
        std::vector<std::string> files { f.users };
        files.insert (files.end (), f.extra_users.begin (), f.extra_users.end ());
        const dap::FalUsers users = dap::FalUsers::load_all (files, f.root);
        for (const dap::FalUser &u : users.users ())
            if (under (u.root)) return true;
    } catch (...) {}
    return false;
}

// DAP's operating and file system type codes, the ones worth naming.
std::string os_name (unsigned t)
{
    static const char *const names[] = {
        nullptr, "RT-11", "RSTS/E", "RSX-11S", "RSX-11M", "RSX-11D", "IAS",
        "VAX/VMS", "TOPS-20", "TOPS-10", "RTS-8", "OS-8", "RSX-11M-PLUS",
        "COPOS/11", "P/OS", "VAXELN", "CP/M", "MS-DOS", "ULTRIX-32",
        "ULTRIX-11" };
    if (t < std::size (names) && names[t]) return names[t];
    return "type " + std::to_string (t);
}

std::string fs_name (unsigned t)
{
    static const char *const names[] = {
        nullptr, "RMS-11", "RMS-20", "RMS-32", "FCS-11", "RT-11", "none",
        "TOPS-20", "TOPS-10", "OS-8" };
    if (t < std::size (names) && names[t]) return names[t];
    return "type " + std::to_string (t);
}

// How much a directory holds: files and bytes, everything below it.  The
// page is built on the node thread, so the walk stops after a few
// thousand entries rather than hold the node up; capped says it did.
struct DirStats {
    bool          exists = false;
    std::uint64_t files = 0, bytes = 0;
    bool          capped = false;
};

DirStats dir_stats (const std::string &path)
{
    namespace fs = std::filesystem;
    DirStats d;
    std::error_code ec;
    if (path.empty () || !fs::is_directory (path, ec)) return d;
    d.exists = true;
    unsigned seen = 0;
    fs::recursive_directory_iterator it (
        path, fs::directory_options::skip_permission_denied, ec), end;
    for (; !ec && it != end; it.increment (ec)) {
        if (++seen > 5000) { d.capped = true; break; }
        std::error_code e2;
        if (it->is_regular_file (e2)) {
            ++d.files;
            d.bytes += it->file_size (e2);
        }
    }
    return d;
}

std::string human_size (std::uint64_t n)
{
    static const char *const units[] = { "bytes", "KB", "MB", "GB", "TB" };
    double v = static_cast<double> (n);
    unsigned u = 0;
    while (v >= 1024.0 && u + 1 < std::size (units)) { v /= 1024.0; ++u; }
    char buf[32];
    if (u == 0) std::snprintf (buf, sizeof buf, "%llu bytes",
                               static_cast<unsigned long long> (n));
    else        std::snprintf (buf, sizeof buf, "%.1f %s", v, units[u]);
    return buf;
}

std::string stats_text (const DirStats &d)
{
    if (!d.exists) return "not there";
    std::string t = std::to_string (d.files) + (d.files == 1 ? " file, " : " files, ")
                  + human_size (d.bytes);
    if (d.capped) t += " (at least)";
    return t;
}

std::string tls_account (const Node *n, const std::string &circuit)
{
    if (!n || !n->datalink ()) return {};
    const datalink::Datalink *dl = n->datalink ()->circuit (circuit);
    const datalink::Admission *adm = dl ? dl->admission () : nullptr;
    return adm ? adm->account : std::string ();
}

}   // namespace detail

using namespace detail;

// ------------------------------------------------------------- Request

std::string url_decode (const std::string &s, bool plus_is_space)
{
    std::string out;
    out.reserve (s.size ());
    for (std::size_t i = 0; i < s.size (); ++i) {
        char c = s[i];
        if (c == '+' && plus_is_space) { out += ' '; continue; }
        if (c == '%' && i + 2 < s.size ()
            && std::isxdigit (static_cast<unsigned char> (s[i + 1]))
            && std::isxdigit (static_cast<unsigned char> (s[i + 2]))) {
            out += static_cast<char> (std::stoi (s.substr (i + 1, 2), nullptr, 16));
            i += 2;
            continue;
        }
        out += c;
    }
    return out;
}

namespace {

// The value for name in "a=1&b=2", decoded.
std::string field (const std::string &text, const std::string &name)
{
    std::string rest = text;
    while (!rest.empty ()) {
        auto [item, tail] = split_at (rest, '&');
        auto [key, value] = split_at (item, '=');
        if (url_decode (key) == name) return url_decode (value);
        rest = tail;
    }
    return { };
}

}   // namespace

std::string Request::param (const std::string &name) const
{
    return field (query, name);
}

std::string Request::form (const std::string &name) const
{
    return field (body, name);
}

std::string Request::header (const std::string &name) const
{
    std::string key = name;
    for (char &c : key) c = static_cast<char> (std::tolower (static_cast<unsigned char> (c)));
    auto it = headers.find (key);
    return it == headers.end () ? std::string () : it->second;
}

std::string Request::cookie (const std::string &name) const
{
    std::string all = header ("cookie");
    std::size_t at = 0;
    while (at < all.size ()) {
        std::size_t end = all.find (';', at);
        if (end == std::string::npos) end = all.size ();
        std::string item = all.substr (at, end - at);
        std::size_t a = item.find_first_not_of (' ');
        if (a != std::string::npos) item.erase (0, a);
        auto [k, v] = split_at (item, '=');
        if (k == name) return v;
        at = end + 1;
    }
    return { };
}

Response Response::redirect (const std::string &location)
{
    Response r;
    r.status = 303;
    r.headers.push_back ({ "Location", location });
    r.body = "<!doctype html><title>See other</title><a href=\"" + escape (location)
           + "\">continue</a>\n";
    return r;
}

// ------------------------------------------------------------ Response

Bytes Response::encode () const
{
    const char *reason = status == 200 ? "OK"
                       : status == 303 ? "See Other"
                       : status == 404 ? "Not Found"
                       : status == 400 ? "Bad Request"
                       : status == 403 ? "Forbidden"
                       : status == 429 ? "Too Many Requests"
                                       : "Error";
    std::string head = "HTTP/1.1 " + std::to_string (status) + " " + reason
                     + "\r\nContent-Type: " + content_type
                     + "\r\nContent-Length: " + std::to_string (body.size ())
                     + "\r\nCache-Control: no-store"
                       "\r\nX-Content-Type-Options: nosniff"
                       "\r\nX-Frame-Options: DENY"
                       "\r\nReferrer-Policy: same-origin"
                       // The pages have no scripts: none may run, even one
                       // slipped in through a name that was not escaped.
                       "\r\nContent-Security-Policy: default-src 'none'; "
                       "style-src 'unsafe-inline'; img-src 'self' data:; "
                       "form-action 'self'; frame-ancestors 'none'; base-uri 'none'";
    for (const auto &[k, v] : headers) head += "\r\n" + k + ": " + v;
    head += "\r\nConnection: close\r\n\r\n";
    Bytes out (head.begin (), head.end ());
    out.insert (out.end (), body.begin (), body.end ());
    return out;
}

// -------------------------------------------------------------- Server

Server::Server (Node *node, unsigned port, unsigned https_port,
                bool want_http)
    : Element (node), node_ (node), port_ (port), https_port_ (https_port),
      want_http_ (want_http)
{
    if (node_ && !node_->config ().areas_path ().empty ())
        plan_ = std::make_unique<AreaPlan> (node_->config ().areas_path ());
    if (!node_ || !https_port_) return;
    const Config &cfg = node_->config ();
    tls_ = std::make_unique<Tls> ();
    if (std::string why = tls_->init (cfg.https_cert (), cfg.https_key (),
                                      cfg.state_dir (), node_->name ());
        !why.empty ()) {
        DN_ERROR ("https: {}", why);
        tls_.reset ();
        return;
    }
    if (cfg.web_config ()) {
        live_     = std::make_unique<LiveConfig> (node_);
        accounts_ = std::make_unique<WebAccounts> (cfg.state_dir () + "/web-users");
        sessions_ = std::make_unique<Sessions> ();
        throttle_ = std::make_unique<LoginThrottle> ();
#ifdef DN_WITH_DECDHCP
        if (cfg.dhcp_server ()) {
            dhcp_tokens_ = std::make_unique<DhcpTokens> (cfg.state_dir () + "/dhcp-tokens");
            dhcp_ = std::make_unique<DhcpServer> (node_, live_.get (), dhcp_tokens_.get ());
        }
#endif
    }
}

Server::~Server () { stop (); }

namespace {

// Bind a listener; port 0 means any, and the port chosen is written back.
Socket listen_on (unsigned &port)
{
    SourceAddress src ("", static_cast<std::uint16_t> (port));
    Socket s = src.create_server ();
    if (!s) return s;
    if (port == 0) {
        sockaddr_in6 a {};
        socklen_t len = sizeof a;
        if (::getsockname (s.fd (), reinterpret_cast<sockaddr *> (&a), &len) == 0)
            port = ntohs (a.sin6_port);
    }
    return s;
}

// A client that stops talking must not keep a connection's thread for
// long: every read and write gives up after this.
void set_timeouts (int fd)
{
#ifdef _WIN32
    DWORD ms = 10000;
    ::setsockopt (fd, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char *> (&ms), sizeof ms);
    ::setsockopt (fd, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char *> (&ms), sizeof ms);
#else
    timeval tv { 10, 0 };
    ::setsockopt (fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    ::setsockopt (fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
#endif
}

}   // namespace

void Server::start ()
{
#ifdef DN_WITH_DECDHCP
    // Session control has started by now: the DECDHCP object can go in.
    if (dhcp_) dhcp_->start ();
#endif
    if (want_http_) {
        listener_ = listen_on (port_);
        if (!listener_) {
            DN_ERROR ("http: cannot listen on port {}", port_);
        } else {
            DN_INFO ("http: monitoring on port {}", port_);
            thread_ = std::thread ([this] { run (listener_, false); });
        }
    }
    if (tls_) {
        tls_listener_ = listen_on (https_port_);
        if (!tls_listener_) {
            DN_ERROR ("https: cannot listen on port {}", https_port_);
        } else {
            DN_INFO ("https: monitoring{} on port {}",
                     live_ ? " and configuration" : "", https_port_);
            if (!tls_->fingerprint ().empty ())
                DN_INFO ("tls: this node's key fingerprint is {}",
                         tls_->fingerprint ());
            tls_thread_ = std::thread ([this] { run (tls_listener_, true); });
        }
    }
}

void Server::stop ()
{
    stopping_ = true;
    // Closing a listener is what wakes its accept.
    for (Socket *l : { &listener_, &tls_listener_ }) {
        l->shutdown ();
        l->close ();
    }
    if (thread_.joinable ()) thread_.join ();
    if (tls_thread_.joinable ()) tls_thread_.join ();
    // The connections still being served: each is bounded by its timeouts.
    std::unique_lock l (conns_m_);
    conns_cv_.wait (l, [this] { return conns_ == 0; });
}

void Server::hand_to_multinet (Socket conn, std::unique_ptr<tls::Session> s)
{
    Endpoint peer = peer_of (conn.fd ());
    std::optional<std::string> token = datalink::read_multinet_hello (*s, 10000);
    if (!token) {
        DN_INFO ("https: Multinet caller {} gave no token", peer.str ());
        return;
    }
    datalink::DatalinkLayer *dll = node_ ? node_->datalink () : nullptr;
    std::string why = "no Multinet server here";
    if (dll) {
        conn.set_nonblocking ();
        why = dll->adopt_tls (https_port_, conn, s, peer, *token);
        if (why.empty ()) return;
    }
    DN_INFO ("https: Multinet caller {} refused: {}", peer.str (), why);
    s->write_all ("NO " + why + "\n", 1000);
}

void Server::hand_websocket (Socket conn, std::unique_ptr<Stream> io, const Request &req,
                             bool from_here)
{
    Endpoint peer = peer_of (conn.fd ());
    auto say = [&] (const std::string &head, const std::string &body = {}) {
        std::string out = head + "\r\n";
        if (!body.empty ())
            out += "Content-Type: text/plain; charset=utf-8\r\nContent-Length: "
                 + std::to_string (body.size ()) + "\r\nConnection: close\r\n";
        out += "\r\n" + body;
        std::size_t at = 0;
        while (at < out.size ()) {
            long n = io->write (out.data () + at, out.size () - at);
            if (n <= 0) return false;
            at += static_cast<std::size_t> (n);
        }
        return true;
    };
    // The token goes in the clear over plain HTTP: only from a proxy on
    // this host, which had it by HTTPS.
    if (!req.secure && !from_here) {
        DN_INFO ("http: Multinet caller {} by WebSocket refused: plain HTTP "
                 "from another host", req.peer);
        say ("HTTP/1.1 403 Forbidden", "Multinet by WebSocket is taken over HTTPS, "
             "or from a proxy on this host such as cloudflared\n");
        return;
    }
    if (req.tunnel && !req.secure) {
        say ("HTTP/1.1 403 Forbidden", "use wss://, not ws://\n");
        return;
    }
    const std::string key = req.header ("sec-websocket-key");
    const std::string token = req.header ("decnet-token");
    const std::string accept = ws::accept_key (key);
    if (key.empty () || req.header ("sec-websocket-version") != "13" || accept.empty ()) {
        say ("HTTP/1.1 400 Bad Request", "not a WebSocket this node can take\n");
        return;
    }
    if (token.empty ()) {
        DN_INFO ("http: Multinet caller {} by WebSocket gave no token", req.peer);
        say ("HTTP/1.1 401 Unauthorized", "a DECnet-Token header is needed\n");
        return;
    }
    if (!say ("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
              "Connection: Upgrade\r\nSec-WebSocket-Accept: " + accept))
        return;
    std::unique_ptr<tls::Session> s = io->release ();
    io.reset ();
    datalink::DatalinkLayer *dll = node_ ? node_->datalink () : nullptr;
    std::string why = "no Multinet over TLS server here";
    if (dll) {
        conn.set_nonblocking ();
        why = dll->adopt_tls (https_port_, conn, s, peer, token, true);
        if (why.empty ()) {
            DN_INFO ("http: Multinet caller {} by WebSocket{}", req.peer,
                     req.tunnel ? ", through a Cloudflare tunnel" : "");
            return;
        }
    }
    DN_INFO ("http: Multinet caller {} by WebSocket refused: {}", req.peer, why);
    const Bytes f = ws::frame (ws::text, "NO " + why + "\n", false);
    if (s) s->write_all (std::string (f.begin (), f.end ()), 1000);
    else sock_send (conn.fd (), f.data (), f.size ());
}

bool Server::admit_token (const std::string &token, datalink::Admission &out) const
{
    if (!accounts_) return false;
    const WebAccount *a = accounts_->by_token (token);
    if (!a) return false;
    out = {};
    out.account = a->name;
    switch (a->role) {
    case Role::system:
        out.any = true;
        break;
    case Role::zone:
        for (unsigned area : a->areas)
            out.ranges.emplace_back (Nodeid (area, 1), Nodeid (area, 1023));
        break;
    case Role::user:
        for (const AddressRange &r : a->ranges)
            out.ranges.emplace_back (r.first, r.last);
        break;
    }
    return true;
}

std::string Server::fingerprint () const
{
    return tls_ ? tls_->fingerprint () : std::string ();
}

void Server::run (Socket &listener, bool secure)
{
    logging::set_thread_name ((node_ ? node_->name () : std::string ("http"))
                              + (secure ? ".https" : ".http"));
    while (!stopping_) {
        int fd = sock_accept (listener.fd ());
        if (fd < 0) {
            if (sock_interrupted (sock_errno ())) continue;
            break;                      // listener closed, or gone
        }
        Socket conn (fd);
        std::string host = peer_of (fd).str ();
        if (auto c = host.rfind (':'); c != std::string::npos) host.erase (c);
        if (from_loopback (host + ":0")) host.clear ();
        {
            std::lock_guard l (conns_m_);
            if (conns_ >= max_conns || (!host.empty () && conns_from_[host] >= per_host)) {
                DN_DEBUG ("http: too many connections{}, one refused",
                          conns_ >= max_conns ? std::string () : " from " + host);
                continue;                   // conn closes here
            }
            ++conns_;
            if (!host.empty ()) ++conns_from_[host];
        }
        std::thread ([this, c = std::move (conn), secure, host] () mutable {
            logging::set_thread_name ((node_ ? node_->name () : std::string ("http"))
                                      + (secure ? ".https" : ".http"));
            try { handle (std::move (c), secure); } catch (...) {}
            std::lock_guard l (conns_m_);
            --conns_;
            if (!host.empty () && --conns_from_[host] == 0) conns_from_.erase (host);
            conns_cv_.notify_all ();
        }).detach ();
    }
}

void Server::handle (Socket conn, bool secure)
{
    set_timeouts (conn.fd ());
    std::unique_ptr<Stream> io;
    if (secure) {
        std::unique_ptr<tls::Session> s = tls_->handshake (conn.fd ());
        if (!s) return;
        if (s->alpn () == tls::multinet_alpn) {
            hand_to_multinet (std::move (conn), std::move (s));
            return;
        }
        io = tls_stream (std::move (s));
    } else {
        io = plain_stream (conn.fd ());
    }

    // Read the headers, then as much body as they say there is.
    constexpr std::size_t max_head = 32 * 1024, max_body = 64 * 1024;
    std::string buf;
    char tmp[4096];
    std::size_t head_end;
    // However slowly it comes, the whole request in this time.
    const auto deadline = std::chrono::steady_clock::now () + std::chrono::seconds (20);
    auto late = [&] { return std::chrono::steady_clock::now () > deadline; };
    while ((head_end = buf.find ("\r\n\r\n")) == std::string::npos
           && buf.size () < max_head && !late ()) {
        long n = io->read (tmp, sizeof tmp);
        if (n <= 0) break;
        buf.append (tmp, static_cast<std::size_t> (n));
    }

    auto req = std::make_shared<Request> ();
    req->secure = secure;
    req->peer = peer_of (conn.fd ()).str ();
    std::size_t eol = buf.find ("\r\n");
    if (eol != std::string::npos) {
        std::string line = buf.substr (0, eol);
        std::size_t a = line.find (' ');
        std::size_t b = line.rfind (' ');
        if (a != std::string::npos && b != std::string::npos && b > a) {
            req->method = line.substr (0, a);
            std::string target = line.substr (a + 1, b - a - 1);
            auto [path, query] = split_at (target, '?');
            req->path = path;
            req->query = query;
        }
        std::size_t at = eol + 2;
        std::size_t stop = head_end == std::string::npos ? buf.size () : head_end;
        while (at < stop) {
            std::size_t e = buf.find ("\r\n", at);
            if (e == std::string::npos || e > stop) e = stop;
            std::string h = buf.substr (at, e - at);
            if (auto c = h.find (':'); c != std::string::npos) {
                std::string k = h.substr (0, c);
                for (char &ch : k) ch = static_cast<char> (std::tolower (static_cast<unsigned char> (ch)));
                std::string v = h.substr (c + 1);
                std::size_t f = v.find_first_not_of (" \t");
                req->headers[k] = f == std::string::npos ? std::string () : v.substr (f);
            }
            at = e + 2;
        }
    }
    // Through a Cloudflare tunnel every visitor comes from the loopback:
    // the throttle, the home network test and the log want the visitor.
    const bool from_here = from_loopback (req->peer);
    const std::string cf_ip = req->header ("cf-connecting-ip");
    req->peer = client_address (req->peer, cf_ip);
    if (!secure && from_here && !cf_ip.empty ()) {
        // cloudflared, which had it from the browser by HTTPS: as good as
        // HTTPS here, unless the visitor came to Cloudflare by plain HTTP.
        req->tunnel = true;
        req->secure = req->header ("cf-visitor").find ("\"http\"") == std::string::npos;
    }
    {
        std::string up = req->header ("upgrade");
        for (char &ch : up) ch = static_cast<char> (std::tolower (static_cast<unsigned char> (ch)));
        if (req->path == ws::path && up.find ("websocket") != std::string::npos) {
            hand_websocket (std::move (conn), std::move (io), *req, from_here);
            return;
        }
    }
    if (req->tunnel && !req->secure) {
        // Never a password in the clear: to HTTPS at Cloudflare.
        std::string host = req->header ("host");
        for (char ch : host)
            if (!std::isalnum (static_cast<unsigned char> (ch)) && ch != '.' && ch != '-'
                && ch != ':' && ch != '[' && ch != ']') host = "localhost";
        Bytes out = Response::redirect ("https://" + host
                                        + (req->query.empty () ? req->path
                                                               : req->path + "?" + req->query))
                        .encode ();
        io->write (reinterpret_cast<const char *> (out.data ()), out.size ());
        io.reset ();
        conn.shutdown ();
        return;
    }
    if (head_end != std::string::npos) {
        std::size_t want = 0;
        try { want = std::stoul (req->header ("content-length")); } catch (...) {}
        if (want > max_body) want = 0;          // refused below by the page
        std::string body = buf.substr (head_end + 4);
        while (body.size () < want && !late ()) {
            long n = io->read (tmp, sizeof tmp);
            if (n <= 0) break;
            body.append (tmp, static_cast<std::size_t> (n));
        }
        if (body.size () > want) body.resize (want);
        req->body = std::move (body);
    }

    // Build the page on the node thread.  The work item owns what it uses:
    // if the node is too slow and we give up, it must not touch this frame.
    Response resp;
    if (node_) {
        auto p = std::make_shared<std::promise<Response>> ();
        std::future<Response> f = p->get_future ();
        node_->add_work (std::make_unique<CallbackWork> (
            [this, req, p] {
                try { p->set_value (serve (*req)); }
                catch (...) { p->set_exception (std::current_exception ()); }
            }));
        if (f.wait_for (std::chrono::seconds (5)) == std::future_status::ready) {
            try { resp = f.get (); }
            catch (const std::exception &e) {
                resp.status = 500;
                resp.body = message_page ("Error", e.what ());
            }
        } else {
            // The node loop is not running, or is wedged.  Say so rather
            // than hanging the browser.
            resp.status = 500;
            resp.body = message_page ("Error", "the node did not answer");
        }
    } else {
        resp = serve (*req);
    }
    if (req->secure)
        resp.headers.push_back ({ "Strict-Transport-Security", "max-age=86400" });

    Bytes out = resp.encode ();
    std::size_t sent = 0;
    while (sent < out.size ()) {
        long n = io->write (reinterpret_cast<const char *> (out.data ()) + sent,
                            out.size () - sent);
        if (n <= 0) break;
        sent += static_cast<std::size_t> (n);
    }
    io.reset ();                        // TLS close_notify first
    conn.shutdown ();
}

Response Server::serve (const Request &req)
{
    Response r;
    std::string path = req.path;
    const bool config_path = path == "/config" || path.rfind ("/config/", 0) == 0
                          || path == "/accounts" || path == "/invite"
                          || path == "/login" || path == "/logout";
    if (config_path) return config (req);
    Session *who = nullptr;
    if (auto gate = sign_in_gate (req, who)) return std::move (*gate);

    if (!req.method.empty () && req.method != "GET" && req.method != "HEAD") {
        r.status = 400;
        r.body = message_page ("Bad request", "only GET is served");
        return r;
    }

    if (path.empty () || path == "/") {
        r.body = index_page (who);
        return r;
    }
    if (!path.empty () && path[0] == '/') path.erase (0, 1);

    unsigned info = nice::info_summary;
    std::string want = req.param ("info");
    for (const InfoDef &i : infos)
        if (want == i.slug) info = i.code;

    if (path == "files") {
        r.body = files_page (who);
        return r;
    }
    for (const PageDef &pd : pages) {
        if (path != pd.slug) continue;
        r.body = entity_page (pd.kind, info, !req.param ("all").empty (), who);
        return r;
    }

    r.status = 404;
    r.body = message_page ("Not found", "no such page",
                           site_head (node_, nullptr, true, who));
    return r;
}

std::string Server::index_page (const Session *who) const
{
    std::string b = "<h1>Overview</h1>\n";
    if (node_ && node_->config ().needs_setup ())
        b += "<div class=\"flash bad\">This node has no DECnet address yet, so it is "
             "not on any network.  <a href=\"/config/wizard\">Set it up</a>.</div>\n";
    b += "<div class=\"hero\">\n";
    b += "<div class=\"card\"><div class=\"card-head\"><h2 class=\"entity\">"
         "<span class=\"kind\">Executor</span>";
    b += escape (node_ ? node_->name () : std::string ("DECnet"));
    b += "</h2>";
    if (node_) b += badge ("On");
    b += "</div>\n<table>\n";
    auto row = [&b] (const char *k, const std::string &v) {
        b += "<tr><th>";
        b += k;
        b += "</th><td>";
        b += escape (v);
        b += "</td></tr>\n";
    };
    if (node_) {
        row ("Node", node_->nicenode ().str ());
        row ("Identification", node_->identification ());
        row ("Software", node_->software_identification ());
    }
    b += "</table></div>\n";

    // The circuits at a glance: the first thing anyone looks for.
    std::vector<EntityLines> circuits =
        read_all (node_, nice::Entity::circuit, nice::info_summary);
    b += "<div class=\"card\"><div class=\"card-head\"><h2 class=\"entity\">"
         "<span class=\"kind\">At a glance</span>Circuits</h2>"
         "<a href=\"/circuits?info=status\">details</a></div>\n";
    if (circuits.empty ()) {
        b += "<p class=\"none\">no circuits</p>";
    } else {
        b += "<table class=\"status\">\n";
        for (const EntityLines &c : circuits) {
            std::string name = c.name;
            if (auto eq = name.find (" = "); eq != std::string::npos)
                name = name.substr (eq + 3);
            std::string state = value_of (c.lines, "State");
            std::string sub   = value_of (c.lines, "Substate");
            std::string adj   = value_of (c.lines, "Adjacent node");
            b += "<tr><td>";
            b += escape (name);
            b += "</td><td>";
            if (!state.empty ()) b += badge (sub.empty () ? state : sub);
            b += "</td><td>";
            // A LAN has any number of neighbours, not one: say how many.
            const routing::LanCircuit *lan =
                (adj.empty () && node_ && node_->routing ())
                ? node_->routing ()->lan_circuit (name) : nullptr;
            if (!adj.empty ()) {
                b += escape (adj);
                if (std::string acct = tls_account (node_, name); !acct.empty ())
                    b += " <span class=\"none\">\xc2\xb7 account " + escape (acct) + "</span>";
            } else if (lan) {
                std::size_t n = lan->adjacency_count ();
                if (n == 0) {
                    b += "<span class=\"none\">no adjacencies</span>";
                } else {
                    b += std::to_string (n);
                    b += n == 1 ? " adjacency" : " adjacencies";
                }
            } else {
                b += "<span class=\"none\">no neighbour</span>";
            }
            b += "</td></tr>\n";
        }
        b += "</table>";
    }
    b += "</div>\n</div>\n";

    return page (node_ ? node_->name () + " \xc2\xb7 Overview" : "DECnet",
                 site_head (node_, "", true, who), b);
}

std::string Server::entity_page (std::uint8_t kind, unsigned info,
                                 bool all, const Session *who) const
{
    const PageDef *pd = nullptr;
    for (const PageDef &d : pages) if (d.kind == kind) pd = &d;
    if (!pd) return message_page ("Not found", "no such entity");

    // The header with this entity's tab marked, then a toolbar: the
    // title and the information levels, the current one marked.
    const std::string nav = site_head (node_, pd->slug, true, who);
    const std::string title = (node_ ? node_->name () + " \xc2\xb7 " : std::string ())
                            + pd->title;
    // The entities, one row: what "Network" holds.
    std::string toolbar = "<div class=\"seg sub\">";
    for (const PageDef &d : pages) {
        toolbar += "<a href=\"/";
        toolbar += d.slug;
        toolbar += "\"";
        if (&d == pd) toolbar += " class=\"on\"";
        toolbar += ">";
        toolbar += d.title;
        toolbar += "</a>";
    }
    toolbar += "</div>\n<div class=\"toolbar\"><h1>";
    toolbar += pd->title;
    toolbar += "</h1><div class=\"seg\">";
    for (const InfoDef &i : infos) {
        toolbar += "<a href=\"/";
        toolbar += pd->slug;
        toolbar += "?info=";
        toolbar += i.slug;
        toolbar += "\"";
        if (i.code == info) toolbar += " class=\"on\"";
        toolbar += ">";
        toolbar += i.title;
        toolbar += "</a>";
    }
    toolbar += "</div></div>\n";

    std::string b = toolbar;
    if (!node_) return page (title, nav, b + "<p class=\"none\">no node</p>");

    // Ask NICE the same question NCP would: read everything known of this
    // entity, at the requested level of detail.
    nice::NiceRequest req;
    req.function    = nice::fn_read;
    req.entity_type = kind;
    req.info        = info;
    req.entity      = nice::ReqEntity::make_wild (kind, nice::ReqEntity::known);

    nice::ReplyDict replies (kind, const_cast<Node *> (node_));
    // Request all addresses.  The page filters unreachable nodes itself and
    // offers all=1.
    replies.want_every_address (true);
    int err = const_cast<Node *> (node_)->nice_read (req, replies);
    if (plan_ && kind == nice::Entity::area) {
        // Every region of the plan, whether or not anyone is there yet.
        plan_->refresh ();
        const routing::BaseRouter *r = node_->routing ();
        const auto *l2 = dynamic_cast<const routing::L2Router *> (r);
        std::map<unsigned, std::size_t> here;
        if (r) {
            here[r->homearea ()];               // this node's own
            for (const auto &[id, a] : r->adjacencies ())
                if (a) ++here[a->nodeid ().area ()];
        }
        std::string t;
        std::size_t live = 0;
        for (const Region &g : plan_->regions ()) {
            std::size_t n = 0;
            bool up = false;
            for (unsigned a = g.first.area (); a <= g.last.area (); ++a) {
                if (auto it = here.find (a); it != here.end ()) { up = true; n += it->second; }
                if (l2 && l2->area_reachable (a)) up = true;
            }
            live += up;
            t += "<tr><td class=\"addr\">" + g.areas () + "</td><td>" + escape (g.name)
               + "</td><td>" + (up ? badge ("Reachable")
                                   : std::string ("<span class=\"none\">nobody yet</span>"))
               + "</td><td>" + (n ? std::to_string (n) : std::string ()) + "</td></tr>";
        }
        b += "<section class=\"card wide\"><div class=\"card-head\"><h2 class=\"entity\">"
             "<span class=\"kind\">Numbering plan</span>Countries and regions</h2>"
             "<span class=\"meta\">" + std::to_string (live) + " of "
           + std::to_string (plan_->regions ().size ()) + " reachable</span></div>"
             "<table class=\"list\"><thead><tr><th>Area</th><th>Country or region</th>"
             "<th>State</th><th>Neighbours</th></tr></thead><tbody>" + t
           + "</tbody></table></section>\n";
        if (err != 0) return page (title, nav, b);      // not an area router
    }
    if (err != 0) {
        b += "<p class=\"none\">this node has nothing to say about ";
        b += escape (pd->title);
        b += "</p>\n";
        return page (title, nav, b);
    }

    nice::ParamDefs defs = nice::params_for (kind);
    std::vector<std::vector<nice::NiceReply *>> groups = replies.sorted (req);
    if (groups.empty ()) {
        b += "<p class=\"none\">none</p>\n";
        return page (title, nav, b);
    }

    // An entity with nothing to report is noise: a read of characteristics
    // names every node in the database but only the executor has any, and
    // a node in another area has no routing entry to report either.  Those
    // are hidden unless all=1, which is what the button at the foot sets.
    //
    // Hiding them matters more since node names are fetched: the older
    // test here was "unreachable and nameless", and a fetched list leaves
    // nothing nameless.
    std::size_t hidden = 0;
    // "Would be hidden", independent of whether we are hiding: with all=1
    // this is what decides whether offering to hide again makes sense.
    auto is_empty = [&] (const nice::NiceReply *rep,
                         const std::vector<std::string> &lines) {
        if (lines.empty ()) return true;
        // Only the node table has thousands of rows; a circuit or a line is
        // worth showing even when it is idle.
        if (kind != nice::Entity::node) return false;
        const nice::NiceNode &n = rep->entity.as_node ();
        // The executor is always worth showing, whatever it has to say.
        if (n.executor) return false;

        // A counters read gives every node the full set, nearly all of them
        // zero.  "Seconds since last zeroed" is this node's uptime rather
        // than anything about that node, so a set that is otherwise all
        // zero is a node we have never talked to.  Same test as the
        // "significant" one NSP applies, but at the page rather than in the
        // reply, so it covers whatever a layer chose to send.
        bool anything = false;
        for (const auto &[number, p] : rep->params) {
            if (!p.counter) { anything = true; break; }
            if (p.number == 0) continue;            // seconds since zeroed
            if (p.count.value || p.count.map) { anything = true; break; }
        }
        if (!anything) return true;

        if (!n.name.empty ()) return false;
        const nice::Param *state = rep->params.find (0);
        // Unreachable and nameless: nothing a reader is looking for.  Any
        // node carrying more than its state has something to say.
        if (state && state->value.is_number () && state->value.as_uint () == 5
            && rep->params.size () <= 1)
            return true;
        return false;
    };

    // One card per entity, its state as a badge in the corner.
    const bool counters = info == nice::info_counters;
    if (plan_ && kind == nice::Entity::area) plan_->refresh ();
    b += "<div class=\"grid\">\n";
    for (const auto &group : groups) {
        for (const nice::NiceReply *rep : group) {
            if (!rep) continue;
            std::vector<std::string> lines = rep->params.format (defs);
            if (is_empty (rep, lines)) {
                ++hidden;
                if (!all) continue;
            }
            b += "<section class=\"card\"><div class=\"card-head\">"
                 "<h2 class=\"entity\">";
            b += entity_title (rep->entity.str ());
            b += "</h2>";
            if (plan_ && kind == nice::Entity::area)
                b += "<span class=\"meta\">" + escape (plan_->names (rep->entity.as_area ()))
                   + "</span>";
            std::string state = value_of (lines, "State");
            if (!state.empty ()) b += badge (state);
            std::string sub = value_of (lines, "Substate");
            if (!sub.empty ()) b += badge (sub);
            b += "</div>\n";
            if (lines.empty ()) {
                b += "<p class=\"none\">no parameters</p></section>\n";
                continue;
            }
            b += counters ? "<table class=\"counters\">\n" : "<table>\n";
            for (const std::string &line : lines) {
                auto [k, v] = split_param (line);
                b += "<tr><th>";
                b += breaks (escape (k));
                b += "</th><td>";
                b += breaks (escape (v));
                b += "</td></tr>\n";
            }
            // A Multinet over TLS caller: whose token it gave.  Not a NICE
            // parameter, so NCP does not show it; the page does.
            if (kind == nice::Entity::circuit && !counters) {
                std::string cn = rep->entity.str ();
                if (auto eq = cn.find (" = "); eq != std::string::npos) cn.erase (0, eq + 3);
                if (std::string acct = tls_account (node_, cn); !acct.empty ())
                    b += "<tr><th>Account</th><td>" + escape (acct) + "</td></tr>\n";
            }
            b += "</table></section>\n";
        }
    }
    b += "</div>\n";

    // The link back to this same page with the other setting of "all".
    auto same_page = [&] (bool want_all) {
        std::string href = "/";
        href += pd->slug;
        const char *sep = "?";
        if (want_all) { href += "?all=1"; sep = "&amp;"; }
        if (info != nice::info_summary)
            for (const InfoDef &i : infos)
                if (i.code == info) {
                    href += sep;
                    href += "info=";
                    href += i.slug;
                }
        return href;
    };

    if (hidden && !all) {
        b += "<div class=\"note\"><p class=\"none\">";
        b += std::to_string (hidden);
        b += hidden == 1 ? " entry with nothing to report is not shown"
                         : " entries with nothing to report are not shown";
        b += "</p><a class=\"button\" href=\"";
        b += same_page (true);
        b += "\">Show all</a></div>\n";
    } else if (hidden && all) {
        // Showing them all, so offer the way back -- but only when there
        // is something to hide, or the button would do nothing.
        b += "<div class=\"note\"><a class=\"button\" href=\"";
        b += same_page (false);
        b += "\">Hide empty entries</a></div>\n";
    }
    return page (title, nav, b);
}

std::string Server::files_page (const Session *who) const
{
    const std::string head = site_head (node_, "files", true, who);
    const std::string title = (node_ ? node_->name () + " \xc2\xb7 " : std::string ())
                            + "Files";
    std::string b = "<div class=\"toolbar\"><h1>Files</h1></div>\n"
                  + files_nav (false, who != nullptr);
    if (!node_) return page (title, head, b + "<p class=\"none\">no node</p>");

    std::vector<FalSetup> fals;
    for (const ObjectConfig &o : node_->config ().objects ())
        if (is_fal (o)) fals.push_back (fal_setup (o));

    if (fals.empty ()) {
        b += "<div class=\"card\"><p class=\"none\">This node shares no "
             "files.  An <code>object</code> line for <code>dnfal</code>, "
             "object 17, makes it a file server: see the README, "
             "\"File access\".</p></div>\n";
        return page (title, head, b);
    }

    auto row = [] (std::string &t, const std::string &k, const std::string &v) {
        t += "<tr><th>";
        t += escape (k);
        t += "</th><td>";
        t += v;                         // already HTML
        t += "</td></tr>\n";
    };

    b += "<div class=\"grid\">\n";
    for (const FalSetup &f : fals) {
        DirStats root = dir_stats (f.root);
        std::string object = f.object->number
                           ? std::to_string (f.object->number) : std::string ();
        if (!f.object->name.empty ())
            object += (object.empty () ? "" : " ") + f.object->name;

        b += "<section class=\"card wide\"><div class=\"card-head\"><h2 class=\"entity\">"
             "<span class=\"kind\">Object</span>";
        b += escape (object);
        b += "</h2>";
        if (f.root.empty ())  b += "<span class=\"badge bad\">No directory</span>";
        else if (!root.exists) b += "<span class=\"badge bad\">Directory missing</span>";
        else                   b += "<span class=\"badge ok\">Serving</span>";
        b += "</div>\n<table>\n";
        row (b, "Program", escape (f.object->file));
        row (b, "Directory", f.root.empty () ? std::string ("<span class=\"none\">none given</span>")
                                             : escape (f.root));
        row (b, "Holds", escape (stats_text (root)));
        std::string access;
        if (!f.users.empty ())
            access = "<span class=\"badge warn\">Users file</span> each user as listed below";
        else if (f.rw)
            access = "<span class=\"badge warn\">Anyone, read and write</span>";
        else
            access = "<span class=\"badge ok\">Anyone, read only</span>";
        row (b, "Access", access);
        if (!f.users.empty ()) {
            std::string v = escape (f.users);
            if (users_file_exposed (f))
                v += " <span class=\"badge bad\">inside a shared directory</span>"
                     "<br><span class=\"none\">a user who may read there can "
                     "copy it, password hashes and all</span>";
            row (b, "Users file", v);
        }
        row (b, "Appears as", escape (os_name (f.ostype) + ", " + fs_name (f.filesys)));
        if (f.trace) row (b, "Trace", "on: every DAP message is logged");
        b += "</table></section>\n";

        if (f.users.empty ()) continue;

        // Who may connect.  Never the hashes: only whether there is one.
        b += "<section class=\"card wide\"><div class=\"card-head\"><h2 class=\"entity\">"
             "<span class=\"kind\">Users file</span>Who may connect</h2></div>\n";
        try {
            // As dnfal reads them: the configured file, then any extras
            // (the web configuration's own among them).
            std::vector<std::string> files { f.users };
            files.insert (files.end (), f.extra_users.begin (), f.extra_users.end ());
            dap::FalUsers users = dap::FalUsers::load_all (files, f.root);
            if (users.users ().empty () && users.proxies ().empty ()) {
                b += "<p class=\"none\">no entries: every connect is refused</p>";
            } else {
                b += "<table class=\"list\"><thead><tr><th>User</th><th>Access</th>"
                     "<th>Directory</th><th>Holds</th><th>Password</th></tr></thead>"
                     "<tbody>\n";
                for (const dap::FalUser &u : users.users ()) {
                    std::string dir = u.root;
                    std::string base = f.root;
                    if (!base.empty () && base.back () != '/') base += '/';
                    if (!base.empty () && dir.rfind (base, 0) == 0)
                        dir = dir.substr (base.size ());
                    if (dir.empty ()) dir = ".";
                    b += "<tr><td>";
                    b += escape (u.name == "*" ? std::string ("* (no user name)") : u.name);
                    b += "</td><td>";
                    b += u.writable ? "<span class=\"badge warn\">read and write</span>"
                                    : "<span class=\"badge ok\">read only</span>";
                    b += "</td><td class=\"dir\">";
                    b += escape (dir);
                    b += "</td><td><span class=\"none\">";
                    b += escape (stats_text (dir_stats (u.root)));
                    b += "</span></td><td>";
                    b += u.hash == "-" ? "<span class=\"none\">no password</span>"
                                       : "password";
                    b += "</td></tr>\n";
                }
                for (const auto &p : users.proxies ()) {
                    b += "<tr><td>";
                    b += escape (p.node + "::" + p.user);
                    b += "</td><td><span class=\"badge\">proxy</span></td><td class=\"dir\">";
                    b += p.local == "-" ? std::string ("<span class=\"none\">refused</span>")
                                        : "as " + escape (p.local);
                    b += "</td><td></td><td><span class=\"none\">none needed</span></td></tr>\n";
                }
                b += "</tbody></table>";
            }
        } catch (const std::exception &e) {
            b += "<p class=\"none\">cannot read it: ";
            b += escape (e.what ());
            b += "</p>";
        }
        b += "</section>\n";
    }
    b += "</div>\n";

    // The conversations with a file server right now.
    std::vector<session::Session::LinkInfo> now;
    if (session::Session *ses = node_->session ())
        for (const auto &l : ses->links ()) {
            std::string dn = l.destination.name;
            for (char &c : dn) c = static_cast<char> (std::toupper (static_cast<unsigned char> (c)));
            if (l.destination.num == 17 || dn == "FAL") now.push_back (l);
        }
    b += "<div class=\"section\">Connected now</div>\n<div class=\"card\">";
    if (now.empty ()) {
        b += "<p class=\"none\">nobody</p>";
    } else {
        b += "<table class=\"list\"><thead><tr><th>From</th><th>User</th>"
             "<th>State</th></tr></thead><tbody>\n";
        for (const auto &l : now) {
            b += "<tr><td>";
            b += escape (node_->nicenode (l.remote).str ());
            b += "</td><td>";
            b += l.user.empty () ? std::string ("<span class=\"none\">no user name</span>")
                                 : escape (l.user);
            if (l.proxy) b += " <span class=\"badge\">proxy</span>";
            b += "</td><td>";
            b += l.running ? badge ("Running") : badge ("Starting");
            b += "</td></tr>\n";
        }
        b += "</tbody></table>";
    }
    b += "</div>\n";
    return page (title, head, b);
}

}   // namespace decnet::http
