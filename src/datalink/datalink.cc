#include "decnet/datalink/datalink.h"

#include "decnet/common/logging.h"
#include "decnet/config.h"
#include "decnet/datalink/ethernet.h"
#include "decnet/datalink/ddcmp.h"
#include "decnet/datalink/multinet.h"
#include "decnet/common/socket.h"
#include "decnet/node.h"

#include <algorithm>
#include <set>

namespace decnet::datalink {

// ------------------------------------------------------------------ Port

Port::Port (Datalink *dl, Element *owner) noexcept
    : Element (dl), datalink_ (dl), owner_ (owner)
{
}

void Port::open ()
{
    DN_TRACE ("datalink {} open port", datalink_->name ());
    if (node ()) node ()->add_work (std::make_unique<Start> (datalink_));
}

void Port::close ()
{
    DN_TRACE ("datalink {} close port", datalink_->name ());
    if (node ()) node ()->add_work (std::make_unique<Stop> (datalink_));
}

void Port::restart ()
{
    DN_TRACE ("datalink {} restart port", datalink_->name ());
    if (node ()) node ()->add_work (std::make_unique<Restart> (datalink_));
}

// -------------------------------------------------------------- Datalink

Datalink::Datalink (Element *owner, std::string name) noexcept
    : Element (owner), name_ (std::move (name))
{
}

// --------------------------------------------------------- DatalinkLayer

std::unique_ptr<Datalink> DatalinkLayer::create (Element *owner,
                                                 const CircuitConfig &c)
{
    try {
        if (c.type == "Multinet")
            return Multinet::create (owner, c);
        if (c.type == "Ethernet")
            return Ethernet::create (owner, c.name, c.device,
                                     c.random_address, c.allow,
                                     c.max_connections);
        if (c.type == "DDCMP")
            return Ddcmp::create (owner, c.name, c.device);
        // PORT: GRE joins this switch as it is ported.
        DN_ERROR ("invalid datalink type {} for circuit {}", c.type, c.name);
    } catch (const std::exception &e) {
        DN_ERROR ("error initializing {} datalink {}: {}",
                  c.type, c.name, e.what ());
    }
    return nullptr;
}

DatalinkLayer::DatalinkLayer (Element *owner, const Config &config)
    : Element (owner)
{
    DN_DEBUG ("initializing data link layer");
    // Names a Multinet server must not give its circuits.
    std::set<std::string> configured;
    for (const CircuitConfig &c : config.circuits ())
        configured.insert (c.name);

    for (const CircuitConfig &c : config.circuits ()) {
        if (c.type == "Multinet" && is_multinet_server (c.device)) {
            try {
                auto srv = std::make_unique<MultinetServer> (
                    this, c, MultinetDevice::from (c), configured);
                std::lock_guard l (servers_m_);
                servers_.push_back (std::move (srv));
            } catch (const std::exception &e) {
                DN_ERROR ("error initializing Multinet server {}: {}",
                          c.name, e.what ());
            }
            continue;
        }
        std::unique_ptr<Datalink> dl = create (this, c);
        if (!dl) continue;      // create() has already logged why
        Datalink *raw = dl.get ();
        circuits_[c.name] = std::move (dl);
        order_.push_back (raw);
        DN_DEBUG ("initialized {} datalink {}", c.type, c.name);
    }
}

DatalinkLayer::~DatalinkLayer ()
{
    // The listening threads post work to the node; stop them first.
    for (auto &srv : servers_) srv->stop ();
}

bool is_multinet_server (const std::string &device)
{
    static const std::string tail = ":server";
    return device.size () >= tail.size ()
        && device.compare (device.size () - tail.size (), tail.size (),
                           tail) == 0;
}

std::string DatalinkLayer::add_server (const CircuitConfig &c)
{
    std::set<std::string> used;
    for (const auto &[n, dl] : circuits_) used.insert (n);
    try {
        auto srv = std::make_unique<MultinetServer> (
            this, c, MultinetDevice::from (c), std::move (used));
        srv->start ();
        std::lock_guard l (servers_m_);
        servers_.push_back (std::move (srv));
    } catch (const std::exception &e) {
        return e.what ();
    }
    return {};
}

std::vector<MultinetServer *> DatalinkLayer::servers (const std::string &name) const
{
    std::vector<MultinetServer *> out;
    for (const auto &s : servers_)
        if (s->name () == name) out.push_back (s.get ());
    return out;
}

std::unique_ptr<MultinetServer> DatalinkLayer::remove_server (MultinetServer *s)
{
    for (auto it = servers_.begin (); it != servers_.end (); ++it) {
        if (it->get () != s) continue;
        std::unique_ptr<MultinetServer> out;
        {
            std::lock_guard l (servers_m_);
            out = std::move (*it);
            servers_.erase (it);
        }
        out->stop ();
        return out;
    }
    return nullptr;
}

std::string DatalinkLayer::adopt_tls (unsigned port, Socket &conn,
                                      std::unique_ptr<tls::Session> &s,
                                      const Endpoint &peer,
                                      const std::string &token, bool websocket)
{
    std::lock_guard l (servers_m_);
    for (const auto &srv : servers_) {
        if (!srv->shares_https () || srv->port () != port) continue;
        std::string why;
        if (srv->adopt (conn, s, peer, token, why, websocket)) return {};
        return why;
    }
    return "no Multinet server on this port";
}

void DatalinkLayer::add_circuit (std::unique_ptr<Datalink> dl)
{
    Datalink *raw = dl.get ();
    const std::string name = raw->name ();
    order_.push_back (raw);
    circuits_[name] = std::move (dl);
    DN_DEBUG ("added datalink {}", name);
}

std::unique_ptr<Datalink> DatalinkLayer::remove_circuit (const std::string &name)
{
    auto it = circuits_.find (name);
    if (it == circuits_.end ()) return nullptr;
    std::unique_ptr<Datalink> dl = std::move (it->second);
    circuits_.erase (it);
    std::erase (order_, dl.get ());
    DN_DEBUG ("removed datalink {}", name);
    return dl;
}

Datalink *DatalinkLayer::circuit (const std::string &name) const
{
    // Circuit names are stored upper case, so upper case the lookup.
    std::string key;
    try {
        key = circname (name);
    } catch (const std::invalid_argument &) {
        return nullptr;
    }
    auto it = circuits_.find (key);
    return it == circuits_.end () ? nullptr : it->second.get ();
}

void DatalinkLayer::start ()
{
    DN_DEBUG ("starting datalink layer");
    for (Datalink *c : order_) {
        try {
            c->open ();
            DN_DEBUG ("started datalink {}", c->name ());
        } catch (const std::exception &e) {
            DN_ERROR ("error starting datalink {}: {}", c->name (), e.what ());
        }
    }
    for (auto &srv : servers_) {
        srv->start ();
        DN_DEBUG ("started Multinet server {}", srv->name ());
    }
}

void DatalinkLayer::stop ()
{
    DN_DEBUG ("stopping datalink layer");
    for (auto &srv : servers_) srv->stop ();
    for (Datalink *c : order_) {
        try {
            c->close ();
            DN_DEBUG ("stopped datalink {}", c->name ());
        } catch (const std::exception &e) {
            DN_ERROR ("error stopping datalink {}: {}", c->name (), e.what ());
        }
    }
}

}   // namespace decnet::datalink
