#include "decnet/datalink/ethernet.h"

#if DN_HAVE_PCAP
#include <pcap.h>
#endif

#include "decnet/common/logging.h"
#include "decnet/node.h"

#include <cerrno>
#include <charconv>
#include <cstring>
#include <stdexcept>

#ifndef _WIN32
#include <fcntl.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#ifdef __linux__
#include <linux/if.h>
#include <linux/if_tun.h>
#include <sys/ioctl.h>
#endif

namespace decnet::datalink {

namespace {

// VXLAN header: flags, three reserved bytes, VNI, one reserved byte.
constexpr std::size_t  vxlan_hdr_len = 8;
constexpr std::uint8_t vxlan_vni_valid = 0x08;
constexpr std::uint32_t vxlan_default_vni = 1;
// A client with nothing to send sends a bare header this often, which is
// well inside the server's idle time and most NATs' UDP timeouts.
constexpr std::chrono::seconds vxlan_keepalive (20);
// A peer silent this long is forgotten, which frees its --max slot.
constexpr std::chrono::seconds vxlan_peer_idle (300);
// Bound on the address table, so a peer inventing sources cannot grow it.
constexpr std::size_t vxlan_max_stations = 4096;

bool to_vni (std::string_view s, std::uint32_t &out)
{
    auto [p, ec] = std::from_chars (s.data (), s.data () + s.size (), out);
    return ec == std::errc () && p == s.data () + s.size () && out <= 0xffffff;
}

// The header, then the frame.
Bytes vxlan_encapsulate (std::uint32_t vni, ByteView frame)
{
    Bytes p = { vxlan_vni_valid, 0, 0, 0,
                static_cast<std::uint8_t> (vni >> 16),
                static_cast<std::uint8_t> (vni >> 8),
                static_cast<std::uint8_t> (vni), 0 };
    p.insert (p.end (), frame.begin (), frame.end ());
    return p;
}

// Is this a header for our VNI?  Then frame is what follows it: nothing,
// for a keepalive, or else a whole Ethernet frame.  False for anything
// else, including a frame too short or too long to be one.
bool vxlan_decapsulate (const std::uint8_t *buf, ssize_t n, std::uint32_t vni,
                        ByteView &frame)
{
    if (n < static_cast<ssize_t> (vxlan_hdr_len)) return false;
    std::uint32_t got = (std::uint32_t (buf[4]) << 16)
                      | (std::uint32_t (buf[5]) << 8) | buf[6];
    if (!(buf[0] & vxlan_vni_valid) || got != vni) return false;
    std::size_t len = static_cast<std::size_t> (n) - vxlan_hdr_len;
    if (len != 0 && (len <= ETH_HDR_LEN || len > ETH_HDR_LEN + ETH_MTU))
        return false;
    frame = ByteView (buf + vxlan_hdr_len, len);
    return true;
}

bool all_digits (std::string_view s)
{
    if (s.empty ()) return false;
    for (char ch : s) if (ch < '0' || ch > '9') return false;
    return true;
}

bool to_port (std::string_view s, std::uint16_t &out)
{
    unsigned v = 0;
    auto [p, ec] = std::from_chars (s.data (), s.data () + s.size (), v);
    if (ec != std::errc () || p != s.data () + s.size () || v > 65535)
        return false;
    out = static_cast<std::uint16_t> (v);
    return true;
}

std::vector<std::string> split (const std::string &s, char sep)
{
    std::vector<std::string> parts;
    std::string cur;
    for (char c : s) {
        if (c == sep) { parts.push_back (cur); cur.clear (); }
        else            cur += c;
    }
    parts.push_back (cur);
    return parts;
}

}   // namespace

// -------------------------------------------------------- device parsing

EthernetDevice EthernetDevice::parse (const std::string &device)
{
    std::vector<std::string> parts = split (device, ':');
    if (parts.size () < 2)
        throw std::invalid_argument ("invalid Ethernet device: " + device);

    EthernetDevice d;
    const std::string &api = parts[0];

    if (api == "udp" || api == "bridge") {
        // udp:<localport>:<host>:<remoteport>.  SIMH calls this "udp",
        // PyDECnet also accepts "bridge"; they mean the same thing.
        if (parts.size () != 4)
            throw std::invalid_argument ("Ethernet " + api
                                         + " needs localport:host:remoteport in "
                                         + device);
        d.mode = Mode::udp;
        if (!to_port (parts[1], d.source_port)
            || !to_port (parts[3], d.dest_port))
            throw std::invalid_argument ("invalid port in Ethernet device: "
                                         + device);
        d.destination = parts[2];
        if (d.destination.empty ())
            throw std::invalid_argument ("Ethernet " + api
                                         + " needs a peer host in " + device);
        return d;
    }
    if (api == "vxlan" && !all_digits (parts[1])) {
        // vxlan:<host>:<port>[:<vni>], the host in brackets if it is an
        // IPv6 address.  A server's device starts with its port instead.
        d.mode = Mode::vxlan_client;
        std::string rest = device.substr (6), port, vni;
        if (!rest.empty () && rest[0] == '[') {
            auto close = rest.find (']');
            if (close == std::string::npos || close + 1 >= rest.size ()
                || rest[close + 1] != ':')
                throw std::invalid_argument ("invalid VXLAN server address in "
                                             + device);
            d.destination = rest.substr (1, close - 1);
            rest = rest.substr (close + 2);
        } else {
            auto colon = rest.find (':');
            if (colon == std::string::npos)
                throw std::invalid_argument ("Ethernet vxlan needs host:port in "
                                             + device);
            d.destination = rest.substr (0, colon);
            rest = rest.substr (colon + 1);
        }
        std::vector<std::string> pv = split (rest, ':');
        if (d.destination.empty () || pv.size () > 2)
            throw std::invalid_argument ("Ethernet vxlan needs host:port[:vni] in "
                                         + device + " (an IPv6 host goes in "
                                         "brackets)");
        if (!to_port (pv[0], d.dest_port) || d.dest_port == 0)
            throw std::invalid_argument ("invalid port in Ethernet device: "
                                         + device);
        d.vni = vxlan_default_vni;
        if (pv.size () == 2 && !to_vni (pv[1], d.vni))
            throw std::invalid_argument ("invalid VNI in Ethernet device: "
                                         + device);
        return d;
    }
    if (api == "vxlan") {
        // vxlan:<port>[:<vni>[:<address>]].  The address is last because
        // an IPv6 one has colons of its own.
        d.mode = Mode::vxlan;
        if (!to_port (parts[1], d.source_port) || d.source_port == 0)
            throw std::invalid_argument ("invalid port in Ethernet device: "
                                         + device);
        d.dest_port = d.source_port;
        d.vni = vxlan_default_vni;
        if (parts.size () > 2 && !to_vni (parts[2], d.vni))
            throw std::invalid_argument ("invalid VNI in Ethernet device: "
                                         + device);
        for (std::size_t i = 3; i < parts.size (); ++i)
            d.destination += (i > 3 ? ":" : "") + parts[i];
        return d;
    }
    if (api == "tap")  { d.mode = Mode::tap;  d.destination = parts[1]; return d; }
    if (api == "pcap") { d.mode = Mode::pcap; d.destination = parts[1]; return d; }

    throw std::invalid_argument ("unknown Ethernet circuit type " + api);
}

std::string EthernetDevice::str () const
{
    switch (mode) {
    case Mode::udp:
        return "udp local :" + std::to_string (source_port) + " peer "
             + destination + ":" + std::to_string (dest_port);
    case Mode::tap:  return "tap " + destination;
    case Mode::pcap: return "pcap " + destination;
    case Mode::vxlan:
        return "vxlan server " + (destination.empty () ? "*" : destination)
             + ":" + std::to_string (source_port) + " vni "
             + std::to_string (vni);
    case Mode::vxlan_client:
        return "vxlan client of " + destination + ":"
             + std::to_string (dest_port) + " vni " + std::to_string (vni);
    }
    return {};
}

// ------------------------------------------------------------- Ethernet

Ethernet::Ethernet (Element *owner, std::string name, EthernetDevice dev,
                    bool random_address)
    : BcDatalink (owner, std::move (name), random_address),
      dev_ (std::move (dev))
{
    DN_DEBUG ("Ethernet datalink {} initialized: {}, address {}", name_,
              dev_.str (), hwaddr ().str ());
}

Ethernet::~Ethernet ()
{
    // Backstop only.  Concrete classes call shutdown() from their own
    // destructors.
    stopnow_.store (true);
    if (thread_.joinable ()) thread_.join ();
}

void Ethernet::shutdown ()
{
    close ();
}

void Ethernet::open ()
{
    if (thread_.joinable ()) return;
    if (!start_transport ()) {
        DN_ERROR ("cannot open Ethernet circuit {}", name_);
        return;
    }
    stopnow_.store (false);
    thread_ = std::thread ([this] { run (); });
}

void Ethernet::close ()
{
    stopnow_.store (true);
    if (thread_.joinable ()) thread_.join ();
    stop_transport ();
}

void Ethernet::run ()
{
    // Name the thread node.circuit, as PyDECnet does, so two nodes in one
    // process can be told apart in the log.
    logging::set_thread_name ((node () ? node ()->name () + "." : "") + name_);
    DN_TRACE ("Ethernet receive thread started for {}", name_);
    try {
        receive_loop ();
    } catch (const std::exception &e) {
        DN_ERROR ("exception in Ethernet receive thread for {}: {}",
                  name_, e.what ());
    }
    DN_TRACE ("Ethernet receive thread for {} exiting", name_);
}

std::unique_ptr<Datalink> Ethernet::create (
    Element *owner, const std::string &name, const std::string &device,
    bool random_address, const std::vector<std::string> &allow,
    unsigned max_peers)
{
    EthernetDevice dev = EthernetDevice::parse (device);
    switch (dev.mode) {
    case EthernetDevice::Mode::udp:
        return std::make_unique<BridgeEthernet> (owner, name, dev,
                                                 random_address);
    case EthernetDevice::Mode::tap:
        // Always a made-up address: the TAP device's own is the host's
        // side of it, not ours, and MOP answers from this one.
        return std::make_unique<TapEthernet> (owner, name, dev, true);
    case EthernetDevice::Mode::vxlan:
        return std::make_unique<VxlanEthernet> (owner, name, dev,
                                                random_address, allow,
                                                max_peers);
    case EthernetDevice::Mode::vxlan_client:
        return std::make_unique<VxlanClientEthernet> (owner, name, dev);
    case EthernetDevice::Mode::pcap:
#if DN_HAVE_PCAP
        return std::make_unique<PcapEthernet> (owner, name, dev,
                                               random_address);
#else
        DN_ERROR ("pcap Ethernet circuits need libpcap, which was not found "
                  "when this was built ({}); see make features", name);
        return nullptr;
#endif
    }
    return nullptr;
}

// ---------------------------------------------------------- PcapEthernet

#if DN_HAVE_PCAP

Macaddr PcapEthernet::interface_address (const std::string &ifname)
{
#ifdef __linux__
    int fd = ::socket (AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return { };
    ifreq ifr {};
    std::strncpy (ifr.ifr_name, ifname.c_str (), IFNAMSIZ - 1);
    Macaddr result;
    if (::ioctl (fd, SIOCGIFHWADDR, &ifr) == 0) {
        std::array<std::uint8_t, 6> a {};
        std::memcpy (a.data (), ifr.ifr_hwaddr.sa_data, 6);
        result = Macaddr (a);
    }
    ::close (fd);
    return result;
#else
    (void) ifname;
    return { };
#endif
}

PcapEthernet::PcapEthernet (Element *owner, std::string name,
                            EthernetDevice dev, bool random_address)
    : Ethernet (owner, std::move (name), dev, random_address)
{
    // Use the interface's address as the circuit address unless a random one
    // was requested.  MOP reports it; routing sets its own port to the DECnet
    // address.
    if (!random_address) {
        Macaddr a = interface_address (dev_.destination);
        if (a != Macaddr ()) {
            set_hwaddr (a);
            DN_DEBUG ("Ethernet {} using hardware address {} of {}", name_,
                      a.str (), dev_.destination);
        } else {
            DN_DEBUG ("Ethernet {}: no hardware address for {}", name_,
                      dev_.destination);
        }
    }
}

// libpcap read timeout, as in PyDECnet.
constexpr int pcap_timeout_ms = 100;

PcapEthernet::~PcapEthernet () { shutdown (); }

bool PcapEthernet::start_transport ()
{
    char err[PCAP_ERRBUF_SIZE] = "";
    // Promiscuous, since DECnet addresses are not the interface's own.
    //
    // pcap_create is used for immediate mode.  Without it, on Linux, frames
    // are held until the TPACKET_V3 block timeout expires, delaying every
    // frame by up to the read timeout.
    pcap_t *p = pcap_create (dev_.destination.c_str (), err);
    if (p) {
        pcap_set_snaplen (p, static_cast<int> (ETH_MTU + 64));
        pcap_set_promisc (p, 1);
        pcap_set_timeout (p, pcap_timeout_ms);
        pcap_set_immediate_mode (p, 1);
        int rc = pcap_activate (p);
        if (rc < 0) {
            DN_ERROR ("cannot open {} for {}: {}", dev_.destination, name_,
                      pcap_geterr (p));
            pcap_close (p);
            return false;
        }
        // A positive code is a warning: the handle is usable.
        if (rc > 0) DN_DEBUG ("opening {}: {}", dev_.destination,
                              pcap_statustostr (rc));
    } else {
        // No handle at all from pcap_create, which should not happen.  Fall
        // back to the old call so a working capture is not lost over it.
        DN_DEBUG ("pcap_create failed for {}: {}", dev_.destination, err);
        p = pcap_open_live (dev_.destination.c_str (),
                            static_cast<int> (ETH_MTU + 64), 1,
                            pcap_timeout_ms, err);
        if (!p) {
            DN_ERROR ("cannot open {} for {}: {}", dev_.destination, name_,
                      err);
            return false;
        }
        if (err[0]) DN_DEBUG ("opening {}: {}", dev_.destination, err);
    }

    if (pcap_datalink (p) != DLT_EN10MB) {
        DN_ERROR ("{} is not an Ethernet interface ({})", dev_.destination,
                  pcap_datalink_val_to_name (pcap_datalink (p)));
        pcap_close (p);
        return false;
    }
    // Inbound only.  Without this every frame we transmit is captured on
    // the way out and handed back to us as though a neighbour had sent it.
    if (pcap_setdirection (p, PCAP_D_IN) < 0)
        DN_DEBUG ("{}: cannot restrict capture to inbound frames: {}",
                  dev_.destination, pcap_geterr (p));

    {
        std::lock_guard lock (pcap_mutex_);
        pcap_ = p;
    }
    install_filter ();
    DN_DEBUG ("Ethernet {} capturing on {}", name_, dev_.destination);
    return true;
}

void PcapEthernet::stop_transport ()
{
    std::lock_guard lock (pcap_mutex_);
    if (!pcap_) return;
    pcap_close (static_cast<pcap_t *> (pcap_));
    pcap_ = nullptr;
}

void PcapEthernet::filter_changed ()
{
    install_filter ();
}

void PcapEthernet::install_filter ()
{
    std::string expr = filter_expression ();
    std::lock_guard lock (pcap_mutex_);
    if (!pcap_ || expr.empty ()) return;

    pcap_t *p = static_cast<pcap_t *> (pcap_);
    bpf_program prog {};
    if (pcap_compile (p, &prog, expr.c_str (), 1, PCAP_NETMASK_UNKNOWN) < 0) {
        // Not fatal: receive_frame checks every frame anyway, so a filter
        // we could not compile costs efficiency, not correctness.
        DN_DEBUG ("{}: cannot compile filter \"{}\": {}", name_, expr,
                  pcap_geterr (p));
        return;
    }
    if (pcap_setfilter (p, &prog) < 0)
        DN_DEBUG ("{}: cannot install filter: {}", name_, pcap_geterr (p));
    else
        DN_TRACE ("{} filter: {}", name_, expr);
    pcap_freecode (&prog);
}

void PcapEthernet::receive_loop ()
{
    pcap_t *p;
    {
        std::lock_guard lock (pcap_mutex_);
        p = static_cast<pcap_t *> (pcap_);
    }
    if (!p) return;

    // Poll the handle where possible so stop requests are handled promptly.
    int fd = pcap_get_selectable_fd (p);

    auto handler = [] (u_char *user, const pcap_pkthdr *h, const u_char *bytes) {
        auto *self = reinterpret_cast<PcapEthernet *> (user);
        if (h->caplen < ETH_HDR_LEN) return;
        self->receive_frame (ByteView (bytes, h->caplen));
    };

    for (;;) {
        if (stopping ()) return;
        if (fd >= 0) {
            PollResult r = poll_socket (fd, true, false, poll_timeout_ms);
            if (stopping ()) return;
            if (r.error) return;
            if (r.timeout || !r.readable) continue;
        }
        int n = pcap_dispatch (p, -1, handler,
                               reinterpret_cast<u_char *> (this));
        if (n == -1) {
            DN_ERROR ("capture error on {}: {}", name_, pcap_geterr (p));
            return;
        }
        if (n == -2) return;            // pcap_breakloop
    }
}

void PcapEthernet::send_frame (const Bytes &frame)
{
    std::lock_guard lock (pcap_mutex_);
    if (!pcap_) return;
    // Send errors are ignored; a lost frame is handled by the layers above.
    (void) pcap_inject (static_cast<pcap_t *> (pcap_), frame.data (),
                        frame.size ());
}

#endif  // DN_HAVE_PCAP

// -------------------------------------------------------- BridgeEthernet

BridgeEthernet::BridgeEthernet (Element *owner, std::string name,
                                EthernetDevice dev, bool random_address)
    : Ethernet (owner, std::move (name), dev, random_address),
      source_ ("", dev.source_port),
      dest_ (dev.destination, dev.dest_port)
{
}

bool BridgeEthernet::start_transport ()
{
    socket_ = create_udp (dest_, source_);
    if (!socket_) {
        DN_TRACE ("Ethernet {} could not bind to :{}", name_,
                  dev_.source_port);
        return false;
    }
    DN_DEBUG ("Ethernet {} bound to :{}, peer {}", name_, dev_.source_port,
              dest_.str ());
    return true;
}

void BridgeEthernet::stop_transport () { socket_.close (); }

void BridgeEthernet::receive_loop ()
{
    std::uint8_t buf[ETH_MTU + 64];
    for (;;) {
        PollResult p = poll_socket (socket_.fd (), true, false,
                                    poll_timeout_ms);
        if (stopping ()) return;
        if (p.error) {
            // Transient datagram errors (e.g. ICMP unreachable) are not fatal.
            DN_TRACE ("transient error on {}, continuing", name_);
            continue;
        }
        if (p.timeout || !p.readable) continue;

        Endpoint from;
        ssize_t n = recv_datagram (socket_.fd (), buf, sizeof buf, from);
        if (n < 0) continue;
        // Only listen to the peer we were configured to talk to.
        if (!dest_.valid (from)) continue;
        // Anything shorter than a header cannot be a frame.
        if (n <= static_cast<ssize_t> (ETH_HDR_LEN)) continue;
        // A source routed frame is not something DECnet uses; drop it, as
        // PyDECnet does with the same check on the source address.
        if (buf[6] & 1) continue;
        receive_frame (ByteView (buf, static_cast<std::size_t> (n)));
    }
}

void BridgeEthernet::send_frame (const Bytes &frame)
{
    // Send errors are ignored, as in PyDECnet.
    if (!socket_) return;
    const Endpoint *to = dest_.destination ();
    if (!to) return;
    (void) send_datagram (socket_.fd (),
                          ByteView (frame.data (), frame.size ()), *to);
}

// --------------------------------------------------------- VxlanEthernet

VxlanEthernet::VxlanEthernet (Element *owner, std::string name,
                              EthernetDevice dev, bool random_address,
                              const std::vector<std::string> &allow,
                              unsigned max_peers)
    : Ethernet (owner, std::move (name), dev, random_address),
      max_peers_ (max_peers)
{
    for (const std::string &h : allow)
        allow_.emplace_back (h, 0);
}

bool VxlanEthernet::start_transport ()
{
    HostAddress local (dev_.destination, dev_.source_port);
    SourceAddress source (dev_.destination, dev_.source_port);
    socket_ = create_udp (local, source);
    if (!socket_) {
        DN_ERROR ("{}: cannot bind UDP {}", name_, source.str ());
        return false;
    }
    DN_DEBUG ("Ethernet {} serving VXLAN on {}, vni {}", name_, source.str (),
              dev_.vni);
    return true;
}

void VxlanEthernet::stop_transport ()
{
    std::lock_guard lock (mutex_);
    socket_.close ();
    peers_.clear ();
    stations_.clear ();
}

std::size_t VxlanEthernet::peer_count ()
{
    std::lock_guard lock (mutex_);
    return peers_.size ();
}

bool VxlanEthernet::allowed (const Endpoint &from)
{
    if (allow_.empty ()) return true;
    for (HostAddress &a : allow_) {
        a.resolve ();
        if (a.valid (from)) return true;
    }
    return false;
}

void VxlanEthernet::expire (Clock::time_point now)
{
    std::lock_guard lock (mutex_);
    for (auto it = peers_.begin (); it != peers_.end (); ) {
        if (now - it->second.heard < vxlan_peer_idle) { ++it; continue; }
        DN_DEBUG ("{}: VXLAN peer {} timed out", name_, it->first);
        std::erase_if (stations_, [&] (const auto &s) {
            return s.second == it->first;
        });
        it = peers_.erase (it);
    }
}

void VxlanEthernet::forward (ByteView packet, const Bytes &dest,
                             const PeerKey &except)
{
    if (!socket_) return;
    // Group addresses are never learned, so they are flooded.
    if (auto s = stations_.find (dest); s != stations_.end ()) {
        if (s->second == except) return;
        if (auto p = peers_.find (s->second); p != peers_.end ())
            (void) send_datagram (socket_.fd (), packet, p->second.to);
        return;
    }
    for (const auto &[key, peer] : peers_)
        if (key != except)
            (void) send_datagram (socket_.fd (), packet, peer.to);
}

void VxlanEthernet::receive_loop ()
{
    // Room to spare, so an oversize frame is seen as such, not truncated.
    std::uint8_t buf[vxlan_hdr_len + ETH_MTU + 128];
    for (;;) {
        PollResult p = poll_socket (socket_.fd (), true, false,
                                    poll_timeout_ms);
        if (stopping ()) return;
        expire (Clock::now ());
        // Transient datagram errors (a peer gone away) are not fatal.
        if (p.error || p.timeout || !p.readable) continue;

        Endpoint from;
        ssize_t n = recv_datagram (socket_.fd (), buf, sizeof buf, from);
        ByteView frame;
        if (!vxlan_decapsulate (buf, n, dev_.vni, frame)) continue;
        // A header alone is a client keeping its place.
        const bool keepalive = frame.empty ();
        // A group source address is not a station.
        if (!keepalive && (frame[6] & 1)) continue;
        if (!allowed (from)) {
            DN_TRACE ("{}: VXLAN from {} is not allowed", name_, from.str ());
            continue;
        }

        PeerKey key = from.str ();

        {
            std::lock_guard lock (mutex_);
            auto it = peers_.find (key);
            if (it == peers_.end ()) {
                if (peers_.size () >= max_peers_) {
                    DN_TRACE ("{}: VXLAN peer {} refused, already {} (--max)",
                              name_, key, peers_.size ());
                    continue;
                }
                DN_DEBUG ("{}: new VXLAN peer {}", name_, key);
                it = peers_.emplace (key, Peer { from, {} }).first;
            }
            it->second.heard = Clock::now ();
            if (keepalive) continue;

            Bytes dest (frame.begin (), frame.begin () + 6);
            Bytes src (frame.begin () + 6, frame.begin () + 12);
            // Is it for this node alone?  Then there is nothing to relay.
            bool ours = std::equal (dest.begin (), dest.end (),
                                    hwaddr_.view ().begin ());
            for (const auto &port : ports_) {
                Macaddr m = port->macaddr ();
                ours = ours || std::equal (dest.begin (), dest.end (),
                                           m.view ().begin ());
            }
            if (stations_.size () < vxlan_max_stations
                || stations_.count (src))
                stations_[src] = key;
            if (!ours)
                forward (ByteView (buf, static_cast<std::size_t> (n)), dest,
                         key);
        }
        receive_frame (frame);
    }
}

void VxlanEthernet::send_frame (const Bytes &frame)
{
    if (frame.size () < ETH_HDR_LEN) return;
    Bytes packet = vxlan_encapsulate (dev_.vni,
                                      ByteView (frame.data (), frame.size ()));
    Bytes dest (frame.begin (), frame.begin () + 6);
    std::lock_guard lock (mutex_);
    forward (ByteView (packet.data (), packet.size ()), dest, PeerKey ());
}

// --------------------------------------------------- VxlanClientEthernet

namespace {

std::int64_t now_seconds ()
{
    return std::chrono::duration_cast<std::chrono::seconds> (
        std::chrono::steady_clock::now ().time_since_epoch ()).count ();
}

}   // namespace

VxlanClientEthernet::VxlanClientEthernet (Element *owner, std::string name,
                                          EthernetDevice dev)
    // Always a made-up address: there is no hardware here to take one
    // from, and MOP and the server's switching both need one.
    : Ethernet (owner, std::move (name), dev, true),
      // Looked up again each minute, so a server named before the network
      // is up is found once it is.
      dest_ (dev.destination, dev.dest_port, std::chrono::seconds (60))
{
}

bool VxlanClientEthernet::start_transport ()
{
    std::lock_guard lock (mutex_);
    const Endpoint *e = dest_.destination ();
    int family = e ? e->family : AF_INET;
    // Any local port, the same for as long as the circuit is open: the
    // server answers wherever we send from.
    socket_ = SourceAddress ("", 0).bind_socket (family, SOCK_DGRAM);
    if (!socket_) {
        DN_ERROR ("{}: cannot open a UDP socket", name_);
        return false;
    }
    if (!e)
        DN_WARN ("{}: cannot find VXLAN server {} yet; trying again each "
                 "minute", name_, dest_.str ());
    DN_DEBUG ("Ethernet {} is a VXLAN client of {}, vni {}", name_,
              dest_.str (), dev_.vni);
    last_sent_.store (0);           // say hello at once
    return true;
}

void VxlanClientEthernet::stop_transport ()
{
    std::lock_guard lock (mutex_);
    socket_.close ();
}

void VxlanClientEthernet::send_packet (ByteView packet)
{
    std::lock_guard lock (mutex_);
    if (!socket_) return;
    const Endpoint *to = dest_.destination ();
    if (!to) return;
    // Errors are a lost frame, as on any Ethernet.
    (void) send_datagram (socket_.fd (), packet, *to);
    last_sent_.store (now_seconds ());
}

void VxlanClientEthernet::receive_loop ()
{
    std::uint8_t buf[vxlan_hdr_len + ETH_MTU + 128];
    for (;;) {
        if (now_seconds () - last_sent_.load () >= vxlan_keepalive.count ()) {
            Bytes hello = vxlan_encapsulate (dev_.vni, ByteView ());
            send_packet (ByteView (hello.data (), hello.size ()));
        }
        PollResult p = poll_socket (socket_.fd (), true, false,
                                    poll_timeout_ms);
        if (stopping ()) return;
        // An ICMP error from a server not up yet: carry on.
        if (p.error || p.timeout || !p.readable) continue;

        Endpoint from;
        ssize_t n = recv_datagram (socket_.fd (), buf, sizeof buf, from);
        {
            // Only from the server.
            std::lock_guard lock (mutex_);
            if (n < 0 || !dest_.valid (from)) continue;
        }
        ByteView frame;
        if (!vxlan_decapsulate (buf, n, dev_.vni, frame) || frame.empty ())
            continue;
        if (frame[6] & 1) continue;     // a group source is not a station
        receive_frame (frame);
    }
}

void VxlanClientEthernet::send_frame (const Bytes &frame)
{
    if (frame.size () < ETH_HDR_LEN) return;
    Bytes packet = vxlan_encapsulate (dev_.vni,
                                      ByteView (frame.data (), frame.size ()));
    send_packet (ByteView (packet.data (), packet.size ()));
}

// ----------------------------------------------------------- TapEthernet

bool TapEthernet::start_transport ()
{
#ifdef __linux__
    int fd = ::open ("/dev/net/tun", O_RDWR);
    if (fd < 0) {
        DN_ERROR ("cannot open /dev/net/tun for {}: {}", name_,
                  std::strerror (errno));
        return false;
    }
    ifreq ifr {};
    ifr.ifr_flags = IFF_TAP | IFF_NO_PI;
    // The device string is the interface name, with or without a path.
    std::string dev = dev_.destination;
    if (auto slash = dev.rfind ('/'); slash != std::string::npos)
        dev = dev.substr (slash + 1);
    std::strncpy (ifr.ifr_name, dev.c_str (), IFNAMSIZ - 1);
    // With CAP_NET_ADMIN, TUNSETIFF makes a device that is not there yet.
    // One made here is kept (persistent) so that a simulator attached to
    // it by pcap keeps it over a restart of decnetd, and is brought up, as
    // nothing else will.  A device someone else made is left as it is.
    const bool existed = ::access (("/sys/class/net/" + dev).c_str (), F_OK) == 0;
    if (::ioctl (fd, TUNSETIFF, &ifr) < 0) {
        DN_ERROR ("cannot attach to tap device {}: {}", dev,
                  std::strerror (errno));
        if (!existed && (errno == EPERM || errno == EACCES))
            DN_ERROR ("making tap device {} needs CAP_NET_ADMIN; or make it "
                      "first: ip tuntap add dev {} mode tap", dev, dev);
        ::close (fd);
        return false;
    }
    if (!existed) {
        if (::ioctl (fd, TUNSETPERSIST, 1) < 0)
            DN_WARN ("tap device {}: cannot keep it: {}", ifr.ifr_name,
                     std::strerror (errno));
        DN_INFO ("Ethernet {}: made tap device {}", name_, ifr.ifr_name);
    }
    if (int s = ::socket (AF_INET, SOCK_DGRAM, 0); s >= 0) {
        ifreq up {};
        std::memcpy (up.ifr_name, ifr.ifr_name, IFNAMSIZ);
        if (::ioctl (s, SIOCGIFFLAGS, &up) == 0 && !(up.ifr_flags & IFF_UP)) {
            up.ifr_flags |= IFF_UP;
            if (::ioctl (s, SIOCSIFFLAGS, &up) < 0)
                DN_WARN ("tap device {} is down and cannot be brought up: {}; "
                         "ip link set {} up", ifr.ifr_name,
                         std::strerror (errno), ifr.ifr_name);
        }
        ::close (s);
    }
    socket_ = Socket (fd);
    DN_DEBUG ("Ethernet {} attached to tap device {}", name_, ifr.ifr_name);
    return true;
#else
    DN_ERROR ("tap circuits are only implemented for Linux ({})", name_);
    return false;
#endif
}

void TapEthernet::stop_transport () { socket_.close (); }

void TapEthernet::receive_loop ()
{
    std::uint8_t buf[ETH_MTU + 64];
    for (;;) {
        PollResult p = poll_socket (socket_.fd (), true, false,
                                    poll_timeout_ms);
        if (stopping ()) return;
        if (p.error) return;
        if (p.timeout || !p.readable) continue;

#ifdef _WIN32
        ssize_t n = -1;                 // tap is Linux only; never started
#else
        ssize_t n = ::read (socket_.fd (), buf, sizeof buf);
#endif
        if (n <= static_cast<ssize_t> (ETH_HDR_LEN)) continue;
        receive_frame (ByteView (buf, static_cast<std::size_t> (n)));
    }
}

void TapEthernet::send_frame (const Bytes &frame)
{
    if (!socket_) return;
    // Send errors are ignored.  The result is assigned because write() is
    // warn_unused_result.
#ifdef _WIN32
    ssize_t n = -1;                     // tap is Linux only; never started
#else
    ssize_t n = ::write (socket_.fd (), frame.data (), frame.size ());
#endif
    if (n < 0)
        DN_TRACE ("send failed on {}: {}", name_, std::strerror (errno));
}

}   // namespace decnet::datalink
