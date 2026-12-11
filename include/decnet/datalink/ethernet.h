// decnet/datalink/ethernet.h -- Ethernet circuits.
//
// Port of ethernet.py.  Device strings:
//
//   udp:<localport>:<host>:<remoteport>   Ethernet frames in UDP datagrams
//   bridge:<same>                         same as udp
//   tap:/dev/tapN                         TAP device
//   pcap:<interface>                      real interface, if libpcap is
//                                         available
//   vxlan:<port>[:<vni>[:<address>]]      VXLAN server (RFC 7348): remote
//                                         VTEPs join one LAN with us
//   vxlan:<host>:<port>[:<vni>]           VXLAN client of such a server;
//                                         an IPv6 host goes in brackets
//
// pcap needs CAP_NET_RAW.  It sends with the DECnet address
// AA-00-04-00-xx-xx as source without changing the interface address.

#ifndef DECNET_DATALINK_ETHERNET_H
#define DECNET_DATALINK_ETHERNET_H

#include "decnet/datalink/bc.h"

#include <chrono>
#include <map>
#include <mutex>
#include <vector>

namespace decnet::datalink {

// The parsed --device argument.
struct EthernetDevice {
    enum class Mode { udp, tap, pcap, vxlan, vxlan_client };

    Mode          mode = Mode::udp;
    // udp and vxlan_client: peer host; tap/pcap: the device; vxlan: local
    // address to bind, empty for any IPv4 address.
    std::string   destination;
    std::uint16_t dest_port = 0;
    std::uint16_t source_port = 0;
    std::uint32_t vni = 0;          // vxlan and vxlan_client

    static EthernetDevice parse (const std::string &device);
    std::string str () const;
};

// Common behaviour: a receive thread that turns frames into work items.
class Ethernet : public BcDatalink {
public:
    Ethernet (Element *owner, std::string name, EthernetDevice dev,
              bool random_address);
    ~Ethernet () override;

    void open () override;
    void close () override;
    // Did open () get the transport going?
    bool is_open () const noexcept { return thread_.joinable (); }

    // Must be called from each concrete class's destructor.  The receive
    // thread runs derived class code, so it has to be stopped before the
    // derived object is destroyed.
    void shutdown ();

    // allow and max_peers apply to vxlan only (--allow and --max).
    static std::unique_ptr<Datalink> create (
        Element *owner, const std::string &name, const std::string &device,
        bool random_address, const std::vector<std::string> &allow = {},
        unsigned max_peers = 16);

protected:
    // Open and close whatever carries the frames.  Return false if the
    // circuit cannot be brought up, which is logged and not fatal.
    virtual bool start_transport () = 0;
    virtual void stop_transport () = 0;

    // Runs on the receive thread until stopping() becomes true.
    virtual void receive_loop () = 0;

    bool stopping () const noexcept { return stopnow_.load (); }

    EthernetDevice dev_;
    Socket         socket_;

private:
    void run ();

    std::thread       thread_;
    std::atomic<bool> stopnow_ { false };
};

// Frames in UDP datagrams.  Port of ethernet._BridgeEth.
class BridgeEthernet : public Ethernet {
public:
    BridgeEthernet (Element *owner, std::string name, EthernetDevice dev,
                    bool random_address);

    ~BridgeEthernet () override { shutdown (); }

    void send_frame (const Bytes &frame) override;

protected:
    bool start_transport () override;
    void stop_transport () override;
    void receive_loop () override;

private:
    SourceAddress source_;
    HostAddress   dest_;
};

// A VXLAN server.  The circuit is one LAN made of this node and every
// remote VTEP that sends to our port with our VNI.  It switches frames
// between them, since DECnet needs every station on a LAN to hear the
// others.
//
// There is one UDP port.  A peer is whatever address and source port sends
// to it, and is answered there, so several can share a host or sit behind
// NAT.  A peer must therefore receive on the port it sends from, and keep
// to one: Linux's vxlan device needs "srcport" set to do that.
class VxlanEthernet : public Ethernet {
public:
    VxlanEthernet (Element *owner, std::string name, EthernetDevice dev,
                   bool random_address,
                   const std::vector<std::string> &allow, unsigned max_peers);
    ~VxlanEthernet () override { shutdown (); }

    void send_frame (const Bytes &frame) override;

    std::size_t peer_count ();

protected:
    bool start_transport () override;
    void stop_transport () override;
    void receive_loop () override;

private:
    using Clock = std::chrono::steady_clock;
    // Address and port, as text.
    using PeerKey = std::string;

    struct Peer {
        Endpoint          to;
        Clock::time_point heard;
    };

    bool allowed (const Endpoint &from);
    void expire (Clock::time_point now);
    // Send to the peer that has dest, or to all of them, but never back to
    // the one named except.  Caller holds mutex_.
    void forward (ByteView packet, const Bytes &dest, const PeerKey &except);

    std::vector<HostAddress> allow_;
    unsigned                 max_peers_;
    std::mutex               mutex_;     // peers_ and stations_
    std::map<PeerKey, Peer>  peers_;
    std::map<Bytes, PeerKey> stations_;  // MAC address to peer
};

// A VXLAN client: this node's Ethernet is a LAN that a VXLAN server, such
// as a VxlanEthernet on another node, keeps.  Everything goes to the
// server and comes from it, through one socket on a port of the system's
// choosing, so it works from behind NAT.  A header with no frame is sent
// when the link has been quiet for a while, and at once on opening: it
// keeps a NAT mapping open, and our server takes it as joining, so frames
// reach us before we have sent any.
class VxlanClientEthernet : public Ethernet {
public:
    VxlanClientEthernet (Element *owner, std::string name, EthernetDevice dev);
    ~VxlanClientEthernet () override { shutdown (); }

    void send_frame (const Bytes &frame) override;

protected:
    bool start_transport () override;
    void stop_transport () override;
    void receive_loop () override;

private:
    void send_packet (ByteView packet);

    std::mutex   mutex_;                // dest_ and the socket's sends
    HostAddress  dest_;
    std::atomic<std::int64_t> last_sent_ { 0 };   // steady clock, seconds
};

// A real interface via libpcap.  Port of ethernet._PcapEth.
//
// Opened in promiscuous mode, since the DECnet addresses are not the
// interface's own.  Capture is limited to inbound frames so our own
// transmissions are not received.
#if DN_HAVE_PCAP
class PcapEthernet : public Ethernet {
public:
    PcapEthernet (Element *owner, std::string name, EthernetDevice dev,
                  bool random_address);
    ~PcapEthernet () override;

    void send_frame (const Bytes &frame) override;

    // Rebuild the kernel filter when a port's addresses change.
    void filter_changed () override;

    // Hardware address of a named interface, or a null address if it has none
    // or does not exist.
    static Macaddr interface_address (const std::string &ifname);

protected:
    bool start_transport () override;
    void stop_transport () override;
    void receive_loop () override;

private:
    void install_filter ();

    // pcap_t, kept as void * so that libpcap's headers do not have to be
    // included by everything that includes this one.
    void       *pcap_ = nullptr;
    std::mutex  pcap_mutex_;      // send and filter changes race the reader
};
#endif  // DN_HAVE_PCAP

// A TAP device.  Port of ethernet._TapEth.
class TapEthernet : public Ethernet {
public:
    using Ethernet::Ethernet;
    ~TapEthernet () override { shutdown (); }

    void send_frame (const Bytes &frame) override;

protected:
    bool start_transport () override;
    void stop_transport () override;
    void receive_loop () override;
};

}   // namespace decnet::datalink

#endif  // DECNET_DATALINK_ETHERNET_H
