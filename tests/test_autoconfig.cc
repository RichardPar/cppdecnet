// MOP AUTOCONFIG: the leases and how addresses are chosen, the CONFIG_xxxx
// names, the load messages, and a station asking for its file over a
// (UDP-carried) Ethernet.  Without DN_WITH_MOPAUTO, only that it is left
// out.

#include "harness.h"

#include "decnet/mop/packets.h"

#ifdef DN_WITH_MOPAUTO

#include "decnet/common/socket.h"
#include "decnet/config.h"
#include "decnet/datalink/bc.h"
#include "decnet/mop/autoconfig.h"
#include "decnet/mop/mop.h"
#include "decnet/node.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <future>
#include <set>
#include <thread>

using namespace decnet;
using namespace decnet::mop;
namespace fs = std::filesystem;

namespace {

struct TempDir {
    fs::path path;
    TempDir ()
    {
        path = fs::temp_directory_path ()
             / ("dnmopac-" + std::to_string (::getpid ()) + "-"
                + std::to_string (std::chrono::steady_clock::now ()
                                      .time_since_epoch ().count ()));
        fs::create_directories (path);
    }
    ~TempDir () { std::error_code ec; fs::remove_all (path, ec); }
    std::string file () const { return (path / "mop-autoconfig").string (); }
};

Macaddr mac (const char *s) { return Macaddr::parse (s); }
Nodeid at (const char *s) { return Nodeid::parse (s); }

AutoConfigSettings range (const char *first, const char *last, long long lease = 3600)
{
    AutoConfigSettings s;
    s.enabled = true;
    s.first = at (first);
    s.last = at (last);
    s.lease = lease;
    return s;
}

}   // namespace

// ---------------------------------------------------------------- names

DN_TEST (autoconfig, config_names_are_four_hex_digits)
{
    ConfigRequest r = AutoConfig::parse_program ("CONFIG_74A0");
    DN_ASSERT (r.ok && r.current && *r.current == at ("29.160"));
    r = AutoConfig::parse_program ("config_74a0");
    DN_ASSERT (r.ok && r.current && *r.current == at ("29.160"));
    r = AutoConfig::parse_program ("CONFIG_FFFF");
    DN_ASSERT (r.ok && !r.current);
    DN_ASSERT (!AutoConfig::parse_program ("CONFIG_74A").ok);
    DN_ASSERT (!AutoConfig::parse_program ("CONFIG_74AG").ok);
    DN_ASSERT (!AutoConfig::parse_program ("VMB.EXE").ok);
    DN_ASSERT_EQ (AutoConfig::program_name (at ("29.150")), std::string ("CONFIG_7496"));
    DN_ASSERT_EQ (AutoConfig::program_name (std::nullopt), std::string ("CONFIG_FFFF"));
}

DN_TEST (autoconfig, load_messages_round_trip)
{
    RequestProgram q;
    q.program = PROGRAM_MANAGEMENT;
    q.software = SoftwareId::named ("CONFIG_FFFF");
    q.info = { 0x90, 0x01, 0x01, 0x01 };
    auto p = MopPacketBase::parse_frame (q.encode_packet ());
    auto *q2 = dynamic_cast<RequestProgram *> (p.get ());
    DN_ASSERT (q2);
    DN_ASSERT_EQ (q2->software.text, std::string ("CONFIG_FFFF"));
    DN_ASSERT_EQ (q2->program, std::uint8_t (PROGRAM_MANAGEMENT));
    DN_ASSERT (q2->info == q.info);

    const std::string text = "ADDRESS 29.160\r\n";
    MemoryLoadTransfer m = MemoryLoadTransfer::of (
        0, ByteView (reinterpret_cast<const std::uint8_t *> (text.data ()), text.size ()), 0x1234);
    p = MopPacketBase::parse_frame (m.encode_packet ());
    auto *m2 = dynamic_cast<MemoryLoadTransfer *> (p.get ());
    DN_ASSERT (m2);
    Bytes img = m2->image ();
    DN_ASSERT_EQ (std::string (img.begin (), img.end ()), text);
    DN_ASSERT_EQ (m2->rest.back (), std::uint8_t (0));      // transfer address, little end first
    DN_ASSERT_EQ (m2->rest[m2->rest.size () - 4], std::uint8_t (0x34));

    RequestMemoryLoad a;
    a.load_number = 1;
    p = MopPacketBase::parse_frame (a.encode_packet ());
    DN_ASSERT (dynamic_cast<RequestMemoryLoad *> (p.get ()));
    p = MopPacketBase::parse_frame (AssistanceVolunteer ().encode_packet ());
    DN_ASSERT (dynamic_cast<AssistanceVolunteer *> (p.get ()));
}

DN_TEST (autoconfig, parameter_load_round_trips)
{
    // The example in doc/mop-parameter-load.md.
    LoadParameters p;
    p.target_name = "HOMER";
    p.target = at ("29.160");
    p.host_name = "CPPNOD";
    p.host = at ("29.150");
    p.time = { 20, 26, 12, 12, 12, 34, 56, 78, 0, 0 };
    const Bytes want = {
        0x14, 0x01,
        0x01, 0x05, 0x48, 0x4F, 0x4D, 0x45, 0x52,
        0x02, 0x02, 0xA0, 0x74,
        0x03, 0x06, 0x43, 0x50, 0x50, 0x4E, 0x4F, 0x44,
        0x04, 0x02, 0x96, 0x74,
        0x05, 0x0A, 0x14, 0x1A, 0x0C, 0x0C, 0x0C, 0x22, 0x38, 0x4E, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00 };
    const Bytes got = ParameterLoad::of (1, p).encode_packet ();
    DN_ASSERT (got == want);
    auto pkt = MopPacketBase::parse_frame (got);
    auto *l = dynamic_cast<ParameterLoad *> (pkt.get ());
    DN_ASSERT (l);
    DN_ASSERT_EQ (l->load_number, std::uint8_t (1));
    DN_ASSERT (l->parameters () && *l->parameters () == p);

    // Six byte addresses, as V3 allows, and a type from the future.
    ParameterLoad six;
    six.rest = { 99, 1, 7, 2, 6, 0xA0, 0x74, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
    DN_ASSERT (six.parameters () && six.parameters ()->target == at ("29.160"));
    // Cut short: nothing, at every length.
    for (std::size_t n = 0; n < 4; ++n) {
        ParameterLoad cut;
        cut.rest = Bytes (want.begin () + 2, want.begin () + 2 + std::ptrdiff_t (n));
        DN_ASSERT (!cut.parameters ());
    }
    DN_ASSERT_EQ (mop_time (AutoConfig::clock ()).size (), std::size_t (10));
    DN_ASSERT_EQ (mop_time (AutoConfig::clock ())[0], std::uint8_t (20));
}

DN_TEST (autoconfig, a_file_from_a_parameter_load)
{
    LoadParameters p;
    p.target = at ("29.160");
    p.target_name = "HOMER ";
    p.host = at ("29.157");
    p.host_name = "VAXXY";
    DN_ASSERT_EQ (AutoConfigClient::file_of (p),
                  std::string ("ADDRESS 29.160\nNAME HOMER\nEXPIRES NEVER\n"
                               "SERVER 29.157 VAXXY\n"));
    // A name Phase IV does not allow is left out, not kept to fail on.
    p.target_name = "MUCH-TOO-LONG";
    DN_ASSERT (AutoConfigClient::file_of (p).find ("NAME") == std::string::npos);
    p.target = Nodeid ();
    DN_ASSERT (AutoConfigClient::file_of (p).empty ());
}

// ------------------------------------------------------------ allocation

DN_TEST (autoconfig, the_lowest_free_address_goes_first)
{
    TempDir d;
    std::set<std::uint16_t> taken { at ("29.161").value () };   // an adjacency, or a name
    AutoConfig::Hooks h;
    h.in_use = [&] (Nodeid a) { return taken.count (a.value ()) != 0; };
    h.self = [] { return Nodeid::parse ("29.160"); };
    AutoConfig ac (d.file (), h);
    std::string why;

    // Off until enabled, and needing a range.
    DN_ASSERT (!ac.allocate (mac ("08-00-2b-00-00-01"), std::nullopt, why));
    DN_ASSERT (why.find ("disabled") != std::string::npos);
    AutoConfigSettings s;
    s.enabled = true;
    DN_ASSERT (!ac.set_settings (s).empty ());
    DN_ASSERT (ac.set_settings (range ("29.160", "29.164")).empty ());

    // Not this node's own, nor one in use.
    auto a = ac.allocate (mac ("08-00-2b-00-00-01"), std::nullopt, why, 1000);
    DN_ASSERT (a && a->address == at ("29.162"));
    DN_ASSERT_EQ (a->expires, 1000 + 3600LL);
    auto b = ac.allocate (mac ("08-00-2b-00-00-02"), std::nullopt, why, 1000);
    DN_ASSERT (b && b->address == at ("29.163"));
    // FFFF from a station with a lease: the same one, renewed.
    a = ac.allocate (mac ("08-00-2b-00-00-01"), std::nullopt, why, 2000);
    DN_ASSERT (a && a->address == at ("29.162") && a->expires == 2000 + 3600LL);
    DN_ASSERT_EQ (ac.leases ().size (), std::size_t (2));
    DN_ASSERT_EQ (ac.free_count (2000), std::size_t (1));
    // Full.
    DN_ASSERT (ac.allocate (mac ("08-00-2b-00-00-03"), std::nullopt, why, 2000));
    DN_ASSERT (!ac.allocate (mac ("08-00-2b-00-00-04"), std::nullopt, why, 2000));
    DN_ASSERT (why.find ("taken") != std::string::npos);
    DN_ASSERT (!ac.can_allocate (mac ("08-00-2b-00-00-04"), std::nullopt, 2000));
}

DN_TEST (autoconfig, a_station_renews_and_keeps_its_address)
{
    TempDir d;
    bool up = false;                    // the station itself, once it runs
    AutoConfig::Hooks h;
    h.in_use = [&] (Nodeid a) { return up && a == Nodeid::parse ("29.170"); };
    AutoConfig ac (d.file (), h);
    DN_ASSERT (ac.set_settings (range ("29.170", "29.179")).empty ());
    std::string why;
    const Macaddr hw = mac ("08-00-2b-aa-bb-cc");
    auto l = ac.allocate (hw, std::nullopt, why, 1000);
    DN_ASSERT (l && l->address == at ("29.170"));
    up = true;

    // A renewal counts only from the MAC address that goes with the
    // address: the station's DECnet one.  Anyone else naming 29.170 is
    // answered as if it had asked with FFFF: a new address.
    l = ac.allocate (mac ("08-00-2b-00-00-09"), at ("29.170"), why, 1500);
    DN_ASSERT (l && l->address == at ("29.171"));
    DN_ASSERT (ac.release (mac ("08-00-2b-00-00-09")).empty ());
    l = ac.allocate (Macaddr::from_nodeid (at ("29.170")), at ("29.170"), why, 1800);
    DN_ASSERT (l && l->address == at ("29.170") && l->expires == 1800 + 3600LL);
    DN_ASSERT (l->renewed == 1800);
    DN_ASSERT (l->mac == hw);           // still the hardware address's
    DN_ASSERT_EQ (ac.leases ().size (), std::size_t (1));
    // FFFF from the hardware address still finds its lease.
    l = ac.allocate (hw, std::nullopt, why, 1850);
    DN_ASSERT (l && l->address == at ("29.170"));

    // A station keeps a free address it is using, if the leases were lost.
    l = ac.allocate (Macaddr::from_nodeid (at ("29.175")), at ("29.175"), why, 1900);
    DN_ASSERT (l && l->address == at ("29.175"));
    // One running with an address outside the range is given a new one.
    l = ac.allocate (Macaddr::from_nodeid (at ("29.300")), at ("29.300"), why, 1900);
    DN_ASSERT (l && l->address == at ("29.171"));

    // The file says when the address is not the one asked for.
    const std::string f = AutoConfig::file_text (*l, {}, at ("29.150"), "SERVER", at ("29.300"));
    DN_ASSERT (f.find ("ADDRESS 29.171\r\nCHANGED 29.300\r\n") == 0);
    DN_ASSERT (AutoConfig::file_text (*l, {}, at ("29.150"), "SERVER", at ("29.171"))
                   .find ("CHANGED") == std::string::npos);
    DN_ASSERT (AutoConfig::file_text (*l, {}, at ("29.150"), "SERVER")
                   .find ("CHANGED") == std::string::npos);
}

DN_TEST (autoconfig, leases_expire_or_never)
{
    TempDir d;
    AutoConfig ac (d.file ());
    DN_ASSERT (ac.set_settings (range ("1.10", "1.11", 100)).empty ());
    std::string why;
    auto a = ac.allocate (mac ("08-00-2b-00-00-01"), std::nullopt, why, 1000);
    auto b = ac.allocate (mac ("08-00-2b-00-00-02"), std::nullopt, why, 1000);
    DN_ASSERT (a && b && a->address == at ("1.10") && b->address == at ("1.11"));
    // Both expire.  The first comes back for its own; a newcomer gets the
    // lapsed one nobody claimed.
    a = ac.allocate (mac ("08-00-2b-00-00-01"), std::nullopt, why, 5000);
    DN_ASSERT (a && a->address == at ("1.10"));
    auto c = ac.allocate (mac ("08-00-2b-00-00-03"), std::nullopt, why, 5000);
    DN_ASSERT (c && c->address == at ("1.11"));
    DN_ASSERT_EQ (ac.leases ().size (), std::size_t (2));   // the old one went

    // Never.
    DN_ASSERT (ac.set_settings (range ("1.10", "1.11", 0)).empty ());
    a = ac.allocate (mac ("08-00-2b-00-00-01"), std::nullopt, why, 6000);
    DN_ASSERT (a && a->expires == 0 && a->live (1LL << 40));

    // Released, it is free again.
    DN_ASSERT (ac.release (mac ("08-00-2b-00-00-01")).empty ());
    DN_ASSERT (!ac.release (mac ("08-00-2b-00-00-01")).empty ());
    auto e = ac.allocate (mac ("08-00-2b-00-00-05"), std::nullopt, why, 6000);
    DN_ASSERT (e && e->address == at ("1.10"));
}

DN_TEST (autoconfig, settings_and_leases_last_over_a_restart)
{
    TempDir d;
    std::string why;
    {
        AutoConfig ac (d.file ());
        DN_ASSERT (ac.set_settings (range ("29.160", "29.199", 0)).empty ());
        DN_ASSERT (ac.allocate (mac ("08-00-2b-00-00-01"), std::nullopt, why, 1000));
    }
    AutoConfig again (d.file ());
    DN_ASSERT (again.settings ().enabled);
    DN_ASSERT (again.settings ().first == at ("29.160") && again.settings ().last == at ("29.199"));
    DN_ASSERT_EQ (again.settings ().lease, 0LL);
    DN_ASSERT_EQ (again.leases ().size (), std::size_t (1));
    DN_ASSERT (again.leases ()[0].mac == mac ("08-00-2b-00-00-01"));
    DN_ASSERT ((fs::status (d.file ()).permissions () & fs::perms::others_read) == fs::perms::none);
    Nodeid f, l;
    DN_ASSERT (AutoConfig::parse_range ("29.160-199", f, l).empty () && l == at ("29.199"));
    DN_ASSERT (!AutoConfig::parse_range ("29.160-30.5", f, l).empty ());
    DN_ASSERT (!AutoConfig::parse_range ("29.199-29.160", f, l).empty ());
}

// ------------------------------------------------------------ on the wire

namespace {

std::uint16_t free_udp_port ()
{
    SourceAddress any ("127.0.0.1", 0);
    Socket s = any.bind_socket (AF_INET, SOCK_DGRAM);
    sockaddr_storage sa {};
    socklen_t len = sizeof sa;
    ::getsockname (s.fd (), reinterpret_cast<sockaddr *> (&sa), &len);
    return ntohs (reinterpret_cast<sockaddr_in *> (&sa)->sin_port);
}

// A station on the other end of the node's UDP Ethernet.
struct Station {
    int fd = -1;
    sockaddr_in to {};
    Station (std::uint16_t mine, std::uint16_t node)
    {
        fd = ::socket (AF_INET, SOCK_DGRAM, 0);
        sockaddr_in me {};
        me.sin_family = AF_INET;
        me.sin_port = htons (mine);
        me.sin_addr.s_addr = htonl (INADDR_LOOPBACK);
        ::bind (fd, reinterpret_cast<sockaddr *> (&me), sizeof me);
        to = me;
        to.sin_port = htons (node);
    }
    ~Station () { ::close (fd); }
    void send (Macaddr dest, Macaddr src, const Bytes &payload)
    {
        Bytes f = datalink::build_frame (dest, src, datalink::MOPDL_PROTO, payload);
        ::sendto (fd, f.data (), f.size (), 0, reinterpret_cast<sockaddr *> (&to), sizeof to);
    }
    // The next MOP load message, skipping everything else, or nothing.
    std::unique_ptr<MopPacketBase> next (Macaddr &from, int ms = 3000)
    {
        auto end = std::chrono::steady_clock::now () + std::chrono::milliseconds (ms);
        while (std::chrono::steady_clock::now () < end) {
            pollfd p { fd, POLLIN, 0 };
            if (::poll (&p, 1, 100) <= 0) continue;
            std::uint8_t buf[2000];
            ssize_t n = ::recv (fd, buf, sizeof buf, 0);
            datalink::ParsedFrame pf;
            if (n <= 0 || !datalink::parse_frame (ByteView (buf, std::size_t (n)), pf, true)
                || pf.proto != datalink::MOPDL_PROTO)
                continue;
            from = pf.src;
            if (auto m = MopPacketBase::parse_frame (pf.payload)) return m;
        }
        return nullptr;
    }
};

Bytes request (const std::string &program)
{
    RequestProgram q;
    q.program = PROGRAM_MANAGEMENT;
    q.software = SoftwareId::named (program);
    return q.encode_packet ();
}

template <typename P>
bool wait_until (P pred, std::chrono::milliseconds timeout)
{
    auto deadline = std::chrono::steady_clock::now () + timeout;
    while (std::chrono::steady_clock::now () < deadline) {
        if (pred ()) return true;
        std::this_thread::sleep_for (std::chrono::milliseconds (20));
    }
    return pred ();
}

template <typename F>
auto on_node (Node &n, F fn) -> decltype (fn ())
{
    using R = decltype (fn ());
    auto p = std::make_shared<std::promise<R>> ();
    auto f = p->get_future ();
    n.add_work (std::make_unique<CallbackWork> ([p, fn] { p->set_value (fn ()); }));
    if (f.wait_for (std::chrono::seconds (5)) != std::future_status::ready)
        throw std::runtime_error ("node thread did not answer");
    return f.get ();
}

}   // namespace

DN_TEST (autoconfig, a_station_gets_its_file_by_mop_load)
{
    TempDir d;
    const std::uint16_t pn = free_udp_port (), ps = free_udp_port ();
    Config c = Config::from_string (
        "routing 29.150 --type endnode\nnode 29.150 SERVER\nnode 29.165 TAKEN\n"
        "http --state " + d.path.string () + "\n"
        "circuit eth-0 Ethernet udp:" + std::to_string (pn) + ":127.0.0.1:"
        + std::to_string (ps) + " --mop\n");
    Node n (c);
    DN_ASSERT (n.mop () && n.mop ()->autoconfig ());
    DN_ASSERT (n.mop ()->autoconfig ()->set_settings (range ("29.160", "29.199", 0)).empty ());
    n.start ();
    Station st (ps, pn);
    const Macaddr hw = mac ("08-00-2b-12-34-56");
    Macaddr from;

    // Someone else's program: no answer.
    st.send (load_multicast (), hw, request ("VMB.EXE"));
    DN_ASSERT (!st.next (from, 600));

    // Looking for a server: a volunteer.
    st.send (load_multicast (), hw, request ("CONFIG_FFFF"));
    auto m = st.next (from);
    DN_ASSERT (m && dynamic_cast<AssistanceVolunteer *> (m.get ()));
    const Macaddr server = from;
    // Asked of it: the file, in one memory load with transfer address.
    st.send (server, hw, request ("CONFIG_FFFF"));
    m = st.next (from);
    auto *ml = dynamic_cast<MemoryLoadTransfer *> (m.get ());
    DN_ASSERT (ml);
    DN_ASSERT_EQ (ml->load_number, std::uint8_t (0));
    Bytes img = ml->image ();
    std::string text (img.begin (), img.end ());
    DN_ASSERT (text.find ("ADDRESS 29.160\r\n") == 0);
    DN_ASSERT (text.find ("EXPIRES NEVER\r\n") != std::string::npos);
    DN_ASSERT (text.find ("SERVER 29.150 SERVER\r\n") != std::string::npos);
    // Not acknowledged: sent again.  Acknowledged: done.
    RequestMemoryLoad again;
    again.load_number = 0;
    st.send (server, hw, again.encode_packet ());
    m = st.next (from);
    DN_ASSERT (m && dynamic_cast<MemoryLoadTransfer *> (m.get ()));
    RequestMemoryLoad done;
    done.load_number = 1;
    st.send (server, hw, done.encode_packet ());
    st.send (server, hw, again.encode_packet ());
    DN_ASSERT (!st.next (from, 600));

    // 29.160 named from a MAC address that is not its own: another
    // address, and the file says it changed.
    const Macaddr other = mac ("08-00-2b-00-00-66");
    st.send (load_multicast (), other, request ("CONFIG_74A0"));
    m = st.next (from);
    DN_ASSERT (m && dynamic_cast<AssistanceVolunteer *> (m.get ()));
    st.send (server, other, request ("CONFIG_74A0"));
    m = st.next (from);
    ml = dynamic_cast<MemoryLoadTransfer *> (m.get ());
    DN_ASSERT (ml);
    img = ml->image ();
    DN_ASSERT (std::string (img.begin (), img.end ())
                   .find ("ADDRESS 29.161\r\nCHANGED 29.160\r\n") == 0);
    // Renewed from its new DECnet address.
    const Macaddr dn = Macaddr::from_nodeid (at ("29.160"));
    st.send (load_multicast (), dn, request ("CONFIG_74A0"));
    m = st.next (from);
    DN_ASSERT (m && dynamic_cast<AssistanceVolunteer *> (m.get ()));
    st.send (server, dn, request ("CONFIG_74A0"));
    m = st.next (from);
    ml = dynamic_cast<MemoryLoadTransfer *> (m.get ());
    DN_ASSERT (ml);
    img = ml->image ();
    DN_ASSERT (std::string (img.begin (), img.end ()).find ("ADDRESS 29.160\r\nEXPIRES") == 0);

    // Another station: the next free.
    st.send (server, mac ("08-00-2b-00-00-77"), request ("CONFIG_FFFF"));
    m = st.next (from);
    ml = dynamic_cast<MemoryLoadTransfer *> (m.get ());
    DN_ASSERT (ml);
    img = ml->image ();
    DN_ASSERT (std::string (img.begin (), img.end ()).find ("ADDRESS 29.162") == 0);
    DN_ASSERT_EQ (on_node (n, [&] { return n.mop ()->autoconfig ()->leases ().size (); }),
                  std::size_t (3));

    // Turned off: silence.
    on_node (n, [&] { return n.mop ()->autoconfig ()->set_enabled (false); });
    st.send (load_multicast (), mac ("08-00-2b-00-00-78"), request ("CONFIG_FFFF"));
    DN_ASSERT (!st.next (from, 600));
    n.stop ();
}

DN_TEST (autoconfig, a_system_request_gets_a_dec_parameter_load)
{
    TempDir d;
    const std::uint16_t pn = free_udp_port (), ps = free_udp_port ();
    Config c = Config::from_string (
        "routing 29.150 --type endnode\nnode 29.150 SERVER\n"
        "http --state " + d.path.string () + "\n"
        "circuit eth-0 Ethernet udp:" + std::to_string (pn) + ":127.0.0.1:"
        + std::to_string (ps) + " --mop\n");
    Node n (c);
    DN_ASSERT (n.mop ()->autoconfig ()->set_settings (range ("29.160", "29.199", 0)).empty ());
    n.start ();
    Station st (ps, pn);
    const Macaddr hw = mac ("08-00-2b-12-34-56");
    Macaddr server;
    RequestProgram q;
    q.program = PROGRAM_SYSTEM;

    // A DEC system booting is for real load servers.
    q.software = SoftwareId::numbered (-1);
    st.send (load_multicast (), hw, q.encode_packet ());
    DN_ASSERT (!st.next (server, 600));

    q.software = SoftwareId::named ("CONFIG_FFFF");
    st.send (load_multicast (), hw, q.encode_packet ());
    auto m = st.next (server);
    DN_ASSERT (m && dynamic_cast<AssistanceVolunteer *> (m.get ()));
    st.send (server, hw, q.encode_packet ());
    Macaddr from;
    m = st.next (from);
    auto *ml = dynamic_cast<MemoryLoad *> (m.get ());
    DN_ASSERT (ml && ml->load_number == 0);
    DN_ASSERT (std::string (ml->image.begin (), ml->image.end ()).find ("ADDRESS 29.160\r\n") == 0);
    // Not answered: the server sends it again, unasked.
    m = st.next (from, 7000);
    ml = dynamic_cast<MemoryLoad *> (m.get ());
    DN_ASSERT (ml && ml->load_number == 0);

    RequestMemoryLoad a;
    a.load_number = 1;
    st.send (server, hw, a.encode_packet ());
    m = st.next (from);
    auto *pl = dynamic_cast<ParameterLoad *> (m.get ());
    DN_ASSERT (pl && pl->load_number == 1);
    auto p = pl->parameters ();
    DN_ASSERT (p);
    DN_ASSERT_EQ (p->target, at ("29.160"));
    DN_ASSERT_EQ (p->host, at ("29.150"));
    DN_ASSERT_EQ (p->host_name, std::string ("SERVER"));
    DN_ASSERT_EQ (p->time.size (), std::size_t (10));
    // The same number again: sent again.  The next: done, and quiet.
    st.send (server, hw, a.encode_packet ());
    m = st.next (from);
    DN_ASSERT (m && dynamic_cast<ParameterLoad *> (m.get ()));
    a.load_number = 2;
    st.send (server, hw, a.encode_packet ());
    DN_ASSERT (!st.next (from, 5500));
    n.stop ();
}

// ------------------------------------------------------------- the client

DN_TEST (autoconfig, a_node_gets_its_address_from_a_dec_load_server)
{
    TempDir d;
    const std::uint16_t pn = free_udp_port (), ps = free_udp_port ();
    Config c = Config::from_string (
        "routing mop --type endnode\nhttp --state " + d.path.string () + "\n"
        "circuit eth-0 Ethernet udp:" + std::to_string (pn) + ":127.0.0.1:"
        + std::to_string (ps) + " --random-address --mop\n");
    c.finish_mop_client ();
    Node n (c);
    std::atomic<bool> restarted { false };
    n.set_restart_hook ([&] { restarted = true; });
    n.start ();

    // A load server as VMS is: it has nothing for CONFIG_FFFF.
    Station vms (ps, pn);
    const Macaddr vax = mac ("aa-00-04-00-9d-74");
    Macaddr from;
    RequestProgram *q = nullptr;
    std::unique_ptr<MopPacketBase> m;
    for (int i = 0; i < 12; ++i) {
        m = vms.next (from, 7000);
        q = dynamic_cast<RequestProgram *> (m.get ());
        DN_ASSERT (q);
        if (q->software.is_code) break;
        DN_ASSERT_EQ (q->software.text, std::string ("CONFIG_FFFF"));
    }
    DN_ASSERT (q->software.is_code && q->software.code == -1);
    DN_ASSERT_EQ (q->program, std::uint8_t (PROGRAM_SYSTEM));
    // From the hardware address it keeps, for an operator to enter.
    const Macaddr station = from;
    {
        std::string kept;
        std::ifstream (d.path / "mop-hwaddr") >> kept;
        DN_ASSERT_EQ (mac (kept.c_str ()), station);
    }

    auto wants = [&] (std::uint8_t number) {
        auto r = vms.next (from);
        auto *a = dynamic_cast<RequestMemoryLoad *> (r.get ());
        return a && a->load_number == number && a->error == 0;
    };
    vms.send (station, vax, AssistanceVolunteer ().encode_packet ());
    m = vms.next (from);
    q = dynamic_cast<RequestProgram *> (m.get ());
    DN_ASSERT (q && q->software.is_code);
    MemoryLoad part;
    part.load_address = 0x1000;
    part.image = Bytes (1400, 0x55);
    vms.send (station, vax, part.encode_packet ());
    DN_ASSERT (wants (1));
    vms.send (station, vax, part.encode_packet ());     // repeated: still 1
    DN_ASSERT (wants (1));
    part.load_number = 1;
    vms.send (station, vax, part.encode_packet ());
    DN_ASSERT (wants (2));
    LoadParameters p;
    p.target_name = "HOMER";
    p.target = at ("29.170");
    p.host_name = "VAXXY";
    p.host = at ("29.157");
    vms.send (station, vax, ParameterLoad::of (2, p).encode_packet ());
    DN_ASSERT (wants (3));
    DN_ASSERT (wait_until ([&] { return restarted.load (); }, std::chrono::seconds (5)));
    n.stop ();

    std::string text;
    std::ifstream f (d.path / "mop-address");
    std::getline (f, text, '\0');
    const std::string answer = "ADDRESS 29.170\nNAME HOMER\nEXPIRES NEVER\nSERVER 29.157 VAXXY\n";
    DN_ASSERT_EQ (text.substr (0, answer.size ()), answer);
    // Then when, how and from where it came.
    DN_ASSERT_EQ (text.substr (answer.size (), 7), std::string ("LOADED "));
}

DN_TEST (autoconfig, routing_mop_needs_an_ethernet_with_mop)
{
    TempDir d;
    Config c = Config::from_string (
        "routing mop --type endnode\nhttp --state " + d.path.string () + "\n"
        "circuit eth-0 Ethernet udp:1:127.0.0.1:2\n");
    DN_ASSERT_THROWS (std::runtime_error, c.finish_mop_client ());
}

DN_TEST (autoconfig, routing_mop_takes_the_stored_address)
{
    TempDir d;
    const std::string head = "routing mop --type endnode\nhttp --state "
        + d.path.string () + "\ncircuit eth-0 Ethernet udp:1:127.0.0.1:2 --mop\n";

    // Nothing stored: a temporary address in area 63.
    Config fresh = Config::from_string (head);
    fresh.finish_mop_client ();
    DN_ASSERT (fresh.mop_bootstrapping ());
    DN_ASSERT_EQ (fresh.routing ()->id.area (), 63u);

    // The file as a server sends it.
    std::ofstream (d.path / "mop-address")
        << "ADDRESS 29.160\nNAME HOMER\nEXPIRES NEVER\nSERVER 29.150 SERVER\n";
    Config kept = Config::from_string (head);
    kept.finish_mop_client ();
    DN_ASSERT (!kept.mop_bootstrapping ());
    DN_ASSERT_EQ (kept.routing ()->id, at ("29.160"));
    auto name_of = [] (const Config &c) {
        for (const NodeConfig &n : c.nodes ())
            if (n.id == c.routing ()->id) return n.name;
        return std::string ();
    };
    DN_ASSERT_EQ (name_of (kept), std::string ("HOMER"));
    // No NAME from the server: one made from the address.
    std::ofstream (d.path / "mop-address") << "ADDRESS 29.160\n";
    Config unnamed = Config::from_string (head);
    unnamed.finish_mop_client ();
    DN_ASSERT_EQ (name_of (unnamed), std::string ("N74A0"));

    std::ofstream (d.path / "mop-address") << "ADDRESS rubbish\n";
    Config bad = Config::from_string (head);
    bad.finish_mop_client ();
    DN_ASSERT (bad.mop_bootstrapping ());
}

DN_TEST (autoconfig, a_node_gets_its_address_over_vxlan_and_renews_it)
{
    TempDir sd, cd;
    const std::uint16_t port = free_udp_port ();
    Config scfg = Config::from_string (
        "routing 29.150 --type endnode\nnode 29.150 SERVER\n"
        "http --state " + sd.path.string () + "\n"
        "circuit eth-0 Ethernet vxlan:" + std::to_string (port)
        + ":9:127.0.0.1 --random-address --mop\n");
    Node s (scfg);
    DN_ASSERT (s.mop ()->autoconfig ()->set_settings (range ("29.160", "29.199", 0)).empty ());
    s.start ();

    const std::string ctext = "routing mop --type endnode\nhttp --state "
        + cd.path.string () + "\ncircuit eth-0 Ethernet vxlan:127.0.0.1:"
        + std::to_string (port) + ":9 --mop\n";
    const fs::path stored = cd.path / "mop-address";
    {
        Config ccfg = Config::from_string (ctext);
        ccfg.finish_mop_client ();
        DN_ASSERT (ccfg.mop_bootstrapping ());
        Node c (ccfg);
        std::atomic<bool> restarted { false };
        c.set_restart_hook ([&] { restarted = true; });
        c.start ();
        DN_ASSERT (wait_until ([&] { return restarted.load (); }, std::chrono::seconds (15)));
        c.stop ();
    }
    std::string text;
    {
        std::ifstream f (stored);
        std::getline (f, text, '\0');
    }
    DN_ASSERT (text.find ("ADDRESS 29.160\n") == 0);
    DN_ASSERT (text.find ('\r') == std::string::npos);

    // Started again on it: renewed from its DECnet address, not changed.
    Config again = Config::from_string (ctext);
    again.finish_mop_client ();
    DN_ASSERT (!again.mop_bootstrapping ());
    DN_ASSERT_EQ (again.routing ()->id, at ("29.160"));
    fs::remove (stored);
    {
        Node c (again);
        std::atomic<bool> restarted { false };
        c.set_restart_hook ([&] { restarted = true; });
        c.start ();
        DN_ASSERT (wait_until ([&] { return fs::exists (stored); }, std::chrono::seconds (15)));
        std::this_thread::sleep_for (std::chrono::milliseconds (300));
        DN_ASSERT (!restarted.load ());
        c.stop ();
    }
    auto leases = on_node (s, [&] { return s.mop ()->autoconfig ()->leases (); });
    DN_ASSERT_EQ (leases.size (), std::size_t (1));
    DN_ASSERT_EQ (leases.front ().address, at ("29.160"));
    s.stop ();
}

#else   // !DN_WITH_MOPAUTO

// Left out: the load messages are not even known.
DN_TEST (autoconfig, is_left_out_unless_built_in)
{
    const decnet::Bytes request { 8, 0, 1, 3, 11, 'C', 'O', 'N', 'F', 'I', 'G', '_',
                                  'F', 'F', 'F', 'F', 0 };
    DN_ASSERT (!decnet::mop::MopPacketBase::parse_frame (request));
}

#endif  // DN_WITH_MOPAUTO
