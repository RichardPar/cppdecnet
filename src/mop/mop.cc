#include "decnet/mop/mop.h"
#include "decnet/mop/autoconfig.h"       // empty without DN_WITH_MOPAUTO

#include "decnet/common/logging.h"
#include "decnet/config.h"
#include "decnet/datalink/datalink.h"
#include "decnet/node.h"
#include "decnet/routing/routing.h"
#include "decnet/version.h"

#include <algorithm>
#include <fstream>
#include <random>
#include <sstream>

#ifdef DN_WITH_MOPAUTO
#include "decnet/liveconfig.h"          // write_file_atomic
#endif

namespace decnet::mop {

using datalink::MOPCONS_PROTO;

namespace {

// Tell a request that no answer is coming.  A delayed call is simply not
// made.
struct NoAnswer {
    void operator() (SysIdDone &d)    const { if (d) d (nullptr, Macaddr ()); }
    void operator() (CountersDone &d) const { if (d) d (nullptr, Macaddr ()); }
    void operator() (LoopDone &d)     const { if (d) d (false, Macaddr ()); }
    void operator() (std::function<void ()> &) const {}
};

// Loopback runs on its own protocol type, unpadded.
constexpr std::uint16_t LOOP_PROTO = 0x9000;

// The first announcement is sent early.  Port of SYSID_STARTRATIO.
constexpr double SYSID_START_RATIO = 30.0;

std::string key_of (Macaddr a) { return a.str (); }

}   // namespace

// ---------------------------------------------------------- SysIdHandler

SysIdHandler::SysIdHandler (MopCircuit *parent, datalink::BcPort *port)
    : Element (parent), parent_ (parent), port_ (port)
{
    port_->add_multicast (console_multicast ());
}

double SysIdHandler::next_id_delay () const
{
    static thread_local std::mt19937 gen { std::random_device {} () };
    std::uniform_real_distribution<double> d (8 * 60, 12 * 60);
    return d (gen);
}

void SysIdHandler::start ()
{
    started_ = std::chrono::steady_clock::now ();
    if (node ())
        node ()->timers ().start (this, next_id_delay () / SYSID_START_RATIO);
    DN_DEBUG ("MOP system id handler started on {}", parent_->name ());
}

void SysIdHandler::stop ()
{
    if (node ()) node ()->timers ().stop (this);
}

void SysIdHandler::timeout ()
{
    DN_TRACE ("sending periodic system id on {}", parent_->name ());
    send_id (console_multicast (), 0);
    if (node ()) node ()->timers ().start (this, next_id_delay ());
}

void SysIdHandler::send_id (Macaddr dest, std::uint16_t receipt)
{
    SysId s;
    s.receipt  = receipt;
    s.version  = Version { 3, 0, 0 };
    s.loop     = true;
    s.counters = true;

    Macaddr hw = port_->macaddr ();
    const auto &b = hw.bytes ();
    s.hwaddr = Bytes (b.begin (), b.end ());

    // Device 9 (PCL-11), as PyDECnet uses.
    s.device    = 9;
    s.datalink  = 1;                 // Ethernet
    s.processor = 2;                 // communications server
    s.software  = SoftwareId::named ("DECnet/C++");
    port_->send (s.encode_packet (), dest);
}

void SysIdHandler::request_id (Macaddr dest, std::uint16_t receipt)
{
    RequestId r;
    r.receipt = receipt;
    port_->send (r.encode_packet (), dest);
}

void SysIdHandler::request_counters (Macaddr dest, std::uint16_t receipt)
{
    RequestCounters r;
    r.receipt = receipt;
    port_->send (r.encode_packet (), dest);
}

void SysIdHandler::send_counters (Macaddr dest, std::uint16_t receipt)
{
    Counters c;
    c.receipt = receipt;
    auto elapsed = std::chrono::duration_cast<std::chrono::seconds> (
        std::chrono::steady_clock::now () - started_).count ();
    c.time_since_zeroed = static_cast<std::uint16_t> (
        std::min<long long> (elapsed, 65535));

    // The counters a software implementation actually has.  The error
    // counts stay zero: they describe a controller, and there is not one.
    const datalink::BcPortCounters &pc = port_->counters ();
    c.bytes_recv   = static_cast<std::uint32_t> (pc.bytes_recv);
    c.bytes_sent   = static_cast<std::uint32_t> (pc.bytes_sent);
    c.pkts_recv    = static_cast<std::uint32_t> (pc.pkts_recv);
    c.pkts_sent    = static_cast<std::uint32_t> (pc.pkts_sent);
    c.mcbytes_recv = static_cast<std::uint32_t> (pc.mcbytes_recv);
    c.mcpkts_recv  = static_cast<std::uint32_t> (pc.mcpkts_recv);

    port_->send (c.encode_packet (), dest);
}

void SysIdHandler::dispatch (Work &w)
{
    auto *r = dynamic_cast<Received *> (&w);
    if (!r) return;

    auto pkt = MopPacketBase::parse_frame (
        ByteView (r->packet ().data (), r->packet ().size ()));
    if (!pkt) {
        DN_TRACE ("undecodable MOP message on {}", parent_->name ());
        return;
    }

    // Answers go back to whoever asked.  A frame without a source -- not
    // from an Ethernet -- is answered to the multicast address, as it
    // always used to be.
    Macaddr src = r->src ();
    Macaddr reply_to = src == Macaddr () ? console_multicast () : src;

    if (auto *s = dynamic_cast<SysId *> (pkt.get ())) {
        std::string k = key_of (src);
        bool seen = heard_.count (k) != 0;
        DN_TRACE ("system id on {} from {} node {}", parent_->name (),
                  seen ? "known" : "new", src.str ());
        heard_[k] = HeardSystem { src, *s,
                                  std::chrono::steady_clock::now (),
                                  std::chrono::system_clock::now () };
        if (s->receipt) parent_->answer_id (s->receipt, *s, src);
        return;
    }
    if (auto *q = dynamic_cast<RequestId *> (pkt.get ())) {
        send_id (reply_to, q->receipt);
        return;
    }
    if (auto *q = dynamic_cast<RequestCounters *> (pkt.get ())) {
        send_counters (reply_to, q->receipt);
        return;
    }
    if (auto *c = dynamic_cast<Counters *> (pkt.get ())) {
        parent_->answer_counters (c->receipt, *c, src);
        return;
    }
    // PORT: console carrier messages arrive here and are ignored.
}

// ----------------------------------------------------------- LoopHandler

LoopHandler::LoopHandler (MopCircuit *parent, datalink::BcDatalink *dl)
    : Element (parent), parent_ (parent)
{
    // Loopback frames are not padded: the protocol carries its own
    // length information in the skip count.
    port_ = dl->create_bc_port (this, LOOP_PROTO, false);
    port_->add_multicast (loop_multicast ());
}

void LoopHandler::loop (Macaddr dest, Bytes payload)
{
    loop (dest, {}, std::move (payload), ++receipt_);
}

Macaddr LoopHandler::macaddr () const { return port_->macaddr (); }

void LoopHandler::loop (Macaddr first, const std::vector<Macaddr> &then,
                        Bytes payload, std::uint16_t receipt)
{
    // The functions, built from the end: the reply, forward to us, and
    // before that forward to each station in then.
    LoopReply rep;
    rep.receipt = receipt;
    rep.payload = std::move (payload);
    Bytes msg = rep.encode ();

    std::vector<Macaddr> hops (then);
    hops.push_back (port_->macaddr ());
    for (auto h = hops.rbegin (); h != hops.rend (); ++h) {
        LoopFwd fwd;
        // Bind the address to a local: bytes() of a temporary would not
        // outlive it.
        Macaddr a = *h;
        fwd.dest.assign (a.bytes ().begin (), a.bytes ().end ());
        fwd.payload = std::move (msg);
        msg = fwd.encode ();
    }

    LoopSkip top;
    top.skip = 0;
    top.payload = std::move (msg);
    port_->send (top.encode (), first);
}

void LoopHandler::dispatch (Work &w)
{
    if (parent_ && parent_->retired ()) return;
    auto *r = dynamic_cast<Received *> (&w);
    if (!r) return;
    const Bytes &buf = r->packet ();

    LoopSkip top;
    try {
        top.decode (ByteView (buf.data (), buf.size ()));
    } catch (const DecodeError &) {
        return;
    }
    // The skip count must be even and must leave room for a function
    // code.  A bad one means the message is not for us to interpret.
    if ((top.skip & 1) || top.skip + 4u > buf.size ()) return;

    ByteView rest (buf.data () + 2 + top.skip, buf.size () - 2 - top.skip);
    if (rest.size () < 2) return;
    std::uint16_t function = static_cast<std::uint16_t> (
        rest[0] | (rest[1] << 8));

    if (function == LoopFwd::function_code) {
        LoopFwd f;
        try {
            f.decode (rest);
        } catch (const DecodeError &) {
            return;
        }
        if (f.dest.size () != 6) return;
        std::array<std::uint8_t, 6> a {};
        std::copy (f.dest.begin (), f.dest.end (), a.begin ());
        Macaddr dest (a);
        // Forwarding to a multicast address would multiply the message.
        if (dest.is_multicast ()) return;

        // Step past this function and pass it on.  The next station sees
        // whatever follows, which is how the reply finds its way back.
        LoopSkip out;
        out.skip = static_cast<std::uint16_t> (top.skip + 8);
        out.payload = top.payload;
        port_->send (out.encode (), dest);
        return;
    }
    if (function == LoopReply::function_code) {
        LoopReply f;
        try {
            f.decode (rest);
        } catch (const DecodeError &) {
            return;
        }
        ++replies_;
        last_reply_ = f.payload;
        DN_TRACE ("loop reply on {}, {} bytes", parent_->name (),
                  f.payload.size ());
        parent_->answer_loop (f.receipt, r->src ());
        return;
    }
}

#ifdef DN_WITH_MOPAUTO
// ----------------------------------------------------------- LoadHandler

LoadHandler::LoadHandler (MopCircuit *parent, datalink::BcDatalink *dl)
    : Element (parent), parent_ (parent)
{
    // Its own port, so what comes in on 60-01 comes straight here.
    port_ = dl->create_bc_port (this, datalink::MOPDL_PROTO);
    port_->add_multicast (load_multicast ());
}

LoadHandler::~LoadHandler () { stop (); }

void LoadHandler::stop ()
{
    if (node ()) node ()->timers ().stop (this);
}

// A load server repeats a message that is not answered; the station does
// not ask again.  As MOP V4: every 4 seconds, 15 times.
constexpr std::chrono::seconds load_retry (4);
constexpr unsigned load_tries = 15;

void LoadHandler::transmit (Sent &s, std::size_t n)
{
    s.last = n;
    s.at = std::chrono::steady_clock::now ();
    port_->send (s.frames[n], s.to);
}

void LoadHandler::timeout ()
{
    if (parent_->retired ()) return;
    const auto now = std::chrono::steady_clock::now ();
    bool more = false;
    for (auto it = sent_.begin (); it != sent_.end ();) {
        Sent &s = it->second;
        if (s.retry && now - s.at >= load_retry) {
            if (++s.tries > load_tries) {
                DN_INFO ("MOP AUTOCONFIG: {} stopped answering", it->first);
                it = sent_.erase (it);
                continue;
            }
            transmit (s, s.last);
        }
        more = more || s.retry;
        ++it;
    }
    if (more && node ()) node ()->timers ().start (this, 1.0);
}

void LoadHandler::prune ()
{
    auto old = std::chrono::steady_clock::now () - std::chrono::seconds (60);
    for (auto it = sent_.begin (); it != sent_.end ();)
        it = it->second.at < old ? sent_.erase (it) : std::next (it);
}

void LoadHandler::dispatch (Work &w)
{
    auto *r = dynamic_cast<Received *> (&w);
    if (!r || parent_->retired ()) return;
    Node *n = node ();
    AutoConfig *ac = n && n->mop () ? n->mop ()->autoconfig () : nullptr;
    const Macaddr src = r->src ();
    if (!ac || src == Macaddr () || src.is_multicast ()) return;
    auto pkt = MopPacketBase::parse_frame (
        ByteView (r->packet ().data (), r->packet ().size ()));
    if (!pkt) return;
    prune ();

    // Answers to this node's own requests.
    if (dynamic_cast<AssistanceVolunteer *> (pkt.get ())
        || dynamic_cast<MemoryLoadTransfer *> (pkt.get ())
        || dynamic_cast<MemoryLoad *> (pkt.get ())
        || dynamic_cast<ParameterLoad *> (pkt.get ())) {
        if (AutoConfigClient *cl = n->mop ()->autoconfig_client ())
            cl->received (this, src, *pkt);
        return;
    }

    if (auto *q = dynamic_cast<RequestProgram *> (pkt.get ())) {
        if (q->software.is_code) return;
        ConfigRequest want = AutoConfig::parse_program (q->software.text);
        if (!want.ok) return;               // for some other load server
        if (r->dst ().is_multicast ()) {
            // Looking for a server: offer, if there is something to give.
            if (ac->can_allocate (src, want.current)) {
                DN_DEBUG ("MOP AUTOCONFIG: {} asks for {} on {}: volunteering",
                          src.str (), q->software.text, parent_->name ());
                port_->send (AssistanceVolunteer ().encode_packet (), src);
            }
            return;
        }
        std::string why;
        auto lease = ac->allocate (src, want.current, why);
        if (!lease) return;                 // logged; it will ask elsewhere
        const Nodeinfo *named = n->find_node (lease->address, false);
        const std::string text = AutoConfig::file_text (
            *lease, named ? named->name : std::string (), n->nicenode ().id,
            n->nicenode ().name, want.current);
        Sent s;
        s.to = src;
        s.address = lease->address;
        if (q->program == PROGRAM_SYSTEM) {
            // DEC's way: the load of a system ends in its parameters.
            MemoryLoad file;
            file.image.assign (text.begin (), text.end ());
            LoadParameters p;
            if (named) p.target_name = named->name;
            p.target = lease->address;
            p.host_name = n->nicenode ().name;
            p.host = n->nicenode ().id;
            p.time = mop_time (AutoConfig::clock ());
            s.frames = { file.encode_packet (), ParameterLoad::of (1, p).encode_packet () };
            s.retry = true;
        } else {
            s.frames = { MemoryLoadTransfer::of (
                0, ByteView (reinterpret_cast<const std::uint8_t *> (text.data ()),
                             text.size ())).encode_packet () };
        }
        Sent &now = sent_[src.str ()] = std::move (s);
        transmit (now, 0);
        if (now.retry) n->timers ().start (this, 1.0);
        return;
    }
    if (auto *a = dynamic_cast<RequestMemoryLoad *> (pkt.get ())) {
        auto it = sent_.find (src.str ());
        if (it == sent_.end ()) return;
        Sent &s = it->second;
        if (a->load_number == s.frames.size () && a->error == 0) {
            DN_DEBUG ("MOP AUTOCONFIG: {} has its configuration", src.str ());
            ac->loaded (s.address, s.retry ? LoadKind::parameters : LoadKind::file);
            sent_.erase (it);
        } else {
            // The piece it asks for, or if that went wrong, the last again.
            s.tries = 0;
            transmit (s, a->load_number < s.frames.size () ? a->load_number : s.last);
        }
    }
}

void LoadHandler::send (Bytes msg, Macaddr dest)
{
    port_->send (std::move (msg), dest);
}

void LoadHandler::set_source (Macaddr a)
{
    port_->set_macaddr (a);
}

// ------------------------------------------------------ AutoConfigClient

// How long to wait for an answer before asking again, how often to renew
// once answered, and the longest wait when nobody answers a renewal.
constexpr double ask_interval = 5.0;
constexpr double renew_interval = 3600.0;
constexpr double ask_longest = 600.0;
// With a load under way, a server repeats itself, so silence this long is
// the end of it (MOP V4).
constexpr double load_timeout = 60.0;
// Without an address: this many rounds asking for CONFIG_FFFF, then this
// many as a DEC system.  VMS may take a while to start its load process.
constexpr unsigned config_rounds = 2;
constexpr unsigned system_rounds = 4;
// More than any file a server here sends.
constexpr std::size_t file_limit = 2048;

AutoConfigClient::AutoConfigClient (Mop *mop, const Config &config)
    : Element (mop), mop_ (mop), path_ (config.mop_address_path ()),
      bootstrapping_ (config.mop_bootstrapping ()),
      hwaddr_path_ (config.mop_hwaddr_path ())
{
}

namespace {

// The address this station asks from where the circuit has none to know it
// by: the one kept, or one made up now and kept.
Macaddr kept_hwaddr (const std::string &path)
{
    if (std::ifstream f (path); f) {
        std::string s;
        if (f >> s) {
            try {
                Macaddr a = Macaddr::parse (s);
                if (a != Macaddr () && !a.is_multicast ()) return a;
            } catch (const std::exception &) {
                // Damaged: make another.
            }
        }
    }
    Macaddr a = datalink::random_macaddr ();
    if (std::string why = write_file_atomic (path, a.str () + "\n", 0644); !why.empty ())
        DN_WARN ("MOP AUTOCONFIG: cannot keep the hardware address {}: {}", a.str (), why);
    return a;
}

}   // namespace

void AutoConfigClient::start ()
{
    Node *n = node ();
    if (!n) return;
    if (bootstrapping_) {
        for (MopCircuit *c : mop_->circuits ()) {
            LoadHandler *l = c->load ();
            if (!l) continue;
            if (c->datalink ()->passing_hwaddr ()) l->set_source (kept_hwaddr (hwaddr_path_));
            DN_INFO ("MOP AUTOCONFIG: no address yet; asking for one on {}, from "
                     "hardware address {}", c->name (), l->source ().str ());
        }
    } else {
        // A renewal counts only from the DECnet address that goes with it.
        const Macaddr dn = Macaddr::from_nodeid (n->nicenode ().id);
        for (MopCircuit *c : mop_->circuits ())
            if (c->load ()) c->load ()->set_source (dn);
        DN_DEBUG ("MOP AUTOCONFIG: renewing {}", n->nicenode ().id.str ());
    }
    // A moment for the circuits to open.
    again (1.0);
}

void AutoConfigClient::stop ()
{
    if (node ()) node ()->timers ().stop (this);
}

void AutoConfigClient::again (double secs)
{
    if (node ()) node ()->timers ().start (this, secs);
}

void AutoConfigClient::timeout ()
{
    if (done_) return;
    if (loading_) {
        load_failed ("the server stopped in the middle of the load");
        return;
    }
    if (via_ && pressed_ < 3) {
        // It offered, and has sent nothing: perhaps the request was lost.
        ++pressed_;
        via_->send (request ().encode_packet (), server_);
        again (ask_interval);
        return;
    }
    ask ();
    // With an address there is no hurry, and there may be nobody to renew
    // it: one from a DEC load server is for good.
    double wait = ask_interval;
    if (!bootstrapping_)
        for (unsigned i = 1; i < asked_ && wait < ask_longest; ++i) wait *= 2;
    again (std::min (wait, ask_longest));
}

RequestProgram AutoConfigClient::request () const
{
    RequestProgram q;
    q.program = PROGRAM_SYSTEM;
    if (system_) {
        q.software = SoftwareId::numbered (-1);         // the standard operating system
    } else {
        Node *n = node ();
        q.software = SoftwareId::named (AutoConfig::program_name (
            bootstrapping_ || !n ? std::nullopt
                                 : std::optional<Nodeid> (n->nicenode ().id)));
    }
    // Data link buffer size (401), or a server may keep to 262 bytes.
    constexpr unsigned size = 1498;
    q.info = { 0x91, 0x01, 2, size & 0xff, size >> 8 };
    return q;
}

void AutoConfigClient::ask ()
{
    system_ = bootstrapping_
           && asked_ % (config_rounds + system_rounds) >= config_rounds;
    ++asked_;
    via_ = nullptr;
    server_ = Macaddr ();
    pressed_ = 0;
    for (MopCircuit *c : mop_->circuits ())
        if (c->load ()) c->load ()->send (request ().encode_packet (), load_multicast ());
}

void AutoConfigClient::acknowledge (std::uint8_t next)
{
    RequestMemoryLoad ack;
    ack.load_number = next;
    via_->send (ack.encode_packet (), server_);
}

void AutoConfigClient::load_failed (const std::string &why)
{
    DN_WARN ("MOP AUTOCONFIG: no address from {}: {}", server_.str (), why);
    via_ = nullptr;
    loading_ = false;
    again (load_timeout);
}

void AutoConfigClient::received (LoadHandler *via, Macaddr from, MopPacketBase &pkt)
{
    if (done_ || !node ()) return;

    if (dynamic_cast<AssistanceVolunteer *> (&pkt)) {
        // The first to offer this round; the rest are ignored.
        if (via_) return;
        via_ = via;
        server_ = from;
        loading_ = false;
        next_load_ = 0;
        image_.clear ();
        DN_DEBUG ("MOP AUTOCONFIG: {} offers on {}", from.str (), via->circuit ()->name ());
        via->send (request ().encode_packet (), from);
        again (ask_interval);
        return;
    }
    if (via != via_ || from != server_) return;

    if (auto *m = dynamic_cast<MemoryLoad *> (&pkt)) {
        loading_ = true;
        if (m->load_number == next_load_) {
            // Asked for CONFIG_xxxx, this may be the file.  An operating
            // system is of no use here.
            if (!system_ && image_.size () + m->image.size () <= file_limit)
                image_.insert (image_.end (), m->image.begin (), m->image.end ());
            ++next_load_;
        }
        acknowledge (next_load_);
        again (load_timeout);
        return;
    }
    if (auto *t = dynamic_cast<MemoryLoadTransfer *> (&pkt)) {
        const Bytes img = t->image ();
        if (t->load_number != next_load_) return;
        if (img.empty ()) {
            acknowledge (static_cast<std::uint8_t> (next_load_ + 1));
            load_failed ("the load ended with no parameters");
            return;
        }
        // The file in one message, from a server that sends it so.  With
        // anything else under way it is a stray loader, to be ignored.
        if (loading_ || system_) return;
        acknowledge (1);
        take_file (std::string (img.begin (), img.end ()), "file");
        return;
    }
    if (auto *l = dynamic_cast<ParameterLoad *> (&pkt)) {
        if (l->load_number != next_load_) {
            acknowledge (next_load_);
            return;
        }
        acknowledge (static_cast<std::uint8_t> (next_load_ + 1));
        auto p = l->parameters ();
        if (!p) {
            load_failed ("its parameter load is damaged");
            return;
        }
        // The file says more, if that is what was loaded.
        std::string text (image_.begin (), image_.end ());
        Nodeid addr;
        std::string name;
        if (system_ || !parse_file (text, addr, name) || addr != p->target)
            text = file_of (*p);
        if (text.empty ()) {
            load_failed ("its parameter load gives no node address");
            return;
        }
        take_file (std::move (text), "parameters");
    }
}

void AutoConfigClient::take_file (std::string text, const char *how)
{
    Node *n = node ();
    const bool renewing = !bootstrapping_;
    const Nodeid mine = n->nicenode ().id;
    const Macaddr from = server_;
    std::erase (text, '\r');
    Nodeid addr;
    std::string name;
    if (!parse_file (text, addr, name)) {
        load_failed ("its file gives no address");
        return;
    }
    via_ = nullptr;
    loading_ = false;
    asked_ = 0;
    // When, how and from whom, for the web pages after the restart.
    if (text.back () != '\n') text += '\n';
    text += "LOADED " + AutoConfig::iso_time (AutoConfig::clock ()) + " " + how + " "
          + from.str () + "\n";
    if (std::string why = write_file_atomic (path_, text, 0644); !why.empty ()) {
        DN_ERROR ("MOP AUTOCONFIG: cannot keep the address {}: {}", addr.str (), why);
        again (ask_interval * 12);
        return;
    }
    if (renewing && addr == mine) {
        DN_DEBUG ("MOP AUTOCONFIG: {} renewed by {}", addr.str (), from.str ());
        again (renew_interval);
        return;
    }
    if (renewing)
        DN_WARN ("MOP AUTOCONFIG: given {} in place of {}; restarting on it",
                 addr.str (), mine.str ());
    else
        DN_INFO ("MOP AUTOCONFIG: this node is {}{}, from {}; restarting on it",
                 addr.str (), name.empty () ? std::string () : " (" + name + ")",
                 from.str ());
    done_ = true;
    n->timers ().stop (this);
    n->restart_process ();
}

AutoConfigClient::Status AutoConfigClient::status () const
{
    Status st;
    st.asking = bootstrapping_;
    st.unanswered = asked_;
    for (MopCircuit *c : mop_->circuits ())
        if (c->load ()) st.circuits.emplace_back (c->name (), c->load ()->source ());
    if (bootstrapping_) return st;
    std::ifstream f (path_);
    std::string line;
    while (std::getline (f, line)) {
        std::istringstream ls (line);
        std::string key, value;
        if (!(ls >> key >> value)) continue;
        if (key == "ADDRESS") st.address = value;
        else if (key == "NAME") st.name = value;
        else if (key == "EXPIRES") st.expires = value;
        else if (key == "SERVER") {
            st.server = value;
            if (std::string name; ls >> name) st.server += " (" + name + ")";
        } else if (key == "LOADED") {
            st.loaded = value;
            ls >> st.how >> st.mac;
        }
    }
    return st;
}

std::string AutoConfigClient::file_of (const LoadParameters &p)
{
    auto usable = [] (Nodeid a) { return a.area () != 0 && a.tid () != 0; };
    auto clean = [] (std::string s) {
        while (!s.empty () && (s.back () == ' ' || s.back () == '\0')) s.pop_back ();
        try {
            return nodename (s);
        } catch (const std::exception &) {
            return std::string ();      // not a Phase IV name: do without
        }
    };
    if (!usable (p.target)) return {};
    std::string f = "ADDRESS " + p.target.str () + "\n";
    if (std::string name = clean (p.target_name); !name.empty ()) f += "NAME " + name + "\n";
    f += "EXPIRES NEVER\n";
    if (usable (p.host)) {
        f += "SERVER " + p.host.str ();
        if (std::string name = clean (p.host_name); !name.empty ()) f += " " + name;
        f += "\n";
    }
    return f;
}

bool AutoConfigClient::parse_file (const std::string &text, Nodeid &address,
                                   std::string &name)
{
    std::istringstream in (text);
    std::string line;
    bool got = false;
    while (std::getline (in, line)) {
        std::istringstream ls (line);
        std::string key, value;
        if (!(ls >> key >> value)) continue;
        try {
            if (key == "ADDRESS") { address = Nodeid::parse (value); got = true; }
            else if (key == "NAME") name = value;
        } catch (const std::exception &) {
            return false;
        }
    }
    return got && static_cast<bool> (address);
}

#endif  // DN_WITH_MOPAUTO

// ------------------------------------------------------------ MopCircuit

MopCircuit::MopCircuit (Element *parent, std::string name,
                        datalink::BcDatalink *dl)
    : Element (parent), name_ (std::move (name)), datalink_ (dl)
{
    // The circuit owns the port and forwards to the handler, which is created
    // later.  The loop handler creates its own port.
    datalink::BcPort *p = dl->create_bc_port (this, MOPCONS_PROTO);
    sysid_ = std::make_unique<SysIdHandler> (this, p);
    loop_  = std::make_unique<LoopHandler> (this, dl);
#ifdef DN_WITH_MOPAUTO
    load_  = std::make_unique<LoadHandler> (this, dl);
#endif
    DN_DEBUG ("MOP initialized on circuit {}", name_);
}

MopCircuit::~MopCircuit ()
{
    if (node ()) node ()->timers ().stop (this);
}

void MopCircuit::dispatch (Work &w)
{
    if (retired_) return;               // removed: stale work
    sysid_->dispatch (w);
}

void MopCircuit::retire ()
{
    if (retired_) return;
    stop ();
    retired_ = true;
}

void MopCircuit::start () { sysid_->start (); }

void MopCircuit::stop ()
{
    sysid_->stop ();
#ifdef DN_WITH_MOPAUTO
    load_->stop ();
#endif
    if (node ()) node ()->timers ().stop (this);
    // Nobody will answer now.
    auto pending = std::move (pending_);
    pending_.clear ();
    for (auto &[receipt, p] : pending) std::visit (NoAnswer {}, p.done);
}

std::uint16_t MopCircuit::next_receipt ()
{
    // Loop receipts share the numbering, so an answer to one request
    // cannot be taken for another's.
    do {
        ++receipt_;
    } while (receipt_ == 0 || pending_.count (receipt_));
    return receipt_;
}

void MopCircuit::wait_for (std::uint16_t receipt, double timeout,
                           Callback done)
{
    auto deadline = std::chrono::steady_clock::now ()
        + std::chrono::duration_cast<std::chrono::steady_clock::duration> (
              std::chrono::duration<double> (timeout));
    pending_[receipt] = Pending { std::move (done), deadline };
    rearm ();
}

std::optional<MopCircuit::Callback> MopCircuit::take (std::uint16_t receipt,
                                                      std::size_t kind)
{
    auto it = pending_.find (receipt);
    if (it == pending_.end () || it->second.done.index () != kind)
        return std::nullopt;
    Callback c = std::move (it->second.done);
    pending_.erase (it);
    rearm ();
    return c;
}

void MopCircuit::rearm ()
{
    if (!node ()) return;
    if (pending_.empty ()) {
        node ()->timers ().stop (this);
        return;
    }
    auto first = pending_.begin ()->second.deadline;
    for (const auto &[r, p] : pending_) first = std::min (first, p.deadline);
    double secs = std::chrono::duration<double> (
        first - std::chrono::steady_clock::now ()).count ();
    // The wheel ticks every JIFFY; anything sooner is the next tick.
    node ()->timers ().start (this, std::max (secs, 0.1));
}

void MopCircuit::timeout ()
{
    if (retired_) return;
    auto now = std::chrono::steady_clock::now ();
    std::vector<Callback> expired;
    for (auto it = pending_.begin (); it != pending_.end ();) {
        if (it->second.deadline <= now) {
            expired.push_back (std::move (it->second.done));
            it = pending_.erase (it);
        } else {
            ++it;
        }
    }
    rearm ();
    // Called last: a callback may well start another request.
    for (Callback &c : expired) {
        if (auto *later = std::get_if<Later> (&c)) {
            if (*later) (*later) ();
        } else {
            std::visit (NoAnswer {}, c);
        }
    }
}

void MopCircuit::after (double secs, std::function<void ()> fn)
{
    // A key from the receipt numbering, which never goes on the wire.
    wait_for (next_receipt (), secs, Later (std::move (fn)));
}

void MopCircuit::request_id (Macaddr dest, double timeout, SysIdDone done)
{
    std::uint16_t r = next_receipt ();
    wait_for (r, timeout, std::move (done));
    sysid_->request_id (dest, r);
}

void MopCircuit::request_counters (Macaddr dest, double timeout,
                                   CountersDone done)
{
    std::uint16_t r = next_receipt ();
    wait_for (r, timeout, std::move (done));
    sysid_->request_counters (dest, r);
}

void MopCircuit::loop (Macaddr dest, const std::vector<Macaddr> &then,
                       Bytes payload, double timeout, LoopDone done)
{
    std::uint16_t r = next_receipt ();
    wait_for (r, timeout, std::move (done));
    loop_->loop (dest, then, std::move (payload), r);
}

void MopCircuit::answer_id (std::uint16_t receipt, const SysId &s,
                            Macaddr from)
{
    auto c = take (receipt, 0);
    if (!c) return;
    if (auto *done = std::get_if<SysIdDone> (&*c); done && *done)
        (*done) (&s, from);
}

void MopCircuit::answer_counters (std::uint16_t receipt, const Counters &k,
                                  Macaddr from)
{
    auto c = take (receipt, 1);
    if (!c) return;
    if (auto *done = std::get_if<CountersDone> (&*c); done && *done)
        (*done) (&k, from);
}

void MopCircuit::answer_loop (std::uint16_t receipt, Macaddr from)
{
    auto c = take (receipt, 2);
    if (!c) return;
    if (auto *done = std::get_if<LoopDone> (&*c); done && *done)
        (*done) (true, from);
}

// ------------------------------------------------------------------- Mop

Mop::Mop (Element *parent, const Config &config)
    : Element (parent)
{
    DN_DEBUG ("initializing MOP layer");
#ifdef DN_WITH_MOPAUTO
    // In use, for MOP AUTOCONFIG: an adjacency is up there, or the
    // operator gave the address a name.  Fetched and learned names do not
    // count: a full HECnet list names nearly every address.
    AutoConfig::Hooks hooks;
    hooks.in_use = [this] (Nodeid a) {
        Node *n = node ();
        if (!n) return false;
        if (routing::BaseRouter *rt = n->routing (); rt && rt->find_adjacency (a)) return true;
        return n->named_by_operator (a);
    };
    hooks.self = [this] { return node () ? node ()->nicenode ().id : Nodeid (); };
    autoconfig_ = std::make_unique<AutoConfig> (config.state_dir () + "/mop-autoconfig",
                                                std::move (hooks));
#endif
    datalink::DatalinkLayer *dll = node () ? node ()->datalink () : nullptr;
    if (!dll) return;

    for (const CircuitConfig &c : config.circuits ()) {
        if (!c.mop) continue;
        datalink::Datalink *dl = dll->circuit (c.name);
        auto *bc = dynamic_cast<datalink::BcDatalink *> (dl);
        if (!bc) {
            if (dl)
                DN_DEBUG ("MOP asked for on {}, which is not a broadcast "
                          "circuit; ignored", c.name);
            continue;
        }
        auto mc = std::make_unique<MopCircuit> (this, c.name, bc);
        MopCircuit *raw = mc.get ();
        circuits_[c.name] = std::move (mc);
        order_.push_back (raw);
    }
#ifdef DN_WITH_MOPAUTO
    if (config.mop_client ())
        client_ = std::make_unique<AutoConfigClient> (this, config);
#endif
}

Mop::~Mop () = default;

void Mop::add_circuit (const std::string &name, datalink::BcDatalink *dl)
{
    if (!dl || circuits_.count (name)) return;
    auto mc = std::make_unique<MopCircuit> (this, name, dl);
    MopCircuit *raw = mc.get ();
    circuits_[name] = std::move (mc);
    order_.push_back (raw);
    raw->start ();
}

std::unique_ptr<MopCircuit> Mop::remove_circuit (const std::string &name)
{
    auto it = circuits_.find (name);
    if (it == circuits_.end ()) return nullptr;
    std::unique_ptr<MopCircuit> c = std::move (it->second);
    circuits_.erase (it);
    std::erase (order_, c.get ());
    c->retire ();
    return c;
}

void Mop::start ()
{
    DN_DEBUG ("starting MOP");
    for (MopCircuit *c : order_) c->start ();
#ifdef DN_WITH_MOPAUTO
    if (client_) client_->start ();
#endif
}

void Mop::stop ()
{
    DN_DEBUG ("stopping MOP");
#ifdef DN_WITH_MOPAUTO
    if (client_) client_->stop ();
#endif
    for (MopCircuit *c : order_) c->stop ();
}

MopCircuit *Mop::circuit (const std::string &name) const
{
    if (name.empty ()) return order_.size () == 1 ? order_.front () : nullptr;
    std::string key;
    try {
        key = circname (name);
    } catch (const std::invalid_argument &) {
        return nullptr;
    }
    auto it = circuits_.find (key);
    return it == circuits_.end () ? nullptr : it->second.get ();
}

}   // namespace decnet::mop
