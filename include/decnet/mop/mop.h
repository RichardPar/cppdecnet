// decnet/mop/mop.h -- the MOP layer.
//
// Port of the handler classes in mop.py.  One MopCircuit per Ethernet
// circuit, with a system ID handler on 60-02 and a loopback handler on
// 90-00.  A circuit can also ask other stations things -- who they are,
// their counters, to loop a message -- and wait for the answer, which is
// what the API's "mop" requests use.
//
// PORT: no console carrier.  Dump is not implemented, nor load beyond
// what MOP AUTOCONFIG needs (DN_WITH_MOPAUTO): answering requests for its
// CONFIG_xxxx files, with LoadHandler on 60-01.

#ifndef DECNET_MOP_MOP_H
#define DECNET_MOP_MOP_H

#include "decnet/common/element.h"
#include "decnet/common/timers.h"
#include "decnet/datalink/bc.h"
#include "decnet/mop/packets.h"
#include "decnet/nice/nml.h"

#include <chrono>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <variant>
#include <vector>

namespace decnet {
class Config;
namespace datalink { class DatalinkLayer; }
}

namespace decnet::mop {

class MopCircuit;
class Mop;
#ifdef DN_WITH_MOPAUTO
class AutoConfig;
#endif

// What we have heard from another station.
struct HeardSystem {
    Macaddr                               address;
    SysId                                 sysid;
    std::chrono::steady_clock::time_point last_heard;
    // Wall clock time of the same instant, for NICE reporting.
    std::chrono::system_clock::time_point last_report;
};

// System ID on one circuit: announce ourselves periodically, answer
// requests, and remember what others say.  Port of mop.SysIdHandler.
class SysIdHandler : public Element, public Timer {
public:
    SysIdHandler (MopCircuit *parent, datalink::BcPort *port);

    void start ();
    void stop ();

    void dispatch (Work &w) override;
    void timeout () override;
    Element *timer_owner () noexcept override { return this; }

    // Send our identity to one address, echoing a receipt number back.
    void send_id (Macaddr dest, std::uint16_t receipt);

    // Ask a station for its counters.
    void request_counters (Macaddr dest, std::uint16_t receipt);

    // Ask a station who it is.
    void request_id (Macaddr dest, std::uint16_t receipt = 0);

    const std::map<std::string, HeardSystem> &heard () const noexcept
    { return heard_; }

    // Seconds since this handler started listening, which the configurator
    // module reports as "Elapsed time".
    double elapsed () const noexcept;

private:
    void send_counters (Macaddr dest, std::uint16_t receipt);

    // Time until the next announcement, randomised between 8 and 12 minutes.
    double next_id_delay () const;

    MopCircuit                        *parent_;
    datalink::BcPort                  *port_;
    std::map<std::string, HeardSystem> heard_;
    std::chrono::steady_clock::time_point started_;
};

// Loopback protocol handler.  Port of mop.LoopHandler.
class LoopHandler : public Element {
public:
    LoopHandler (MopCircuit *parent, datalink::BcDatalink *dl);

    void dispatch (Work &w) override;

    // Send a loop message to one station and expect it back.
    void loop (Macaddr dest, Bytes payload);

    // Send a loop message to first, forwarded through the stations in
    // then, and back here, carrying receipt.
    void loop (Macaddr first, const std::vector<Macaddr> &then, Bytes payload,
               std::uint16_t receipt);

    // Our own address on this circuit.
    Macaddr macaddr () const;

    std::uint64_t replies () const noexcept { return replies_; }
    const Bytes &last_reply () const noexcept { return last_reply_; }

private:
    MopCircuit       *parent_;
    datalink::BcPort *port_;
    std::uint64_t     replies_ = 0;
    std::uint16_t     receipt_ = 0;
    Bytes             last_reply_;
};

#ifdef DN_WITH_MOPAUTO
// Load server for MOP AUTOCONFIG, on 60-01.  A RequestProgram for
// CONFIG_xxxx multicast to the load assistance address is answered with a
// volunteer, if an address can be given; one sent here is answered with
// the file, in one memory load with transfer address, sent again until
// the station acknowledges it.  A station that asks for it as a system
// image (program type 2) is loaded DEC's way instead: the file in a memory
// load, then a parameter load with its name and address.  Other programs
// are left to real load servers.
class LoadHandler : public Element, public Timer {
public:
    LoadHandler (MopCircuit *parent, datalink::BcDatalink *dl);

    ~LoadHandler () override;

    void dispatch (Work &w) override;
    // Send again whatever a station being loaded has not answered.
    void timeout () override;
    Element *timer_owner () noexcept override { return this; }
    void stop ();

    MopCircuit *circuit () const noexcept { return parent_; }

    // For this node's own AUTOCONFIG client: send on 60-01, and send from
    // (and listen on) its DECnet address, which a renewal must come from.
    void send (Bytes msg, Macaddr dest);
    void set_source (Macaddr a);
    Macaddr source () const { return port_->macaddr (); }

private:
    struct Sent {
        std::vector<Bytes>                    frames;     // by load number
        std::chrono::steady_clock::time_point at;
        Macaddr                               to;
        std::size_t                           last = 0;   // the one sent last
        unsigned                              tries = 0;
        bool                                  retry = false;  // the server's job
        Nodeid                                address;        // the lease it gives
    };
    void transmit (Sent &s, std::size_t n);
    void prune ();

    MopCircuit                 *parent_;
    datalink::BcPort           *port_;
    // What each station is being sent, by MAC, until it says it has it all,
    // or a minute passes.
    std::map<std::string, Sent> sent_;
};

// This node's own address by MOP AUTOCONFIG (routing mop).  It asks for
// CONFIG_xxxx on every circuit with MOP: CONFIG_FFFF on a temporary
// address, after which it stores the answer and restarts on it; with an
// address, to renew it, at once and each hour after.  Given another
// address than its own (CHANGED), it stores that and restarts.
//
// With no address it also asks, every other time, as any DEC system does
// for its operating system, which a load server such as VMS answers if
// its operator has entered this station's hardware address.  The image it
// sends is thrown away; the parameter load at the end says who to be.
class AutoConfigClient : public Element, public Timer {
public:
    AutoConfigClient (Mop *mop, const Config &config);

    void start ();
    void stop ();
    void dispatch (Work &) override {}
    void timeout () override;
    Element *timer_owner () noexcept override { return this; }

    // A volunteer or a memory load, from a load handler.
    void received (LoadHandler *via, Macaddr from, MopPacketBase &pkt);

    // The ADDRESS and NAME in a file a server sent.  False if it has no
    // address.
    static bool parse_file (const std::string &text, Nodeid &address,
                            std::string &name);

    // The same file, from a DEC parameter load.  Empty if it has no
    // address to give.
    static std::string file_of (const LoadParameters &p);

    // For the web MOP tab.
    struct Status {
        bool        asking = false;     // no address yet
        unsigned    unanswered = 0;     // rounds asked since the last answer
        // From the stored answer; empty where it does not say.
        std::string address, name, expires, server, loaded, how, mac;
        // Where it asks, and from which hardware address.
        std::vector<std::pair<std::string, Macaddr>> circuits;
    };
    Status status () const;

private:
    void ask ();
    void again (double secs);
    RequestProgram request () const;
    void acknowledge (std::uint8_t next);
    void load_failed (const std::string &why);
    void take_file (std::string text, const char *how);

    Mop        *mop_;
    std::string path_;
    bool        bootstrapping_;
    bool        done_ = false;          // restarting
    // The server that volunteered this round, and where it was heard.
    LoadHandler *via_ = nullptr;
    Macaddr      server_;
    std::string  hwaddr_path_;
    unsigned     asked_ = 0;            // rounds since the last answer
    unsigned     pressed_ = 0;          // times the server was asked again
    bool         system_ = false;       // this round asks the DEC way
    bool         loading_ = false;      // memory loads are arriving
    std::uint8_t next_load_ = 0;        // the load number wanted next
    Bytes        image_;                // its start, if it may be the file
};
#endif

// Answers to requests, each called once, on the node thread: with the
// answer and who sent it, or with nothing if no answer came in time.
using SysIdDone    = std::function<void (const SysId *, Macaddr from)>;
using CountersDone = std::function<void (const Counters *, Macaddr from)>;
using LoopDone     = std::function<void (bool answered, Macaddr from)>;

// MOP on one circuit.
class MopCircuit : public Element, public Timer {
public:
    MopCircuit (Element *parent, std::string name,
                datalink::BcDatalink *dl);
    ~MopCircuit () override;

    const std::string &name () const noexcept { return name_; }
    datalink::BcDatalink *datalink () const noexcept { return datalink_; }

    void start ();
    void stop ();

    // Removed: stop, and ignore whatever is still queued.
    void retire ();
    bool retired () const noexcept { return retired_; }

    SysIdHandler *sysid () const noexcept { return sysid_.get (); }
    LoopHandler *loop () const noexcept { return loop_.get (); }
#ifdef DN_WITH_MOPAUTO
    LoadHandler *load () const noexcept { return load_.get (); }
#endif

    // Traffic on the system id port arrives here and is passed on; see
    // the constructor for why.
    void dispatch (Work &w) override;

    // Ask dest who it is, for its counters, or to loop a message (through
    // up to two more stations first, then back here).  timeout is in
    // seconds.  A multicast loop destination is answered by whoever
    // hears it first.
    void request_id (Macaddr dest, double timeout, SysIdDone done);
    void request_counters (Macaddr dest, double timeout, CountersDone done);
    void loop (Macaddr dest, const std::vector<Macaddr> &then, Bytes payload,
               double timeout, LoopDone done);

    // Call fn after secs, unless the circuit stops first.  For spacing
    // requests out, as a loop test of several messages does.
    void after (double secs, std::function<void ()> fn);

    // Answers, from the handlers.  Anything with a receipt nobody is
    // waiting for is ignored.
    void answer_id (std::uint16_t receipt, const SysId &s, Macaddr from);
    void answer_counters (std::uint16_t receipt, const Counters &c,
                          Macaddr from);
    void answer_loop (std::uint16_t receipt, Macaddr from);

    // The requests timer: expire whatever has waited too long.
    void timeout () override;
    Element *timer_owner () noexcept override { return this; }

private:
    bool retired_ = false;
    using Later    = std::function<void ()>;
    using Callback = std::variant<SysIdDone, CountersDone, LoopDone, Later>;
    struct Pending {
        Callback                              done;
        std::chrono::steady_clock::time_point deadline;
    };

    // A receipt number not in use, never 0: 0 is what unsolicited
    // messages carry.
    std::uint16_t next_receipt ();
    void wait_for (std::uint16_t receipt, double timeout, Callback done);
    // Take a pending request of the kind an answer is for (index into
    // Callback) out of the table, if it is there.
    std::optional<Callback> take (std::uint16_t receipt, std::size_t kind);
    void rearm ();

    std::string                   name_;
    datalink::BcDatalink         *datalink_;
    std::unique_ptr<SysIdHandler> sysid_;
    std::unique_ptr<LoopHandler>  loop_;
#ifdef DN_WITH_MOPAUTO
    std::unique_ptr<LoadHandler>  load_;
#endif
    std::uint16_t                 receipt_ = 0;
    // One timer for all of them: a timer must outlive any expiry already
    // queued for it, which a timer per request would not.
    std::map<std::uint16_t, Pending> pending_;
};

// The MOP layer: a container for the per-circuit objects.  Port of mop.Mop.
class Mop : public Element {
public:
    Mop (Element *parent, const Config &config);
    ~Mop () override;

    void start ();
    void stop ();

    // NICE read for the configurator module: what other stations on each
    // circuit have announced.  Port of Mop.nice_read.
    void nice_read (const nice::NiceRequest &req, nice::ReplyDict &resp);

    // A circuit by name, or with an empty name the only one there is.
    MopCircuit *circuit (const std::string &name) const;
    const std::vector<MopCircuit *> &circuits () const noexcept
    { return order_; }

    void dispatch (Work &) override {}

    // MOP on an Ethernet circuit added or removed while the node runs.
    // remove_circuit stops it and hands it back, to be kept until queued
    // work cannot name it.
    void add_circuit (const std::string &name, datalink::BcDatalink *dl);
    std::unique_ptr<MopCircuit> remove_circuit (const std::string &name);

#ifdef DN_WITH_MOPAUTO
    // MOP AUTOCONFIG's settings and leases; see autoconfig.h.
    AutoConfig *autoconfig () const noexcept { return autoconfig_.get (); }
    // This node's own client (routing mop), or null.
    AutoConfigClient *autoconfig_client () const noexcept { return client_.get (); }
#endif

private:
#ifdef DN_WITH_MOPAUTO
    std::unique_ptr<AutoConfig> autoconfig_;
    std::unique_ptr<AutoConfigClient> client_;
#endif
    std::map<std::string, std::unique_ptr<MopCircuit>> circuits_;
    std::vector<MopCircuit *>                          order_;
};

}   // namespace decnet::mop

#endif  // DECNET_MOP_MOP_H
