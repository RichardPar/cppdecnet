// decnet/datalink/multinet.h -- Multinet over TCP or UDP.
//
// Port of multinet.py.  Multinet has no datalink startup, so a remote
// restart is not visible.  The UDP form reports start_works() false.
//
// Four byte header then payload.  Over TCP the first two bytes are the
// payload length, little endian; over UDP they are a sequence number the
// receiver ignores.  The other two bytes are zero.
//
// Device syntax:
//
//     host[:port][:connect]    active end of a TCP connection
//     host[:port][:listen]     passive end of a TCP connection
//     host[:port][:localport]  UDP
//     [host]:port:server       passive end for any number of peers: each
//                              connection gets a circuit of its own
//
// The port defaults to 700.  In listen mode an empty host accepts any
// address.
//
// Multinet over TLS (--tls on the circuit line), between two cppdecnet
// nodes: a connect circuit calls a server, which makes a circuit for each
// caller (MUL-0, MUL-1, ...).  A connect line's port defaults to 443.  After
// the TLS handshake the caller says who it is, and the answerer says
// whether that will do, each in one line, before any Multinet frame:
//
//     DNMT1 <token>        the caller: a token from one of the answerer's
//                          web accounts
//     OK                   the answerer: go ahead
//     NO <why>             the answerer: no, and it closes
//
// The caller checks the answerer's key fingerprint (--tls-peer) before it
// sends its token.  The answerer lets in only nodes the token's account
// covers, which the routing layer checks against the routing init (see
// Admission).  A TLS server is on the node's HTTPS port, its own port
// left out or the same: it does not listen itself, the web server hands it
// the connections that ask for ALPN decnet-multinet.

#ifndef DECNET_DATALINK_MULTINET_H
#define DECNET_DATALINK_MULTINET_H

#include "decnet/datalink/ptp.h"

#include "decnet/common/tls.h"
#include "decnet/common/websocket.h"
#include "decnet/config.h"

#include <atomic>
#include <chrono>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <thread>

namespace decnet::datalink {

// The parsed --device argument.
struct MultinetDevice {
    enum class Mode { connect, listen, udp, server };

    Mode          mode = Mode::udp;
    std::string   destination;      // empty means any, for listen
    std::uint16_t dest_port = 0;
    std::uint16_t source_port = 0;

    // Multinet over TLS: the options of the circuit line.
    bool          tls = false;
    std::string   tls_peer;         // the answerer's key fingerprint
    std::string   token;            // what a caller gives
    bool          websocket = false;  // --websocket: as a WebSocket, by HTTPS

    // Throws std::invalid_argument on a device string we cannot read.
    // default_port is the port when the device gives none.
    static MultinetDevice parse (const std::string &device,
                                 std::uint16_t default_port = 700);
    // The device of a circuit line, with its TLS options.
    static MultinetDevice from (const CircuitConfig &c);

    std::string str () const;
};

// Common behaviour for all three modes.
class Multinet : public PtpDatalink {
public:
    Multinet (Element *owner, std::string name, MultinetDevice dev,
              std::string source_host = "");

    static constexpr const char *class_name = "Multinet";

    const MultinetDevice &device () const noexcept { return dev_; }
    bool calls_with_token () const noexcept override { return !dev_.token.empty (); }

    // Factory: builds the right subclass for the mode.
    static std::unique_ptr<Datalink> create (Element *owner,
                                             const CircuitConfig &c,
                                             const std::string &source_host = "");
    static std::unique_ptr<Datalink> create (Element *owner,
                                             const std::string &name,
                                             const std::string &device,
                                             const std::string &source_host = "");

protected:
    // Multinet has no datalink startup to run, so a connection being made
    // is the same thing as the circuit being up.
    State connected () override;
    State running (Work &w) override;

    MultinetDevice dev_;
    SourceAddress  source_;
    HostAddress    dest_;
    Backoff        conn_timer_ { 5.0, 120.0 };
};

// The TCP forms share their framing, their send path and their teardown.
//
// The socket is non-blocking.  send() adds the frame to one buffer and has
// the node thread write it once the work in hand is done, so a burst of
// frames goes out in one write; a full buffer is written at once.
// Whatever the connection does not take waits for the receive thread,
// which writes it as the connection drains.  So a peer slow to read
// neither holds up the node thread nor costs the circuit, and nothing goes
// on the wire but whole frames.
class TcpMultinet : public Multinet {
public:
    TcpMultinet (Element *owner, std::string name, MultinetDevice dev,
                 std::string source_host = "");
    // The receive thread uses this class's members (the TLS session, the
    // buffers): it must be gone before they are, not only by the time the
    // base class's destructor runs.
    ~TcpMultinet () override;

    void send (Bytes msg) override;

protected:
    void disconnect () override;
    void receive_loop () override;

    // From here on the connection is TLS.  Before the receive thread reads.
    void use_tls (std::unique_ptr<tls::Session> s);
    // From here on what goes both ways is in WebSocket messages; the
    // client masks what it sends.  Before the receive thread reads.
    void use_websocket (bool client);
    // Stop the receive thread and wait for it, waking its poll.  Each
    // destructor that owns something the thread uses calls it first.
    void stop_receiving ();

private:
    // Send or receive on the connection, plain or TLS: bytes moved, 0 for
    // would block (send), -1 on an error; receive returns 0 at the end
    // and sets would_block.  With TLS, called with txm_ held.
    long io_send (const std::uint8_t *p, std::size_t n);
    long io_recv (std::uint8_t *p, std::size_t n, bool &would_block);

    // Write what is buffered until the connection is full.  False on an
    // error that ends the connection.  Called with txm_ held.
    bool flush ();
    // The node thread's write of what send() buffered.
    void flush_posted ();
    // Have the receive thread look at the buffer now.
    void wake ();

    std::mutex  txm_;
    Bytes       txbuf_;                 // whole frames, header and all
    std::size_t txoff_ = 0;             // of txbuf_, already written
    bool        posted_ = false;        // a flush_posted is queued
    bool        blocked_ = false;       // the connection took no more
    std::unique_ptr<tls::Session> tls_; // with --tls, once connected
    enum class Ws { none, client, server };
    Ws          ws_ = Ws::none;         // with --websocket, once connected
    ws::Decoder wsin_;                  // the receive thread's
    // A UDP socket connected to itself: a byte sent to it ends the receive
    // thread's poll.  Works with poll and WSAPoll alike.
    Socket            wake_;
};

// Active end: connect out, retry on a backoff.
class ConnectMultinet : public TcpMultinet {
public:
    using TcpMultinet::TcpMultinet;
    // Its receive thread may be in start_tls, using ctx_.
    ~ConnectMultinet () override;

protected:
    void connect () override;
    bool check_connection () override;

private:
    // With --tls: the handshake, the fingerprint and the token.
    bool start_tls ();
    // With --websocket too, after the handshake: the upgrade, and the
    // answer to the token.  False if refused.
    bool start_websocket (tls::Session &s, const std::string &where);
    std::unique_ptr<tls::Context> ctx_;
};

// Passive end: listen, accept one connection from the expected peer.
class ListenMultinet : public TcpMultinet {
public:
    using TcpMultinet::TcpMultinet;
    // Its receive thread may be accepting on listener_.
    ~ListenMultinet () override;

protected:
    void connect () override;
    bool check_connection () override;
    // The listening socket goes too: connect () makes a new one, and a
    // circuit being removed must give its port back.
    void disconnect () override;

private:
    // The listening socket, distinct from the data socket the base class
    // holds once a connection has been accepted.
    Socket listener_;
};

// UDP: connectionless, so there is nothing to wait for and nothing that
// can report a remote restart.
class UdpMultinet : public Multinet {
public:
    using Multinet::Multinet;

    void send (Bytes msg) override;
    Port *create_port (Element *owner) override;

protected:
    void connect () override;
    void disconnect () override;
    bool check_connection () override;
    void receive_loop () override;

private:
    std::uint16_t seq_ = 0;
};

// One connection accepted by a MultinetServer.  The connection is made
// before this exists, so there is nothing to connect and nothing to
// reconnect: when it ends, for whatever reason, the circuit goes away.
class AcceptedMultinet : public TcpMultinet {
public:
    // Called on the node thread, with this datalink's name, once the
    // connection is closed and the receive thread has finished.
    using RetireFn = std::function<void (const std::string &)>;

    AcceptedMultinet (Element *owner, std::string name, MultinetDevice dev,
                      Socket conn, std::string peer, RetireFn retire,
                      std::unique_ptr<tls::Session> tls = nullptr,
                      bool websocket = false);

    bool validate (Work &w) override;
    void dispatch (Work &w) override
    {
        if (retired_) return;           // stale work for a removed circuit
        PtpDatalink::dispatch (w);
    }

    std::string peer_description () const override { return peer_; }

    // Set once the datalink layer has let go of it: from here on every
    // work item still addressed to it is dropped.
    void mark_retired () noexcept { retired_ = true; }

protected:
    void connect () override {}
    bool check_connection () override { return socket_.valid (); }

private:
    // Start closing: ask the receive thread to finish, or finish now if it
    // never started.
    void close_now ();
    // The thread is done: close the connection and hand back the circuit.
    void finish ();

    std::string peer_;
    RetireFn    retire_;
    bool        closing_ = false;       // close_now has run
    bool        finished_ = false;      // finish has run
    bool        owner_knows_ = false;   // routing asked for the close
    bool        retired_ = false;
};

// The caller's hello on a TLS connection: its token, or nothing if it
// sent none in time.
std::optional<std::string> read_multinet_hello (tls::Session &s, int timeout_ms);

// A Multinet TCP listener for any number of peers.  It is not a circuit:
// each connection it accepts becomes a new circuit, named after it, "MUL"
// giving MUL-0, MUL-1 and so on, skipping names already in use.  Whether
// the node at the far end is welcome is for the routing layer to decide
// once its routing init says who it is.
class MultinetServer : public Element {
public:
    // c is the configuration line; its options apply to every circuit made.
    // used holds the names of the configured circuits, never to be reused.
    MultinetServer (Element *owner, const CircuitConfig &c,
                    MultinetDevice dev, std::set<std::string> used);
    ~MultinetServer () override;

    static constexpr const char *class_name = "MultinetServer";

    // Begin listening, on a thread of its own.
    void start ();
    // Stop listening and wait for the thread.  Circuits already made are
    // left to the routing layer to stop.
    void stop ();

    const std::string &name () const noexcept { return config_.name; }
    const std::string &device () const noexcept { return config_.device; }
    std::size_t live () const noexcept { return live_.size (); }
    // The circuits it has made that are still there.
    const std::set<std::string> &live_circuits () const noexcept { return live_; }

    // A TLS server: always on the node's HTTPS port, where it does not
    // listen; the web server hands it its connections.
    bool shares_https () const noexcept { return shares_https_; }
    std::uint16_t port () const noexcept { return dev_.source_port; }

    // Take a connection whose TLS handshake and hello are done (token is
    // what the caller gave), from the web server's thread.  False, with
    // why, if it will not: conn and s are then still the caller's.
    // websocket: it came as a WebSocket, already answered with 101, over
    // TLS (s) or from a web proxy on this host (s null).
    bool adopt (Socket &conn, std::unique_ptr<tls::Session> &s,
                const Endpoint &peer, const std::string &token,
                std::string &why, bool websocket = false);

    void dispatch (Work &) override {}

private:
    void accept_loop ();                // the listening thread
    bool allowed (const Endpoint &peer);
    // Hand a connection to the node thread.  Any thread.
    void take (Socket conn, std::unique_ptr<tls::Session> s,
               const Endpoint &peer, std::string token, bool websocket = false);
    // Node thread: make a circuit for a new connection.
    void accepted (const std::shared_ptr<Socket> &conn,
                   const std::shared_ptr<std::unique_ptr<tls::Session>> &s,
                   const std::string &peer, const std::string &token,
                   bool websocket);
    // Node thread: the connection of circuit name has ended.
    void retire (const std::string &name);
    std::string next_name () const;

    CircuitConfig            config_;
    MultinetDevice           dev_;
    SourceAddress            source_;
    std::vector<HostAddress> allow_;
    bool                     shares_https_ = false;
    std::set<std::string>    used_;     // configured circuit names
    std::set<std::string>    live_;     // circuits made and not yet removed

    Socket                   listener_; // the listening thread's own
    std::thread              thread_;
    std::atomic<bool>        stopping_ { false };

    // Slots in use: connections handed to the node thread and not yet given
    // back.  The listening thread takes one before it hands a connection
    // over, and stops accepting while there are none left, so a caller
    // waits in the kernel's queue rather than being turned away and
    // redialling at once.  The node thread gives one back when a circuit
    // goes, or could not be made.
    std::atomic<std::size_t> claimed_ { 0 };

    // The listening thread's own: connections from hosts not in --allow,
    // held open a while before they are closed, for the same reason, and
    // when each such host was last logged.
    struct Held {
        Socket                                conn;
        std::chrono::steady_clock::time_point until;
    };
    std::vector<Held>                                            held_;
    std::map<std::string, std::chrono::steady_clock::time_point> logged_;
};

}   // namespace decnet::datalink

#endif  // DECNET_DATALINK_MULTINET_H
