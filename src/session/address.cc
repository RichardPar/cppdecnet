// ADDRESS: gives a system on the LAN its DECnet address from MOP
// AUTOCONFIG's range.
//
// For a system that cannot ask by MOP before DECnet is up, such as VMS
// started from its own disk: it starts DECnet on some spare address, asks
// here, and changes to the address it is given (VMS/GETADDR.COM).  One
// request and one answer, as text:
//
//     REQUEST 08-00-2B-46-00-63        its Ethernet hardware address
//     OK 29.161 [NAME]                 the name only if it has one here
//     ERR why not
//
// The lease goes by the hardware address, as by MOP, so asking again
// gives the same address and renews it.

#include "decnet/session/session.h"

#ifdef DN_WITH_MOPAUTO

#include "decnet/common/logging.h"
#include "decnet/mop/autoconfig.h"
#include "decnet/mop/mop.h"
#include "decnet/node.h"
#include "decnet/routing/routing.h"

#include <sstream>

namespace decnet::session {

namespace {

class Address : public Application {
public:
    explicit Address (Node *n) : node_ (n) {}

    void connect_received (SessionConnection &c, ByteView) override
    {
        // MOP reaches only the LAN.  Nor does this: from further away
        // anyone could use the range up.
        routing::BaseRouter *r = node_->routing ();
        if (!node_->mop () || !r || !r->find_adjacency (c.remote ())) {
            DN_INFO ("ADDRESS: connection from {} refused: not a neighbour",
                     c.remote ().str ());
            c.reject (NO_OBJ);
            return;
        }
        c.accept ();
    }

    void data_received (SessionConnection &c, ByteView data) override
    {
        const std::string reply = answer (c.remote (), std::string (data.begin (), data.end ()));
        c.send_data (Bytes (reply.begin (), reply.end ()));
    }

private:
    std::string answer (Nodeid from, const std::string &text)
    {
        std::istringstream in (text);
        std::string verb, hw;
        in >> verb >> hw;
        Macaddr mac;
        try {
            mac = Macaddr::parse (hw);
        } catch (const std::exception &) {
            mac = Macaddr ();
        }
        const auto &b = mac.bytes ();
        // AA-00-04-00 is a DECnet address, not the hardware's.
        if (verb != "REQUEST" || mac == Macaddr () || mac.is_multicast ()
            || (b[0] == 0xaa && b[1] == 0 && b[2] == 4 && b[3] == 0))
            return "ERR send REQUEST and the Ethernet hardware address";
        mop::AutoConfig *ac = node_->mop () ? node_->mop ()->autoconfig () : nullptr;
        if (!ac) return "ERR MOP is not running here";
        std::string why;
        auto lease = ac->allocate_to (mac, from, why);
        if (!lease) return "ERR " + why;
        ac->loaded (lease->address, mop::LoadKind::decnet);
        const Nodeinfo *i = node_->find_node (lease->address, false);
        return "OK " + lease->address.str ()
             + (i && node_->named_by_operator (lease->address) ? " " + i->name : "");
    }

    Node *node_;
};

}   // namespace

std::unique_ptr<Application> make_address (Node *n)
{
    return std::make_unique<Address> (n);
}

}   // namespace decnet::session

#endif  // DN_WITH_MOPAUTO
