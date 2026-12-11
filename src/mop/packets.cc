#include "decnet/mop/packets.h"

namespace decnet::mop {

Macaddr console_multicast () { return Macaddr::parse ("ab-00-00-02-00-00"); }
Macaddr loop_multicast ()    { return Macaddr::parse ("cf-00-00-00-00-00"); }
#ifdef DN_WITH_MOPAUTO
Macaddr load_multicast ()    { return Macaddr::parse ("ab-00-00-01-00-00"); }
#endif

// ----------------------------------------------------------- SoftwareId

std::string SoftwareId::str () const
{
    if (!is_code) return text;
    switch (code) {
    case  0: return "(no software id)";
    case -1: return "(maintenance system)";
    case -2: return "(operating system)";
    }
    return "(unknown code " + std::to_string (code) + ")";
}

void SoftwareIdField::encode (Encoder &e, const value_type &v)
{
    if (v.is_code) {
        if (v.code < -2 || v.code > 0)
            throw FieldOverflow ("software id code outside -2..0");
        e.byte (static_cast<std::uint8_t> (v.code));
        return;
    }
    if (v.text.size () > 127)
        throw FieldOverflow ("software id longer than 127 characters");
    e.byte (static_cast<std::uint8_t> (v.text.size ()));
    e.raw (ByteView (reinterpret_cast<const std::uint8_t *> (v.text.data ()),
                     v.text.size ()));
}

void SoftwareIdField::decode (Decoder &d, value_type &v)
{
    v = SoftwareId {};
    std::uint8_t first = d.byte ();
    auto signed_first = static_cast<std::int8_t> (first);
    if (signed_first <= 0) {
        // A length of zero is the "no software id" code, not an empty
        // string, which is why this is signed.
        v.is_code = true;
        v.code = signed_first;
        return;
    }
    ByteView b = d.raw (first);
    v.text.assign (reinterpret_cast<const char *> (b.data ()), b.size ());
}

// ---------------------------------------------------------------- SysId

std::vector<std::string> SysId::services () const
{
    std::vector<std::string> out;
    if (loop)     out.push_back ("loop");
    if (dump)     out.push_back ("dump");
    if (ploader)  out.push_back ("primary loader");
    if (sloader)  out.push_back ("secondary loader");
    if (boot)     out.push_back ("boot");
    if (carrier)  out.push_back ("console carrier");
    if (counters) out.push_back ("counters");
    return out;
}

#ifdef DN_WITH_MOPAUTO
// --------------------------------------------------- MemoryLoadTransfer

MemoryLoadTransfer MemoryLoadTransfer::of (std::uint8_t number, ByteView image,
                                           std::uint32_t xfer)
{
    MemoryLoadTransfer m;
    m.load_number = number;
    m.rest.assign (image.begin (), image.end ());
    for (int i = 0; i < 4; ++i)
        m.rest.push_back (static_cast<std::uint8_t> (xfer >> (8 * i)));
    return m;
}

Bytes MemoryLoadTransfer::image () const
{
    if (rest.size () < 4) return {};
    return Bytes (rest.begin (), rest.end () - 4);
}
#endif  // DN_WITH_MOPAUTO

// --------------------------------------------------------- registration

void register_mop_packets ()
{
    auto &idx = MopPacketBase::raw_index ();
    idx.add (REQUEST_ID,       &RequestId::make,       "RequestId");
    idx.add (SYSTEM_ID,        &SysId::make,           "SysId");
    idx.add (REQUEST_COUNTERS, &RequestCounters::make, "RequestCounters");
    idx.add (COUNTERS,         &Counters::make,        "Counters");
    idx.add (CONSOLE_REQUEST,  &ConsoleRequest::make,  "ConsoleRequest");
    idx.add (CONSOLE_RELEASE,  &ConsoleRelease::make,  "ConsoleRelease");
    idx.add (CONSOLE_COMMAND,  &ConsoleCommand::make,  "ConsoleCommand");
    idx.add (CONSOLE_RESPONSE, &ConsoleResponse::make, "ConsoleResponse");
#ifdef DN_WITH_MOPAUTO
    // Load, as far as a server for small files needs (60-01), for MOP
    // AUTOCONFIG.  Dump, and the other load messages, are not defined.
    idx.add (MEMORY_LOAD_XFER, &MemoryLoadTransfer::make,  "MemoryLoadTransfer");
    idx.add (VOLUNTEER,        &AssistanceVolunteer::make, "AssistanceVolunteer");
    idx.add (REQUEST_PROGRAM,  &RequestProgram::make,      "RequestProgram");
    idx.add (REQUEST_LOAD,     &RequestMemoryLoad::make,   "RequestMemoryLoad");
#endif
}

}   // namespace decnet::mop
