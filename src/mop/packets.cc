#include "decnet/mop/packets.h"

#include <algorithm>
#include <ctime>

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
    case -1: return "(operating system)";
    case -2: return "(maintenance system)";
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

// -------------------------------------------------------- ParameterLoad

namespace {
enum ParameterType : std::uint8_t {
    PARAM_END = 0, PARAM_TARGET_NAME = 1, PARAM_TARGET_ADDRESS = 2,
    PARAM_HOST_NAME = 3, PARAM_HOST_ADDRESS = 4, PARAM_HOST_TIME = 5
};
constexpr std::size_t max_parameter_name = 16;
}

Bytes mop_time (long long t)
{
    const std::time_t tt = static_cast<std::time_t> (t);
    std::tm local {}, utc {};
#ifdef _WIN32
    localtime_s (&local, &tt);
    gmtime_s (&utc, &tt);
#else
    localtime_r (&tt, &local);
    gmtime_r (&tt, &utc);
#endif
    // The zone's offset, from the two: never a whole day apart or more.
    int days = local.tm_year != utc.tm_year ? (local.tm_year > utc.tm_year ? 1 : -1)
                                            : local.tm_yday - utc.tm_yday;
    int off = days * 1440 + (local.tm_hour - utc.tm_hour) * 60
            + local.tm_min - utc.tm_min;
    const int year = local.tm_year + 1900;
    Bytes b;
    for (int v : { year / 100, year % 100, local.tm_mon + 1, local.tm_mday,
                   local.tm_hour, local.tm_min, std::min (local.tm_sec, 59), 0,
                   off / 60, off % 60 })
        b.push_back (static_cast<std::uint8_t> (v));
    return b;
}

ParameterLoad ParameterLoad::of (std::uint8_t number, const LoadParameters &p,
                                 std::uint32_t xfer)
{
    ParameterLoad m;
    m.load_number = number;
    auto put = [&] (std::uint8_t type, const Bytes &v) {
        m.rest.push_back (type);
        m.rest.push_back (static_cast<std::uint8_t> (v.size ()));
        m.rest.insert (m.rest.end (), v.begin (), v.end ());
    };
    auto name = [&] (std::uint8_t type, const std::string &s) {
        const std::size_t n = std::min (s.size (), max_parameter_name);
        if (n) put (type, Bytes (s.begin (), s.begin () + static_cast<std::ptrdiff_t> (n)));
    };
    // Two bytes, low first, as every known implementation sends (V4 G.5).
    auto address = [&] (std::uint8_t type, Nodeid a) {
        if (a) put (type, Bytes { static_cast<std::uint8_t> (a.value () & 0xff),
                                  static_cast<std::uint8_t> (a.value () >> 8) });
    };
    name (PARAM_TARGET_NAME, p.target_name);
    address (PARAM_TARGET_ADDRESS, p.target);
    name (PARAM_HOST_NAME, p.host_name);
    address (PARAM_HOST_ADDRESS, p.host);
    if (p.time.size () == 10) put (PARAM_HOST_TIME, p.time);
    m.rest.push_back (PARAM_END);
    for (int i = 0; i < 4; ++i)
        m.rest.push_back (static_cast<std::uint8_t> (xfer >> (8 * i)));
    return m;
}

std::optional<LoadParameters> ParameterLoad::parameters () const
{
    LoadParameters p;
    std::size_t i = 0;
    for (;;) {
        if (i >= rest.size ()) return std::nullopt;     // no end mark
        const std::uint8_t type = rest[i++];
        if (type == PARAM_END) return p;
        if (i >= rest.size ()) return std::nullopt;
        const std::size_t n = rest[i++];
        if (n > rest.size () - i) return std::nullopt;
        const std::uint8_t *v = rest.data () + i;
        i += n;
        // A longer address, as V3 allows, has the 16 bits first.
        auto address = [&] {
            unsigned a = n > 0 ? v[0] : 0;
            if (n > 1) a |= static_cast<unsigned> (v[1]) << 8;
            return Nodeid (static_cast<std::uint16_t> (a));
        };
        switch (type) {
        case PARAM_TARGET_NAME:    p.target_name.assign (v, v + n); break;
        case PARAM_TARGET_ADDRESS: p.target = address (); break;
        case PARAM_HOST_NAME:      p.host_name.assign (v, v + n); break;
        case PARAM_HOST_ADDRESS:   p.host = address (); break;
        case PARAM_HOST_TIME:      p.time.assign (v, v + n); break;
        default: break;
        }
    }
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
    idx.add (MEMORY_LOAD,      &MemoryLoad::make,          "MemoryLoad");
    idx.add (PARAMETER_LOAD,   &ParameterLoad::make,       "ParameterLoad");
    idx.add (VOLUNTEER,        &AssistanceVolunteer::make, "AssistanceVolunteer");
    idx.add (REQUEST_PROGRAM,  &RequestProgram::make,      "RequestProgram");
    idx.add (REQUEST_LOAD,     &RequestMemoryLoad::make,   "RequestMemoryLoad");
#endif
}

}   // namespace decnet::mop
