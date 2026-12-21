/* SPDX-License-Identifier: MPL-2.0 */
#include "precompiled.hpp"
#include "options.hpp"
#include <cstring>
#include <cerrno>

extern "C" {
struct zmi_config
{
    unsigned char secret[32];
    int discovery, mode, handover, timeout, window;
    const char *url, *addr, *relay;
};
int zmi_new (void **);
void zmi_free (void *);
int zmi_open (
  void *, const zmi_config *, const unsigned char *, const char *, void **, zmq_fd_t *);
void zmi_stop (void *);
void zmi_drop (void *);
void zmi_public (const unsigned char *, unsigned char *);
bool zmi_valid_key (const unsigned char *);
int zmi_valid_text (const char *, int);
int zmi_url (const char *, char *, size_t);
bool zmi_tracing (bool);
}
namespace zmq
{
static int fail (int code = EINVAL)
{
    errno = code;
    return -1;
}
static void clear_seed (volatile unsigned char *p)
{
    for (int i = 0; i < 32; ++i)
        p[i] = 0;
}
iroh_options_t::~iroh_options_t ()
{
    clear_seed (secret.data ());
}
iroh_context_t::~iroh_context_t ()
{
    zmi_free (registry);
}
void iroh_port_t::stop ()
{
    zmi_stop (handle);
}
iroh_port_t::~iroh_port_t ()
{
    if (handle)
        zmi_drop (handle);
}
static std::string encode (const iroh_key_t &key)
{
    char z85[41];
    return zmq_z85_encode (z85, key.data (), 32);
}
static bool decode (const std::string &s, iroh_key_t &key)
{
    return s.size () == 40 && s.find ('\0') == std::string::npos
           && zmq_z85_decode (key.data (), s.c_str ()) && encode (key) == s;
}
bool iroh_options_t::handles (int opt)
{
    return opt >= ZMQ_IROH_SECRETKEY && opt <= ZMQ_IROH_TRACING;
}
int iroh_options_t::set (int opt, const void *v, size_t n, bool ctx)
{
    if (!v)
        return fail ();
    const char *s = static_cast<const char *> (v);
    if (opt == ZMQ_IROH_SECRETKEY && !ctx) {
        iroh_key_t seed{};
        if (n == 32)
            memcpy (seed.data (), v, 32);
        else if ((n != 40 && !(n == 41 && !s[40]))
                 || !decode (std::string (s, 40), seed))
            return fail ();
        secret = seed;
        clear_seed (seed.data ());
        if (secret == iroh_key_t{})
            id.fill (0);
        else
            zmi_public (secret.data (), id.data ());
        return 0;
    }
    if (opt == ZMQ_IROH_RELAY_URL || opt == ZMQ_IROH_CONNECT_RELAY
        || (opt == ZMQ_IROH_CONNECT_ADDR && !ctx)) {
        std::string text (s, n && !s[n - 1] ? n - 1 : n);
        bool direct = opt == ZMQ_IROH_CONNECT_ADDR;
        if (text.find ('\0') != std::string::npos
            || (direct && zmi_valid_text (text.c_str (), 2)))
            return fail ();
        if (direct)
            addr = text;
        else {
            if (!text.empty ()) {
                const int size = zmi_url (text.c_str (), NULL, 0);
                if (size <= 0)
                    return fail ();
                std::string normalized (size, '\0');
                if (zmi_url (text.c_str (), &normalized[0], size) != size)
                    return fail ();
                text.swap (normalized);
            }
            if (opt == ZMQ_IROH_RELAY_URL) {
                url = text;
                if (url.empty ())
                    mode = ZMQ_IROH_RELAY_DEFAULT;
                else if (mode != ZMQ_IROH_RELAY_DISABLED)
                    mode = ZMQ_IROH_RELAY_CUSTOM;
            } else
                relay = text;
        }
        return 0;
    }
    if (n != sizeof (int))
        return fail ();
    int i;
    memcpy (&i, v, n);
    if (i < 0)
        return fail ();
    if (opt == ZMQ_IROH_DISCOVERY && i <= 7)
        discovery = i;
    else if (opt == ZMQ_IROH_RELAY_MODE && i <= 2)
        mode = i;
    else if (opt == ZMQ_IROH_RANDOM_ROUTING_ID && i <= 1)
        random = i;
    else if (opt == ZMQ_IROH_HANDOVER && i <= 1)
        handover = i;
    else if (opt == ZMQ_IROH_TRACING && ctx && i <= 1)
        zmi_tracing (i != 0);
    else
        return fail ();
    return 0;
}
int iroh_options_t::get (int opt, void *v, size_t *n, bool ctx) const
{
    if (!v || !n)
        return fail ();
    if (opt == ZMQ_IROH_PUBLICKEY && !ctx && secret != iroh_key_t{}) {
        if (*n == 32)
            memcpy (v, id.data (), 32);
        else if (*n >= 41) {
            memcpy (v, encode (id).c_str (), 41);
            *n = 41;
        } else
            return fail ();
        return 0;
    }
    const std::string *s = NULL;
    int i = 0;
    switch (opt) {
        case ZMQ_IROH_DISCOVERY:
            i = discovery;
            break;
        case ZMQ_IROH_RELAY_MODE:
            i = mode;
            break;
        case ZMQ_IROH_RANDOM_ROUTING_ID:
            i = random;
            break;
        case ZMQ_IROH_HANDOVER:
            i = handover;
            break;
        case ZMQ_IROH_TRACING:
            if (!ctx)
                return fail ();
            i = zmi_tracing (false);
            break;
        case ZMQ_IROH_RELAY_URL:
            s = &url;
            break;
        case ZMQ_IROH_CONNECT_RELAY:
            s = &relay;
            break;
        case ZMQ_IROH_CONNECT_ADDR:
            if (ctx)
                return fail ();
            s = &addr;
            break;
        default:
            return fail ();
    }
    if (s) {
        if (*n <= s->size ())
            return fail ();
        *n = s->size () + 1;
        memcpy (v, s->c_str (), *n);
    } else {
        if (*n != sizeof i)
            return fail ();
        memcpy (v, &i, sizeof i);
    }
    return 0;
}
std::string iroh_options_t::local () const
{
    return "iroh://" + encode (id) + "/" + service;
}
std::string iroh_options_t::remote () const
{
    return "iroh://" + peer_z85 + "/" + service;
}
void iroh_options_t::accepted (const iroh_key_t &key)
{
    peer = key;
    peer_z85 = encode (peer);
}
int iroh_options_t::parse (const std::string &path,
                           bool bind,
                           bool removing,
                           std::string &canonical)
{
    if (!removing && (secret == iroh_key_t{} || (mode == 2 && url.empty ())))
        return fail ();
    inbound = bind;
    // Z85 itself contains '*' and '/'. Match our exact key before wildcard syntax.
    bool wildcard = bind && (path == "*" || path.compare (0, 2, "*/") == 0)
                    && path.compare (0, 40, encode (id)) != 0;
    size_t width = wildcard ? 1 : 40;
    if (path.size () < width || (path.size () > width && path[width] != '/'))
        return fail ();
    service = path.size () > width ? path.substr (width + 1) : "default";
    if (service.empty ())
        service = "default";
    if (service.size () > 248 || service.find ('*') != std::string::npos
        || zmi_valid_text (service.c_str (), 0))
        return fail ();
    if (wildcard) {
        canonical = local ();
        return 0;
    }
    if (!decode (path.substr (0, 40), peer) || !zmi_valid_key (peer.data ()))
        return fail ();
    if (bind && !removing && peer != id)
        return fail (EADDRNOTAVAIL);
    peer_z85 = encode (peer);
    canonical = remote ();
    return 0;
}
int iroh_options_t::open (iroh_context_t &ctx, options_t &o)
{
    {
        // Raw sockets skip the mechanism entirely and cannot enforce ZAP.
        if (o.raw_socket)
            return fail (EPROTONOSUPPORT);
        std::lock_guard<std::mutex> lock (ctx.mutex);
        if (!ctx.registry) {
            int rc = zmi_new (&ctx.registry);
            if (rc < 0)
                return fail (-rc);
        }
    }
    zmi_config c = {{},           discovery,       mode,
                    handover,     o.handshake_ivl, o.rcvbuf,
                    url.c_str (), addr.c_str (),   relay.c_str ()};
    memcpy (c.secret, secret.data (), 32);
    port = std::make_shared<iroh_port_t> ();
    const int rc = zmi_open (ctx.registry, &c, inbound ? NULL : peer.data (),
                             service.c_str (), &port->handle, &port->fd);
    clear_seed (c.secret);
    if (rc < 0)
        return fail (-rc);
    o.mechanism = ZMQ_NULL;
    o.as_server = false;
    if (!o.routing_id_size && !random) {
        memcpy (o.routing_id, id.data (), 32);
        o.routing_id_size = 32;
    }
    return 0;
}
}
