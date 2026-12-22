/* SPDX-License-Identifier: MPL-2.0 */
// Public C API only. No public relay, DNS, multicast or DHT required.
#include <zmq.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <thread>
#ifdef _WIN32
#include <process.h>
#else
#if defined(__ANDROID__) && __ANDROID_API__ < 28
#include <unistd.h>
#else
#include <spawn.h>
#endif
#include <sys/wait.h>
extern char **environ;
#endif
#include <chrono>

#define CHECK(x)                                                               \
    do {                                                                       \
        if (!(x)) {                                                            \
            std::fprintf (stderr, "%s:%d: %s (%s)\n", __FILE__, __LINE__, #x,  \
                          zmq_strerror (zmq_errno ()));                        \
            std::abort ();                                                     \
        }                                                                      \
    } while (false)
#define FAILS(x, e) CHECK ((x) == -1 && zmq_errno () == (e))

static void set (void *s, int opt, int i)
{
    CHECK (!zmq_setsockopt (s, opt, &i, sizeof i));
}
static int get (void *s, int opt)
{
    int i = -1;
    size_t n = sizeof i;
    CHECK (!zmq_getsockopt (s, opt, &i, &n));
    CHECK (n == sizeof i);
    return i;
}
static std::string text (void *s, int opt)
{
    char v[512];
    size_t n = sizeof v;
    CHECK (!zmq_getsockopt (s, opt, v, &n));
    CHECK (n == strlen (v) + 1);
    return v;
}
static void seed (void *s, int key)
{
    unsigned char bytes[32];
    memset (bytes, key, 32);
    CHECK (!zmq_setsockopt (s, ZMQ_IROH_SECRETKEY, bytes, 32));
}
static std::string binary (void *s)
{
    char bytes[32];
    size_t n = 32;
    CHECK (!zmq_getsockopt (s, ZMQ_IROH_PUBLICKEY, bytes, &n));
    CHECK (n == 32);
    return std::string (bytes, n);
}
static void *context ()
{
    void *c = zmq_ctx_new ();
    CHECK (c);
    CHECK (!zmq_ctx_set (c, ZMQ_IROH_DISCOVERY, 0));
    CHECK (!zmq_ctx_set (c, ZMQ_IROH_RELAY_MODE, 0));
    return c;
}
static void *sock (void *c, int type, int key)
{
    void *s = zmq_socket (c, type);
    CHECK (s);
    set (s, ZMQ_LINGER, 0);
    set (s, ZMQ_RCVTIMEO, 3500);
    set (s, ZMQ_SNDTIMEO, 3500);
    if (key)
        seed (s, key);
    return s;
}
static void send_frame (void *s, const std::string &data, int flags = 0)
{
    CHECK (zmq_send (s, data.data (), data.size (), flags)
           == static_cast<int> (data.size ()));
}
static std::string
recv_frame (void *s, const std::string &peer = "", const std::string &user = "")
{
    zmq_msg_t m;
    CHECK (!zmq_msg_init (&m));
    CHECK (zmq_msg_recv (&m, s, 0) >= 0);
    if (!peer.empty ()) {
        const char *a = zmq_msg_gets (&m, "Peer-Address"),
                   *u = zmq_msg_gets (&m, "User-Id");
        CHECK (a && peer == a);
        CHECK (u && user == u);
    }
    std::string data (static_cast<const char *> (zmq_msg_data (&m)),
                      zmq_msg_size (&m));
    CHECK (!zmq_msg_close (&m));
    return data;
}
static void hint (void *client, void *server)
{
    const std::string address =
      "127.0.0.1:" + std::to_string (get (server, ZMQ_IROH_BOUND_PORT));
    CHECK (!zmq_setsockopt (client, ZMQ_IROH_CONNECT_ADDR, address.c_str (),
                            address.size () + 1));
}
static void options_and_uris ()
{
    void *c = context (), *s = sock (c, ZMQ_PAIR, 0);
    CHECK (zmq_has ("iroh"));
    CHECK (!zmq_ctx_set (c, ZMQ_IROH_DISCOVERY, 7));
    CHECK (get (s, ZMQ_IROH_DISCOVERY) == 0);
    FAILS (zmq_ctx_set (c, ZMQ_IROH_DISCOVERY, 8), EINVAL);
    FAILS (zmq_ctx_set (c, ZMQ_IROH_SECRETKEY, 1), EINVAL);
    FAILS (zmq_bind (s, "iroh://*"), EINVAL);
    char buf[42];
    size_t n = 41;
    FAILS (zmq_getsockopt (s, ZMQ_IROH_PUBLICKEY, buf, &n), EINVAL);
    unsigned char key[32];
    memset (key, 3, 32);
    CHECK (zmq_z85_encode (buf, key, 32));
    CHECK (!zmq_setsockopt (s, ZMQ_IROH_SECRETKEY, buf, 40));
    const std::string id = text (s, ZMQ_IROH_PUBLICKEY);
    CHECK (!zmq_setsockopt (s, ZMQ_IROH_SECRETKEY, buf, 41));
    CHECK (text (s, ZMQ_IROH_PUBLICKEY) == id);
    seed (s, 0);
    FAILS (zmq_getsockopt (s, ZMQ_IROH_PUBLICKEY, buf, &n), EINVAL);
    FAILS (zmq_bind (s, "iroh://*"), EINVAL);
    seed (s, 3);
    CHECK (text (s, ZMQ_IROH_PUBLICKEY) == id);
    n = 40;
    FAILS (zmq_getsockopt (s, ZMQ_IROH_PUBLICKEY, buf, &n), EINVAL);
    FAILS (zmq_setsockopt (s, ZMQ_IROH_SECRETKEY, buf, 39), EINVAL);
    FAILS (zmq_setsockopt (s, ZMQ_IROH_CONNECT_ADDR, "bad", 4), EINVAL);
    FAILS (zmq_setsockopt (s, ZMQ_IROH_RELAY_URL, "file:///tmp", 12), EINVAL);
    set (s, ZMQ_IROH_RELAY_MODE, 2);
    FAILS (zmq_bind (s, "iroh://*"), EINVAL);
    CHECK (
      !zmq_setsockopt (s, ZMQ_IROH_RELAY_URL, "https://EXAMPLE.COM///", 22));
    CHECK (text (s, ZMQ_IROH_RELAY_URL) == "https://example.com");
    set (s, ZMQ_IROH_RELAY_MODE, 0);
    FAILS (zmq_connect (s, "iroh://*"), EINVAL);
    FAILS (zmq_disconnect (s, "iroh://*/foo"), EINVAL);
    FAILS (zmq_bind (s, "iroh://*/a*b"), EINVAL);
    FAILS (zmq_bind (s, "iroh://*/\xff"), EINVAL);
    FAILS (zmq_bind (s, ("iroh://*/" + std::string (249, 'a')).c_str ()),
           EINVAL);
    CHECK (!zmq_bind (s, "IrOh://*/"));
    const std::string uri = "iroh://" + id + "/default";
    CHECK (text (s, ZMQ_LAST_ENDPOINT) == uri);
    FAILS (zmq_bind (s, uri.c_str ()), EADDRINUSE);
    FAILS (zmq_disconnect (s, uri.c_str ()), ENOENT);
    CHECK (!zmq_unbind (s, uri.c_str ()));
    CHECK (!zmq_bind (s, uri.c_str ()));
    CHECK (!zmq_unbind (s, "iroh://*"));
    FAILS (zmq_unbind (s, "iroh://*"), ENOENT);
    CHECK (!zmq_bind (s, ("iroh://*/" + std::string (38, 'a')).c_str ()));
    CHECK (!zmq_bind (s, ("iroh://*/" + std::string (248, 'a')).c_str ()));
    void *t = sock (c, ZMQ_PAIR, 4);
    FAILS (zmq_bind (t, uri.c_str ()), EADDRNOTAVAIL);
    seed (t, 3);
    FAILS (zmq_bind (t, "iroh://*/other"), EADDRINUSE);
    set (t, ZMQ_IROH_DISCOVERY, 0);
    CHECK (!zmq_bind (t, "iroh://*/other"));
    CHECK (get (t, ZMQ_IROH_BOUND_PORT) == get (s, ZMQ_IROH_BOUND_PORT));
    CHECK (!zmq_close (s));
    CHECK (!zmq_close (t));
    CHECK (!zmq_ctx_term (c));
}
static void roundtrip (bool network)
{
    void *c = context (), *d = network ? context () : c;
    void *server = sock (c, ZMQ_REP, 1),
         *client = sock (d, ZMQ_REQ, network ? 2 : 1);
    set (server, ZMQ_HANDSHAKE_IVL, 0);
    set (client, ZMQ_HANDSHAKE_IVL, 0);
    CHECK (!zmq_bind (server, "iroh://*"));
    if (network)
        hint (client, server);
    std::string uri = text (server, ZMQ_LAST_ENDPOINT),
                a = text (server, ZMQ_IROH_PUBLICKEY),
                b = text (client, ZMQ_IROH_PUBLICKEY);
    CHECK (!zmq_connect (client, uri.c_str ()));
    seed (client, 7);
    seed (server, 8);
    const std::string payload (256 * 1024, 'z');
    send_frame (client, "", ZMQ_SNDMORE);
    send_frame (client, payload);
    CHECK (recv_frame (server, b) == "");
    CHECK (recv_frame (server, b) == payload);
    CHECK (!zmq_unbind (server, uri.c_str ()));
    send_frame (server, "answer");
    CHECK (recv_frame (client, a) == "answer");
    send_frame (client, "again");
    CHECK (recv_frame (server) == "again");
    CHECK (!zmq_disconnect (client, ("iroh://" + a).c_str ()));
    CHECK (!zmq_close (client));
    CHECK (!zmq_close (server));
    if (network)
        CHECK (!zmq_ctx_term (d));
    CHECK (!zmq_ctx_term (c));
}
static int event (void *monitor, int expected);
static void zap (int status, int handshake = 0)
{
    void *c = context (), *d = context (), *zap = sock (c, ZMQ_REP, 0);
    CHECK (!zmq_bind (zap, "inproc://zeromq.zap.01"));
    void *router = sock (c, ZMQ_ROUTER, 11), *dealer = sock (d, ZMQ_DEALER, 12);
    void *m = sock (c, ZMQ_PAIR, 0);
    CHECK (!zmq_socket_monitor (router, "inproc://zap-monitor", ZMQ_EVENT_ALL));
    CHECK (!zmq_connect (m, "inproc://zap-monitor"));
    set (router, ZMQ_HANDSHAKE_IVL, handshake);
    CHECK (!zmq_bind (router, "iroh://*/test"));
    hint (dealer, router);
    set (dealer, ZMQ_RECONNECT_IVL, -1);
    CHECK (!zmq_connect (dealer, text (router, ZMQ_LAST_ENDPOINT).c_str ()));
    send_frame (dealer, "data");
    CHECK (recv_frame (zap) == "1.0");
    std::string id = recv_frame (zap);
    CHECK (recv_frame (zap) == "");
    CHECK (recv_frame (zap) == text (dealer, ZMQ_IROH_PUBLICKEY));
    CHECK (recv_frame (zap) == binary (router));
    CHECK (recv_frame (zap) == "IROH");
    CHECK (recv_frame (zap) == binary (dealer));
    send_frame (zap, "1.0", ZMQ_SNDMORE);
    send_frame (zap, id, ZMQ_SNDMORE);
    send_frame (zap, std::to_string (status), ZMQ_SNDMORE);
    send_frame (zap, "", ZMQ_SNDMORE);
    send_frame (zap, "alice", ZMQ_SNDMORE);
    send_frame (zap, "");
    if (status == 200) {
        CHECK (recv_frame (router) == binary (dealer));
        CHECK (recv_frame (router, text (dealer, ZMQ_IROH_PUBLICKEY), "alice")
               == "data");
    } else {
        CHECK (event (m, ZMQ_EVENT_HANDSHAKE_FAILED_AUTH) == status);
        event (m, ZMQ_EVENT_DISCONNECTED);
        set (router, ZMQ_RCVTIMEO, 0);
        char x;
        FAILS (zmq_recv (router, &x, 1, 0), EAGAIN);
    }
    CHECK (!zmq_close (m));
    CHECK (!zmq_close (zap));
    CHECK (!zmq_close (dealer));
    CHECK (!zmq_close (router));
    CHECK (!zmq_ctx_term (d));
    CHECK (!zmq_ctx_term (c));
}
// Wait for the actual monitor event instead of inferring denial from a timeout.
static int event (void *monitor, int expected)
{
    for (int i = 0; i < 32; i++) {
        std::string m = recv_frame (monitor);
        CHECK (m.size () == 6);
        unsigned short type;
        int value;
        memcpy (&type, m.data (), 2);
        memcpy (&value, m.data () + 2, 4);
        std::string address = recv_frame (monitor);
        CHECK (address.compare (0, 7, "iroh://") == 0);
        if (type == expected)
            return value;
    }
    CHECK (false);
    return -1;
}
static void enforce ()
{
    void *c = context (), *s = sock (c, ZMQ_PULL, 1),
         *p = sock (c, ZMQ_PUSH, 2), *m = sock (c, ZMQ_PAIR, 0);
    CHECK (!zmq_socket_monitor (s, "inproc://events", ZMQ_EVENT_ALL));
    CHECK (!zmq_connect (m, "inproc://events"));
    set (s, ZMQ_ZAP_ENFORCE_DOMAIN, 1);
    set (s, ZMQ_HANDSHAKE_IVL, 0);
    set (p, ZMQ_RECONNECT_IVL, -1);
    CHECK (!zmq_bind (s, "iroh://*/denied"));
    event (m, ZMQ_EVENT_LISTENING);
    hint (p, s);
    CHECK (!zmq_connect (p, text (s, ZMQ_LAST_ENDPOINT).c_str ()));
    // The peer may be rejected before PUSH can enqueue any data.
    const int sent = zmq_send (p, "denied", 6, ZMQ_DONTWAIT);
    CHECK (sent == 6 || (sent == -1 && zmq_errno () == EAGAIN));
    event (m, ZMQ_EVENT_ACCEPTED);
    CHECK (event (m, ZMQ_EVENT_HANDSHAKE_FAILED_AUTH) == 400);
    event (m, ZMQ_EVENT_DISCONNECTED);
    char b;
    FAILS (zmq_recv (s, &b, 1, ZMQ_DONTWAIT), EAGAIN);
    CHECK (!zmq_close (m));
    CHECK (!zmq_close (p));
    CHECK (!zmq_close (s));
    CHECK (!zmq_ctx_term (c));
}

static void patterns (int sender, int receiver)
{
    void *c = context (), *d = context (), *s = sock (c, sender, 5),
         *r = sock (d, receiver, 6);
    set (s, ZMQ_HEARTBEAT_IVL, 50);
    set (r, ZMQ_HEARTBEAT_IVL, 50);
    set (s, ZMQ_SNDBUF, 8192);
    set (r, ZMQ_RCVBUF, 8192);
    CHECK (!zmq_bind (s, "iroh://*/topic/?%"));
    hint (r, s);
    if (receiver == ZMQ_SUB)
        CHECK (!zmq_setsockopt (r, ZMQ_SUBSCRIBE, "x", 1));
    CHECK (!zmq_connect (r, text (s, ZMQ_LAST_ENDPOINT).c_str ()));
    if (receiver == ZMQ_XSUB)
        send_frame (r, std::string ("\x01x", 2));
    if (sender == ZMQ_XPUB)
        CHECK (recv_frame (s) == std::string ("\x01x", 2));
    if (sender == ZMQ_PUB) {
        zmq_pollitem_t items[] = {{r, 0, ZMQ_POLLIN, 0}};
        for (int n = 0; n < 100; n++) {
            send_frame (s, "x");
            if (zmq_poll (items, 1, 30) > 0)
                break;
        }
    } else
        send_frame (s, "x");
    CHECK (recv_frame (r) == "x");
    CHECK (!zmq_close (s));
    CHECK (!zmq_close (r));
    CHECK (!zmq_ctx_term (c));
    CHECK (!zmq_ctx_term (d));
}
static void retry ()
{
    void *c = context (), *d = context (), *s = sock (c, ZMQ_PAIR, 31),
         *p = sock (d, ZMQ_PAIR, 32), *m = sock (d, ZMQ_PAIR, 0);
    CHECK (!zmq_bind (s, "iroh://*/original"));
    hint (p, s);
    CHECK (!zmq_socket_monitor (p, "inproc://retry", ZMQ_EVENT_ALL));
    CHECK (!zmq_connect (m, "inproc://retry"));
    set (p, ZMQ_IMMEDIATE, 1);
    set (p, ZMQ_RECONNECT_IVL, 30);
    set (p, ZMQ_RECONNECT_STOP, ZMQ_RECONNECT_STOP_HANDSHAKE_FAILED);
    const std::string uri = "iroh://" + text (s, ZMQ_IROH_PUBLICKEY) + "/late";
    CHECK (!zmq_connect (p, uri.c_str ()));
    FAILS (zmq_send (p, "x", 1, ZMQ_DONTWAIT), EAGAIN);
    event (m, ZMQ_EVENT_CONNECT_RETRIED);
    CHECK (!zmq_bind (s, "iroh://*/late"));
    event (m, ZMQ_EVENT_CONNECTED);
    event (m, ZMQ_EVENT_HANDSHAKE_SUCCEEDED);
    send_frame (p, "late");
    CHECK (recv_frame (s) == "late");
    CHECK (!zmq_close (m));
    CHECK (!zmq_close (p));
    CHECK (!zmq_close (s));
    CHECK (!zmq_ctx_term (d));
    CHECK (!zmq_ctx_term (c));
}
static void routing (int mode)
{
    void *c = context (), *router = sock (c, ZMQ_ROUTER, 42),
         *dealer = sock (c, ZMQ_DEALER, 43);
    set (router, ZMQ_ROUTER_NOTIFY, ZMQ_NOTIFY_CONNECT);
    if (mode == 1)
        set (dealer, ZMQ_IROH_RANDOM_ROUTING_ID, 1);
    if (mode == 2)
        CHECK (!zmq_setsockopt (dealer, ZMQ_ROUTING_ID, "custom", 6));
    CHECK (!zmq_bind (router, "iroh://*"));
    hint (dealer, router);
    CHECK (!zmq_connect (dealer, text (router, ZMQ_LAST_ENDPOINT).c_str ()));
    std::string id = recv_frame (router);
    CHECK (recv_frame (router) == "");
    if (mode == 0)
        CHECK (id == binary (dealer));
    if (mode == 1)
        CHECK (id.size () == 5 && id[0] == 0);
    if (mode == 2)
        CHECK (id == "custom");
    send_frame (router, id, ZMQ_SNDMORE);
    send_frame (router, "routed");
    CHECK (recv_frame (dealer) == "routed");
    CHECK (!zmq_close (router));
    CHECK (!zmq_close (dealer));
    CHECK (!zmq_ctx_term (c));
}
static void duplicate_route (bool handover, bool outbound = false)
{
    void *c = context (), *router = sock (c, ZMQ_ROUTER, 22),
         *a = sock (c, ZMQ_DEALER, 23), *b = sock (c, ZMQ_DEALER, 24);
    void *m = sock (c, ZMQ_PAIR, 0);
    CHECK (!zmq_socket_monitor (handover ? a : b, "inproc://handover",
                                ZMQ_EVENT_DISCONNECTED));
    CHECK (!zmq_connect (m, "inproc://handover"));
    void *rm = sock (c, ZMQ_PAIR, 0);
    CHECK (!zmq_socket_monitor (router, "inproc://router-events",
                                ZMQ_EVENT_DISCONNECTED));
    CHECK (!zmq_connect (rm, "inproc://router-events"));
    set (router, ZMQ_ROUTER_HANDOVER, handover ? 1 : 0);
    set (router, ZMQ_ROUTER_MANDATORY, 1);
    if (!outbound)
        CHECK (!zmq_bind (router, "iroh://*"));
    set (router, ZMQ_RECONNECT_IVL, -1);
    for (void *client : {a, b}) {
        set (client, ZMQ_RECONNECT_IVL, -1);
        CHECK (!zmq_setsockopt (client, ZMQ_ROUTING_ID, "same", 4));
        void *listener = outbound ? client : router;
        void *dialer = outbound ? router : client;
        if (outbound)
            CHECK (!zmq_bind (listener, "iroh://*"));
        hint (dialer, listener);
        CHECK (!zmq_connect (dialer, text (listener, ZMQ_LAST_ENDPOINT).c_str ()));
        if (client == a) {
            send_frame (a, "initial");
            CHECK (recv_frame (router) == "same");
            CHECK (recv_frame (router) == "initial");
        }
    }
    // Poll the router as well so it processes the new pipe attachment.
    zmq_pollitem_t items[] = {{router, 0, ZMQ_POLLIN, 0},
                              {m, 0, ZMQ_POLLIN, 0}};
    CHECK (zmq_poll (items, 2, 3500) == 1);
    event (m, ZMQ_EVENT_DISCONNECTED);
    event (rm, ZMQ_EVENT_DISCONNECTED);
    CHECK (!zmq_close (rm));
    send_frame (router, "same", ZMQ_SNDMORE);
    send_frame (router, "winner");
    CHECK (recv_frame (handover ? b : a) == "winner");
    CHECK (!zmq_close (m));
    CHECK (!zmq_close (a));
    CHECK (!zmq_close (b));
    CHECK (!zmq_close (router));
    CHECK (!zmq_ctx_term (c));
}
static void probe_router (bool iroh)
{
    void *c = context (), *r = sock (c, ZMQ_ROUTER, 10),
         *p = sock (c, ZMQ_ROUTER, 11);
    set (p, ZMQ_PROBE_ROUTER, 1);
    CHECK (!zmq_bind (r, iroh ? "iroh://*/probe" : "tcp://127.0.0.1:*"));
    if (iroh)
        hint (p, r);
    CHECK (!zmq_connect (p, text (r, ZMQ_LAST_ENDPOINT).c_str ()));
    std::string id = recv_frame (r);
    CHECK (iroh ? id == binary (p) : id.size () == 5);
    CHECK (get (r, ZMQ_RCVMORE) == 1);
    CHECK (recv_frame (r).empty ());
    send_frame (r, id, ZMQ_SNDMORE);
    send_frame (r, "reply");
    CHECK (!recv_frame (p).empty ());
    CHECK (recv_frame (p) == "reply");
    CHECK (!zmq_close (p));
    CHECK (!zmq_close (r));
    CHECK (!zmq_ctx_term (c));
}
static void same_context_unreachable ()
{
    void *c = context (), *r = sock (c, ZMQ_PAIR, 10),
         *p = sock (c, ZMQ_PAIR, 11);
    CHECK (!zmq_bind (r, "iroh://*/no-shortcut"));
    CHECK (!zmq_setsockopt (p, ZMQ_IROH_CONNECT_ADDR, "127.0.0.1:1", 12));
    set (p, ZMQ_HANDSHAKE_IVL, 100);
    set (p, ZMQ_RECONNECT_IVL, -1);
    set (r, ZMQ_RCVTIMEO, 350);
    CHECK (!zmq_connect (p, text (r, ZMQ_LAST_ENDPOINT).c_str ()));
    send_frame (p, "unreachable");
    char b;
    FAILS (zmq_recv (r, &b, 1, 0), EAGAIN);
    CHECK (!zmq_close (p));
    CHECK (!zmq_close (r));
    CHECK (!zmq_ctx_term (c));
}
static void pending_shutdown ()
{
    void *c = context (), *p = sock (c, ZMQ_PUSH, 13),
         *s = sock (c, ZMQ_PULL, 14);
    CHECK (!zmq_setsockopt (p, ZMQ_IROH_CONNECT_ADDR, "127.0.0.1:1", 12));
    set (p, ZMQ_SNDHWM, 1);
    CHECK (
      !zmq_connect (p, ("iroh://" + text (s, ZMQ_IROH_PUBLICKEY)).c_str ()));
    send_frame (p, "a");
    FAILS (zmq_send (p, "b", 1, ZMQ_DONTWAIT), EAGAIN);
    CHECK (!zmq_close (p));
    CHECK (!zmq_close (s));
    CHECK (!zmq_ctx_term (c));
}

// Closing the sender must drain both libzmq's pipe and the QUIC bridge.
// The receiver stays alive in both the network and same-key cases.
static void close_after_send (int linger,
                              int count,
                              size_t bytes,
                              int delay,
                              bool multipart,
                              bool warm = true,
                              bool self = false)
{
    void *a = context (), *b = self ? a : context ();
    void *sink = sock (a, ZMQ_PULL, 71);
    void *source = sock (b, ZMQ_PUSH, self ? 71 : 72);
    set (sink, ZMQ_RCVTIMEO, 6000);
    set (sink, ZMQ_RCVBUF, 65536);
    if (delay) {
        // Exercise reverse traffic during close without imposing a 25 ms
        // liveness deadline on the intentionally stalled reader.
        set (sink, ZMQ_HEARTBEAT_IVL, 25);
        set (sink, ZMQ_HEARTBEAT_TIMEOUT, 5000);
    }
    if (!warm && count > 1) {
        // An entire cold queue fits in a batch, but only a fraction of
        // that batch fits in the local socket before a partial write.
        set (source, ZMQ_SNDBUF, 8192);
        set (source, ZMQ_OUT_BATCH_SIZE, 1024 * 1024);
    }
    CHECK (!zmq_bind (sink, "iroh://*/flush"));
    hint (source, sink);
    CHECK (!zmq_connect (source, text (sink, ZMQ_LAST_ENDPOINT).c_str ()));
    if (warm) {
        send_frame (source, "warmup");
        CHECK (recv_frame (sink) == "warmup");
    }
    // Linger is a close-time policy and may change after connect.
    set (source, ZMQ_LINGER, linger);
    std::thread receiver ([=] {
        std::this_thread::sleep_for (std::chrono::milliseconds (delay));
        for (int i = 0; i < count; ++i) {
            CHECK (recv_frame (sink)
                   == std::string (bytes, static_cast<char> (i + 1)));
            CHECK (get (sink, ZMQ_RCVMORE) == (multipart && i + 1 < count));
        }
    });
    for (int i = 0; i < count; ++i)
        send_frame (source, std::string (bytes, static_cast<char> (i + 1)),
                    multipart && i + 1 < count ? ZMQ_SNDMORE : 0);
    CHECK (!zmq_close (source));
    if (!self)
        CHECK (!zmq_ctx_term (b));
    receiver.join ();
    CHECK (!zmq_close (sink));
    CHECK (!zmq_ctx_term (a));
}

#define RUN(test)                                                              \
    do {                                                                       \
        std::fprintf (stderr, "%s\n", #test);                                  \
        test;                                                                  \
    } while (false)
static void bounded_close (int linger)
{
    void *a = context (), *b = context ();
    void *sink = sock (a, ZMQ_PULL, 73), *source = sock (b, ZMQ_PUSH, 74);
    set (sink, ZMQ_RCVHWM, 1);
    set (sink, ZMQ_RCVBUF, 8192);
    CHECK (!zmq_bind (sink, "iroh://*/bounded"));
    hint (source, sink);
    CHECK (!zmq_connect (source, text (sink, ZMQ_LAST_ENDPOINT).c_str ()));
    send_frame (source, "warm");
    CHECK (recv_frame (sink) == "warm");
    set (source, ZMQ_LINGER, linger);
    for (int i = 0; i < 32; i++)
        send_frame (source, std::string (256 * 1024, 'b'));
    auto start = std::chrono::steady_clock::now ();
    CHECK (!zmq_close (source));
    CHECK (!zmq_ctx_term (b));
    CHECK (std::chrono::steady_clock::now () - start
           < std::chrono::seconds (2));
    CHECK (!zmq_close (sink));
    CHECK (!zmq_ctx_term (a));
}
static void legacy_greetings (char *program)
{
    void *c = context (), *s = sock (c, ZMQ_PAIR, 83),
         *m = sock (c, ZMQ_PAIR, 0);
    CHECK (!zmq_socket_monitor (s, "inproc://legacy",
                                ZMQ_EVENT_HANDSHAKE_FAILED_PROTOCOL
                                  | ZMQ_EVENT_DISCONNECTED));
    CHECK (!zmq_connect (m, "inproc://legacy"));
    CHECK (!zmq_bind (s, "iroh://*/legacy"));
    char hex[65];
    const std::string key = binary (s);
    for (size_t i = 0; i < 32; ++i)
        std::snprintf (hex + 2 * i, 3, "%02x",
                       static_cast<unsigned char> (key[i]));
    char port[8];
    std::snprintf (port, sizeof port, "%d", get (s, ZMQ_IROH_BOUND_PORT));
#ifdef _WIN32
    const std::string quoted = std::string ("\"") + program + "\"";
    const intptr_t pid = _spawnl (_P_NOWAIT, program, quoted.c_str (), hex, port,
                                  static_cast<const char *> (NULL));
    CHECK (pid != -1);
#else
    char *args[] = {program, hex, port, NULL};
#if defined(__ANDROID__) && __ANDROID_API__ < 28
    const pid_t pid = fork ();
    CHECK (pid >= 0);
    if (!pid) {
        execve (program, args, environ);
        _exit (127);
    }
#else
    pid_t pid;
    CHECK (posix_spawn (&pid, program, NULL, NULL, args, environ) == 0);
#endif
#endif
    for (int i = 0; i < 2; ++i) {
        CHECK (event (m, ZMQ_EVENT_HANDSHAKE_FAILED_PROTOCOL)
               == ZMQ_PROTOCOL_ERROR_ZMTP_UNSPECIFIED);
        event (m, ZMQ_EVENT_DISCONNECTED);
    }
    int status;
#ifdef _WIN32
    CHECK (_cwait (&status, pid, _WAIT_CHILD) == pid && status == 0);
#else
    CHECK (waitpid (pid, &status, 0) == pid && WIFEXITED (status)
           && WEXITSTATUS (status) == 0);
#endif
    CHECK (!zmq_close (m));
    CHECK (!zmq_close (s));
    CHECK (!zmq_ctx_term (c));
}
int main (int argc, char **argv)
{
    if (argc == 2) {
        legacy_greetings (argv[1]);
        return 0;
    }
    RUN (close_after_send (-1, 1, 512 * 1024, 0, false));
    RUN (close_after_send (5000, 100, 8192, 300, false));
    RUN (close_after_send (10000, 2, 1024 * 1024, 2500, true));
    RUN (close_after_send (-1, 1, 512 * 1024, 0, false, false));
    RUN (close_after_send (5000, 100, 8192, 300, false, false));
    RUN (close_after_send (5000, 100, 8192, 300, false, false, true));
    RUN (bounded_close (0));
    RUN (bounded_close (150));
    RUN (options_and_uris ());
    RUN (roundtrip (false));
    RUN (roundtrip (true));
    RUN (zap (200));
    RUN (zap (300));
    RUN (zap (400));
    RUN (zap (400, 30000));
    RUN (zap (500));
    RUN (enforce ());
    RUN (probe_router (false));
    RUN (probe_router (true));
    RUN (same_context_unreachable ());
    RUN (routing (0));
    RUN (routing (1));
    RUN (routing (2));
    RUN (duplicate_route (false));
    RUN (duplicate_route (true));
    RUN (duplicate_route (false, true));
    RUN (duplicate_route (true, true));
    RUN (retry ());
    RUN (patterns (ZMQ_PAIR, ZMQ_PAIR));
    RUN (patterns (ZMQ_PUSH, ZMQ_PULL));
    RUN (patterns (ZMQ_PUB, ZMQ_SUB));
    RUN (patterns (ZMQ_XPUB, ZMQ_XSUB));
    RUN (pending_shutdown ());
}
