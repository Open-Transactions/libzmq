/* SPDX-License-Identifier: MPL-2.0 */
// Two-process smoke test. Uses fresh identities and UDP hints or mDNS.
// The responder accepts any peer. Use this only on a test network.
#ifdef _WIN32
#define _CRT_RAND_S
#endif
#include <zmq.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>

static void check (int rc, const char *what)
{
    if (rc < 0) {
        std::fprintf (stderr, "%s failed (%s)\n", what,
                      zmq_strerror (zmq_errno ()));
        std::exit (1);
    }
}

static void set (void *socket, int option, int value)
{
    check (zmq_setsockopt (socket, option, &value, sizeof value), "setsockopt");
}

int main (int argc, char **argv)
{
    const bool mdns = argc >= 2 && std::strcmp (argv[1], "--mdns") == 0;
    if (argc != (mdns ? 2 : 1) && argc != 3) {
        std::fprintf (stderr,
                      "Usage: %s [iroh-uri ip:port] or --mdns [iroh-uri]\n",
                      argv[0]);
        return 2;
    }
    const bool server = argc != 3;
    unsigned char seed[32];
#ifdef _WIN32
    for (size_t i = 0; i < sizeof seed; i += sizeof (unsigned int)) {
        unsigned int value;
        if (rand_s (&value))
            return 1;
        std::memcpy (seed + i, &value, sizeof value);
    }
#else
    FILE *random = std::fopen ("/dev/urandom", "rb");
    if (!random || std::fread (seed, sizeof seed, 1, random) != 1) {
        std::perror ("reading /dev/urandom");
        return 1;
    }
    std::fclose (random);
#endif
    void *ctx = zmq_ctx_new ();
    void *s = zmq_socket (ctx, server ? ZMQ_REP : ZMQ_REQ);
    set (s, ZMQ_LINGER, 1000);
    set (s, ZMQ_RCVTIMEO, server ? 120000 : 10000);
    set (s, ZMQ_SNDTIMEO, 10000);
    set (s, ZMQ_IROH_DISCOVERY,
         mdns ? ZMQ_IROH_DISCOVERY_MDNS : ZMQ_IROH_DISCOVERY_NONE);
    set (s, ZMQ_IROH_RELAY_MODE, ZMQ_IROH_RELAY_DISABLED);
    check (zmq_setsockopt (s, ZMQ_IROH_SECRETKEY, seed, sizeof seed),
           "identity");
    if (server) {
        check (zmq_bind (s, "iroh://*/ping"), "bind");
        char endpoint[128];
        size_t size = sizeof endpoint;
        check (zmq_getsockopt (s, ZMQ_LAST_ENDPOINT, endpoint, &size),
               "endpoint");
        if (mdns)
            std::printf ("%s --mdns '%s'\n", argv[0], endpoint);
        else {
            int port;
            size = sizeof port;
            check (zmq_getsockopt (s, ZMQ_IROH_BOUND_PORT, &port, &size),
                   "UDP port");
            std::printf ("%s '%s' 127.0.0.1:%d\n", argv[0], endpoint, port);
        }
        std::fflush (stdout);
    } else {
        if (!mdns)
            check (zmq_setsockopt (s, ZMQ_IROH_CONNECT_ADDR, argv[2],
                                   std::strlen (argv[2]) + 1),
                   "hint");
        check (zmq_connect (s, argv[mdns ? 2 : 1]), "connect");
        check (zmq_send (s, "ping", 4, 0), "send ping");
    }
    zmq_msg_t msg;
    check (zmq_msg_init (&msg), "init");
    check (zmq_msg_recv (&msg, s, 0), "receive");
    const char *expected = server ? "ping" : "pong";
    const char *peer = zmq_msg_gets (&msg, "Peer-Address");
    if (!peer || zmq_msg_size (&msg) != 4
        || std::memcmp (zmq_msg_data (&msg), expected, 4)) {
        std::fprintf (stderr, "Unexpected message or missing peer identity\n");
        return 1;
    }
    std::printf ("Received %s from %s\n", expected, peer);
    check (zmq_msg_close (&msg), "close message");
    if (server) {
        check (zmq_send (s, "pong", 4, 0), "send pong");
        // Keep the responder alive while the client receives the reply.
        set (s, ZMQ_RCVTIMEO, 2000);
        char ack;
        zmq_recv (s, &ack, 1, 0);
    } else
        check (zmq_send (s, "!", 1, 0), "acknowledge");
    check (zmq_close (s), "close socket");
    check (zmq_ctx_term (ctx), "terminate");
    return 0;
}
