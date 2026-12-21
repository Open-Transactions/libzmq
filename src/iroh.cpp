/* SPDX-License-Identifier: MPL-2.0 */
#include "precompiled.hpp"
#include "iroh.hpp"
#include "tcp.hpp"
#include "ip.hpp"
#include "socket_base.hpp"
#include "session_base.hpp"
#include "zmtp_engine.hpp"

extern "C" {
int zmi_dial (void *);
int zmi_take (void *, unsigned char *, void **, zmq_fd_t *);
void zmi_release (void *);
}

namespace zmq
{
static void tune_bridge (fd_t fd, const options_t &o)
{
    set_nosigpipe (fd);
    if (o.sndbuf > 0)
        set_tcp_send_buffer (fd, o.sndbuf);
    if (o.rcvbuf > 0)
        set_tcp_receive_buffer (fd, o.rcvbuf);
}

void iroh_connecter_t::start_connecting ()
{
    const iroh_port_t &port = *options.iroh.port;
    _socket->event_connect_delayed (
      make_unconnected_connect_endpoint_pair (_endpoint), EINPROGRESS);
    int rc = zmi_dial (port.handle);
    if (rc < 0) {
        failed (-rc);
        return;
    }
    _handle = add_fd (port.fd);
    set_pollin (_handle);
}
void iroh_connecter_t::failed (int error)
{
    if (options.reconnect_ivl < 0
        || (error == ECONNREFUSED
            && (options.reconnect_stop & ZMQ_RECONNECT_STOP_CONN_REFUSED))
        || (error == EPROTO
            && (options.reconnect_stop
                & ZMQ_RECONNECT_STOP_HANDSHAKE_FAILED))) {
        send_conn_failed (_session);
        terminate ();
    } else
        add_reconnect_timer ();
}
void iroh_connecter_t::in_event ()
{
    iroh_key_t peer;
    void *control = NULL;
    fd_t fd = retired_fd;
    const int rc = zmi_take (options.iroh.port->handle, peer.data (), &control, &fd);
    if (rc == -EAGAIN || rc == -EINTR)
        return;
    rm_handle ();
    if (rc < 0) {
        failed (-rc);
        return;
    }
    zmq_assert (peer == options.iroh.peer);
    tune_bridge (fd, options);
    options.iroh.stream.reset (control, zmi_release);
    create_engine (fd, options.iroh.local ());
}
iroh_listener_t::iroh_listener_t (io_thread_t *io,
                                  socket_base_t *socket,
                                  const options_t &o) :
    stream_listener_base_t (io, socket, o)
{
    _s = options.iroh.port->fd;
    _endpoint = options.iroh.local ();
    _socket->event_listening (make_unconnected_bind_endpoint_pair (_endpoint),
                              _s);
}
int iroh_listener_t::close ()
{
    options.iroh.port->stop ();
    _socket->event_closed (make_unconnected_bind_endpoint_pair (_endpoint), _s);
    _s = retired_fd;
    return 0;
}
void iroh_listener_t::in_event ()
{
    iroh_key_t peer;
    void *control = NULL;
    fd_t fd = retired_fd;
    const int rc = zmi_take (options.iroh.port->handle, peer.data (), &control, &fd);
    if (rc < 0) {
        if (rc != -EAGAIN && rc != -EINTR)
            _socket->event_accept_failed (
              make_unconnected_bind_endpoint_pair (_endpoint), -rc);
        return;
    }
    tune_bridge (fd, options);
    options_t snapshot (options);
    snapshot.iroh.stream.reset (control, zmi_release);
    snapshot.iroh.accepted (peer);
    endpoint_uri_pair_t pair (_endpoint, snapshot.iroh.remote (),
                              endpoint_type_bind);
    i_engine *engine = new (std::nothrow) zmtp_engine_t (fd, snapshot, pair);
    alloc_assert (engine);
    session_base_t *session = session_base_t::create (
      choose_io_thread (options.affinity), false, _socket, snapshot, NULL);
    errno_assert (session);
    session->inc_seqnum ();
    // The socket owns established sessions so unbind only retires the listener.
    _socket->launch_iroh_session (session);
    send_attach (session, engine, false);
    _socket->event_accepted (pair, fd);
}
}
