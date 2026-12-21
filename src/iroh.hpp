/* SPDX-License-Identifier: MPL-2.0 */
#ifndef ZMQ_IROH_HPP
#define ZMQ_IROH_HPP
#include "stream_connecter_base.hpp"
#include "stream_listener_base.hpp"
namespace zmq
{
class iroh_connecter_t final : public stream_connecter_base_t
{
  public:
    using stream_connecter_base_t::stream_connecter_base_t;

  private:
    void start_connecting () override;
    void in_event () override;
    void failed (int error);
};
class iroh_listener_t final : public stream_listener_base_t
{
  public:
    iroh_listener_t (io_thread_t *, socket_base_t *, const options_t &);

  private:
    std::string get_socket_name (fd_t, socket_end_t) const override
    {
        return _endpoint;
    }
    void in_event () override;
    int close () override;
};
}
#endif
