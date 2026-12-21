/* SPDX-License-Identifier: MPL-2.0 */
#ifndef ZMQ_IROH_OPTIONS_HPP
#define ZMQ_IROH_OPTIONS_HPP
#include "fd.hpp"
#include <array>
#include <memory>
#include <mutex>
#include <string>
namespace zmq
{
struct options_t;
struct iroh_context_t
{
    std::mutex mutex;
    void *registry = NULL;
    ~iroh_context_t ();
};
struct iroh_port_t
{
    void *handle = NULL;
    fd_t fd = retired_fd;
    void stop ();
    ~iroh_port_t ();
};
typedef std::array<unsigned char, 32> iroh_key_t;
struct iroh_options_t
{
    iroh_key_t secret{}, id{}, peer{};
    int discovery = 7, mode = 1, random = 0, handover = 0;
    std::string url, addr, relay, peer_z85, service;
    bool inbound = false;
    std::shared_ptr<iroh_port_t> port;
    std::shared_ptr<void> stream;
    ~iroh_options_t ();
    static bool handles (int option);
    int set (int option, const void *value, size_t size, bool context);
    int get (int option, void *value, size_t *size, bool context) const;
    int parse (const std::string &path,
               bool bind,
               bool removing,
               std::string &canonical);
    int open (iroh_context_t &ctx, options_t &snapshot);
    std::string local () const;
    std::string remote () const;
    void accepted (const iroh_key_t &key);
};
}
#endif
