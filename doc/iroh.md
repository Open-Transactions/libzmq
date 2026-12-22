# Using the draft Iroh transport

This branch adds `iroh://` to native libzmq. The application calls the usual
ZeroMQ C API. Iroh handles authenticated QUIC connections, discovery, NAT
traversal and relay fallback. Each network session carries ZMTP 3.1 with the
NULL mechanism over one bidirectional QUIC stream. The existing libzmq engine
handles socket patterns, multipart messages, heartbeats, monitors and ZAP.

The API and option numbers are provisional. Build the application against the
headers and library from the same revision. Check `zmq_has("iroh")` at runtime.

## Build and test

The opt-in CMake build requires a native Linux, macOS or Windows toolchain,
C++11 or newer, CMake, Cargo and current stable Rust. The first build downloads
dependencies pinned by `src/iroh/Cargo.lock`. The private Rust adapter links into libzmq.
There is no separate Iroh daemon or iroh-c-ffi installation.

```sh
git clone --branch iroh https://github.com/Open-Transactions/libzmq.git libzmq-iroh
cd libzmq-iroh
cmake -S . -B build-iroh -DCMAKE_BUILD_TYPE=Release \
  -DENABLE_DRAFTS=ON -DENABLE_IROH=ON -DBUILD_TESTS=ON \
  -DWITH_DOCS=OFF -DWITH_PERF_TOOL=OFF \
  -DCMAKE_INSTALL_PREFIX="$PWD/prefix-iroh"
cmake --build build-iroh --parallel 4
cmake --build build-iroh --target iroh_ping
ctest --test-dir build-iroh -R '^test_iroh' --output-on-failure
cmake --install build-iroh
```

### Windows with MSVC

Use a native x64 or ARM64 Developer PowerShell with the corresponding MSVC
C++ tools, Windows SDK, Ninja and stable Rust MSVC toolchain. Check `rustc -vV`
for the matching host architecture. Keep the build directory short. From the
root of the fork's `iroh` branch, run

```powershell
cmake -S . -B build-iroh -G Ninja -DCMAKE_BUILD_TYPE=Release -DENABLE_DRAFTS=ON -DENABLE_IROH=ON -DBUILD_TESTS=ON -DWITH_DOCS=OFF -DWITH_PERF_TOOL=OFF -DENABLE_CPACK=OFF
cmake --build build-iroh --target test_iroh libzmq-static iroh_ping --parallel 4
ctest --test-dir build-iroh -R '^test_iroh' --output-on-failure
cmake --build build-iroh --parallel 4
cmake --install build-iroh --prefix "$PWD/prefix-iroh"
```

Start the demo with `& .\build-iroh\bin\iroh_ping.exe` in PowerShell.
Use the single-quoted URI it prints. For a path containing spaces, use the
PowerShell call operator `&` and quote the executable path separately.

### Android NDK

Use a matching Rust target and NDK toolchain. For example, on a Linux host
with `ANDROID_NDK_HOME` set, build the ARM64 library with

```sh
rustup target add aarch64-linux-android
cmake -G Ninja -S . -B build-android -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_TOOLCHAIN_FILE="$ANDROID_NDK_HOME/build/cmake/android.toolchain.cmake" \
  -DANDROID_ABI=arm64-v8a -DANDROID_PLATFORM=android-26 \
  -DENABLE_DRAFTS=ON -DENABLE_IROH=ON -DENABLE_CPACK=OFF \
  -DBUILD_SHARED=OFF -DBUILD_STATIC=ON -DBUILD_TESTS=ON
cmake --build build-android --target test_iroh
```

For an x86-64 emulator, select `x86_64-linux-android` and `x86_64` in
a separate build directory. Declare `android.permission.INTERNET` and
`android.permission.ACCESS_NETWORK_STATE`. From application startup, before
the first Iroh bind or connect, call
`zmq_iroh_init_android(env, application)` in JNI with the current thread's
`JNIEnv *` and the `android.app.Application` object. Pass the actual application,
never an Activity or the reserved argument to JNI_OnLoad. The adapter retains
one process-lifetime global reference for DNS and network interface discovery.
Repeated or late calls fail with EBUSY. There must be exactly one owner of NDK initialization. If a Rust glue
library already initializes the same ndk-context, skip this function.
Calling two initializers can overwrite the process-wide reference. With
panic-abort builds, missing or duplicate initialization can terminate the
process. Use an exception-free JNI environment on the calling thread. Native shell tests without a JVM
can log caught missing-context panics and use fallback DNS. Keep Rust panic
unwinding enabled for those tests.
An emulator shell test does not exercise application permissions, device
power management or network transitions in the background.

### Linking a consumer

On Windows the Rust static library uses a release CRT even under the
Cargo dev profile. Keep allocation and deallocation on the same side of
the adapter boundary.

For multi-config generators use CMake 3.20 or later. Pass `--config Debug`
or `--config Release` to both build and install, and use the same configuration
with `ctest -C`. The Debug configuration uses Cargo's dev profile. The other
configurations use release. See `src/iroh/NOTICE` for the ISC attribution
for the DHT adapter.

On macOS, set `-DCMAKE_OSX_DEPLOYMENT_TARGET` to the deployment version of
your application so that Cargo and CMake agree. macOS may ask whether to allow
incoming connections when running network tests.

For a downstream CMake project, set `ZeroMQ_DIR` to the installed
`prefix-iroh/lib/cmake/ZeroMQ` directory on Unix or `prefix-iroh/CMake` on MSVC.
Use `find_package(ZeroMQ CONFIG REQUIRED)`
and link the target `libzmq` or `libzmq-static`. Keep the matching companion
archive (`zmq_iroh.lib` on MSVC, `libzmq_iroh.a` on Unix) with the static library.
If compiling directly, define
`ZMQ_BUILD_DRAFT_API` before including `zmq.h`. Iroh is disabled by default.
The regular build needs no Rust toolchain.

## Try two processes

On an isolated test network, run this responder in one terminal.

```sh
./build-iroh/bin/iroh_ping
```

Copy the command it prints into a second terminal in the same directory.
Keep the single quotes around the URI. The Z85 alphabet includes shell
metacharacters. The client should print `Received pong from` and the server's
public key. To use a second host, replace `127.0.0.1` with the responder's
reachable IP address and allow UDP on the printed port.

To test LAN discovery instead, start `./build-iroh/bin/iroh_ping --mdns` and
run the command it prints. This mode needs multicast and uses no address hint.

The demo generates a fresh identity per process, disables public discovery and relays,
and accepts any authenticated peer. It exits after one exchange.
See [the source](../tools/iroh_ping.cpp) for the complete example.

## Application checklist

1. Generate and securely store a distinct Ed25519 seed for each node. Set
   `ZMQ_IROH_SECRETKEY` on each socket before bind or connect. Supply 32 binary
   bytes or 40 Z85 characters with an optional trailing NUL. The all-zero
   seed means unset. Keep the seed private. A CURVE key is not an Iroh identity.
2. Bind `iroh://*/orders` and read `ZMQ_LAST_ENDPOINT`. Share that canonical
   URI with the dialer over a trusted channel. It contains a 40-character
   public key and the case-sensitive service. Empty services become
   `default`. Services accept up to 248 UTF-8 bytes, excluding NUL and
   asterisk. Slashes, percent signs and question marks are literal. Parse
   the key by width, since a slash can occur inside it.
3. Connect to the canonical URI. Connect is asynchronous. Use a monitor to
   observe the handshake and set application timeouts. For an isolated
   network, configure direct hints as in the demo. `ZMQ_IROH_BOUND_PORT` is
   a fork-specific convenience that returns the IPv4 UDP port for the last
   active Iroh bind while it is the socket's last endpoint.
4. Authorize inbound peers before using this in a private service. Bind a ZAP
   handler at `inproc://zeromq.zap.01` and set `ZMQ_ZAP_ENFORCE_DOMAIN=1` to
   fail closed if the handler is absent. The mechanism is `IROH`, the address
   is the peer's Z85 key, and the sole credential is the peer's 32-byte public
   key. The handler runs even with an empty domain. Without a handler or
   enforcement, any authenticated peer can connect. Check the authenticated
   key, never an application-supplied routing ID, for access control.

## Options

Use `zmq_setsockopt` unless otherwise indicated. Context defaults apply to
new sockets. Each bind or connect snapshots its own settings.

| Option | Scope | Meaning |
| --- | --- | --- |
| `ZMQ_IROH_SECRETKEY` | Socket only | Required seed, write only |
| `ZMQ_IROH_PUBLICKEY` | Socket read only | 32 binary bytes or a 41-byte NUL-terminated Z85 string |
| `ZMQ_IROH_DISCOVERY` | Context and socket | OR of DNS/Pkarr (1), mDNS (2), Mainline DHT (4). Default 7. Set 0 to disable discovery |
| `ZMQ_IROH_RELAY_MODE` | Context and socket | Disabled (0), default public relays (1), custom (2) |
| `ZMQ_IROH_RELAY_URL` | Context and socket | Custom home relay HTTP(S) URL. Empty restores default mode |
| `ZMQ_IROH_CONNECT_ADDR` | Socket only | Direct peer hint, IPv4 with port or bracketed IPv6 with port |
| `ZMQ_IROH_CONNECT_RELAY` | Context and socket | Peer relay HTTP(S) URL hint |
| `ZMQ_IROH_RANDOM_ROUTING_ID` | Context and socket | 1 requests an ephemeral routing ID. Default 0 uses the public key. Explicit routing IDs take precedence |
| `ZMQ_IROH_HANDOVER` | Context and socket | 1 allows another live configuration for the same key. Default 0 prevents relay takeover |
| `ZMQ_IROH_TRACING` | Context only | 1 requests process-wide tracing once. Set `IROH_C_LOG` before enabling it |

Use `zmq_ctx_set_ext` for string defaults and `zmq_ctx_set` for integers.
Default discovery and relay settings can contact public infrastructure.
Set **both** discovery and relay mode to zero on each side for direct-only use.

## Transport behavior and boundaries

- A context shares a node between endpoints with the same identity and
  discovery and active relay settings. A service maps to ALPN `zmtp/3/<service>`.
  Duplicate registrations fail with `EADDRINUSE`. Unbind stops new admissions
  and leaves established sessions alive. Only self-dial within one context
  and identity uses a local socket pair through ZMTP and ZAP. Distinct keys
  use QUIC even when they share a context.
- Network connections use a nonblocking socket pair between the libzmq engine
  and asynchronous Rust tasks. Windows uses a short-lived TCP listener
  bound only to 127.0.0.1 to create each local socket pair. The adapter
  checks both ends before exchanging data and drops the listener. The
  network path between peers still uses Iroh QUIC. Local security software
  must permit loopback connections.
- A context creates two Tokio workers on first use. DHT bootstrap runs separately to keep blocking DNS off I/O threads.
  A node admits up to 128 concurrent TLS handshakes with a five-second
  deadline. After ALPN selection, each service has its own 128 pending
  admissions through ZMTP and ZAP. A zero ZMTP handshake
  interval still leaves a 30-second carrier setup limit. Endpoint shutdown
  can take a few seconds while QUIC close frames drain.
- Choose `ZMQ_LINGER` before closing a sender. Zero allows immediate
  discard, positive values limit the drain in milliseconds and the default
  of -1 can block context termination indefinitely. QUIC acknowledgments
  do not prove the application processed a message. Use an application
  acknowledgment for that guarantee.
- `ZMQ_PROBE_ROUTER` sends an empty frame to the peer as on TCP. For a
  local connect notification, set `ZMQ_ROUTER_NOTIFY` to `ZMQ_NOTIFY_CONNECT`.
  A v1 monitor reports the local endpoint on bind and the remote endpoint
  on connect. Use a v2 monitor for both addresses when available.
- `Peer-Address` reports the authenticated peer key. `User-Id` comes from ZAP
  or is empty. PLAIN and CURVE settings remain available for other transports
  on a mixed socket. Raw streams are unsupported because they bypass ZMTP
  authorization.
- The transport supports native CMake builds and 64-bit Android. MinGW,
  Autotools packaging and production WAN behavior need separate validation.
  For the complete regression suite run `ctest --test-dir build-iroh --output-on-failure`.
  For the Rust component run `cargo test --locked --manifest-path src/iroh/Cargo.toml --target-dir build-iroh/iroh`.
