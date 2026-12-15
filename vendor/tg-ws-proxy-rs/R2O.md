Source
======

tg-ws-proxy-rs v2.8.2, commit 02a82961a4588882f8604f50df781e5918997c32.
https://github.com/valnesfjord/tg-ws-proxy-rs/tree/v2.8.2

The library is embedded by r2o-telegram. R2O supplies its REDIRECT policy and
verified Telegram DC map through the router integration API. The upstream MIT
license is retained in LICENSE.

## Integration boundaries

The [R2O manifest](../../crates/r2o-telegram/Cargo.toml) selects this directory
as a path dependency. The upstream README describes the standalone application.
For the installed service, see the [R2O Telegram guide](../../README.md#telegram)
and the [Worker guide](../../docs/telegram-cloudflare/README.md).

| Question | Authoritative source |
| --- | --- |
| Which traffic reaches the listener? | [Router firewall](../../router/r2o-tg-firewall.sh) and the [transparent listener](../../crates/r2o-telegram/src/transparent_proxy.rs) |
| Which DC, media flag and port are eligible? | [Destination handling](../../crates/r2o-telegram/src/transparent_proxy.rs) and [routing policy](../../crates/r2o-telegram/src/routing.rs) |
| Which upstreams does R2O offer to the library? | [R2O adapter](../../crates/r2o-telegram/src/upstream.rs) |
| How does the library expose a routed connection? | [Router API](src/router.rs) |

The adapter constructs the proxy settings and sets `tcp_fallback_timeout` to
zero. A transport type in the library alone does not establish that the R2O
service selects it. Check the service's configured Worker and CF Proxy, the
destination lookup and the route recorded for that session. A successful
probe of a DC does not verify playback or delivery in the client.
