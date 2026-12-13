use std::io;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use tokio::sync::Semaphore;

const LIMIT: usize = 4;
static DNS_SLOTS: Semaphore = Semaphore::const_new(LIMIT);

pub(crate) async fn lookup_host(
    host: &str,
    port: u16,
) -> io::Result<impl Iterator<Item = SocketAddr>> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)].into_iter());
    }
    let host = host.to_owned();
    run(move || (host.as_str(), port).to_socket_addrs()).await?
}

pub(crate) async fn run<T: Send + 'static>(
    lookup: impl FnOnce() -> T + Send + 'static,
) -> io::Result<T> {
    run_with(&DNS_SLOTS, lookup).await
}

async fn run_with<T: Send + 'static>(
    slots: &'static Semaphore,
    lookup: impl FnOnce() -> T + Send + 'static,
) -> io::Result<T> {
    // Таймаут отменяет ожидание, но не getaddrinfo. Слот принадлежит
    // блокирующей операции с момента постановки до её фактического выхода.
    let slot = slots.acquire().await.map_err(io::Error::other)?;
    tokio::task::spawn_blocking(move || {
        let _slot = slot;
        lookup()
    })
    .await
    .map_err(io::Error::other)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Condvar, Mutex};
    use std::time::Duration;

    #[tokio::test]
    async fn timed_out_blocking_dns_keeps_its_slot_until_return() {
        static SLOTS: Semaphore = Semaphore::const_new(LIMIT);
        let state = Arc::new((Mutex::new((0, false)), Condvar::new()));
        for _ in 0..LIMIT * 3 {
            let shared = state.clone();
            let request = run_with(&SLOTS, move || {
                let (lock, wake) = &*shared;
                let mut s = lock.lock().unwrap();
                s.0 += 1;
                while !s.1 {
                    s = wake.wait(s).unwrap();
                }
            });
            let _ = tokio::time::timeout(Duration::from_millis(12), request).await;
        }
        let (lock, wake) = &*state;
        let count = {
            let mut s = lock.lock().unwrap();
            s.1 = true;
            wake.notify_all();
            s.0
        };
        assert_eq!(count, LIMIT);
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), run_with(&SLOTS, || 42))
                .await
                .unwrap()
                .unwrap(),
            42
        );
    }
}
