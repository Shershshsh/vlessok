use crate::core_process::{resolve_binary, CoreProcess, Signals};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

pub fn spawn(config: &str, session_id: u64, signals: Signals) -> Result<CoreProcess, String> {
    let binary = resolve_binary("xray.exe")?;
    CoreProcess::spawn(
        "Xray",
        &binary,
        &["run", "-c"],
        config,
        session_id,
        move |line| {
            let mut state = signals.lock().unwrap();
            if line.contains("Failed to start") || line.contains("FATAL") {
                state.fatal = Some(line.chars().take(500).collect());
            } else if line.contains("[Warning] core: Xray") && line.ends_with(" started") {
                state.ready = true;
            }
        },
    )
}

pub fn socks_ready(address: SocketAddr) -> bool {
    let timeout = Duration::from_millis(150);
    let handshake = || -> std::io::Result<[u8; 2]> {
        let mut socket = TcpStream::connect_timeout(&address, timeout)?;
        socket.set_read_timeout(Some(timeout))?;
        socket.set_write_timeout(Some(timeout))?;
        socket.write_all(&[5, 1, 0])?;
        let mut reply = [0; 2];
        socket.read_exact(&mut reply)?;
        Ok(reply)
    };
    matches!(handshake(), Ok([5, 0]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn occupied_port_does_not_count_as_socks_readiness() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let other_service = std::thread::spawn(move || {
            let (mut client, _) = listener.accept().unwrap();
            let mut request = [0; 3];
            client.read_exact(&mut request).unwrap();
            client.write_all(b"NO").unwrap();
        });
        assert!(!socks_ready(address));
        other_service.join().unwrap();
    }
}
