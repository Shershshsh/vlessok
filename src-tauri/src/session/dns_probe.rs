use std::net::{SocketAddr, UdpSocket};
use std::time::Duration;

pub(super) struct DnsProbe {
    domain: String,
    address: SocketAddr,
    packet: Vec<u8>,
    id: u16,
}

impl DnsProbe {
    pub(super) fn new(address: SocketAddr, id: u16) -> Result<Self, String> {
        let domain =
            std::env::var("VLESSOK_DNS_PROBE_NAME").unwrap_or_else(|_| "example.com".into());
        Self::for_name(address, id, &domain)
    }

    fn for_name(address: SocketAddr, id: u16, domain: &str) -> Result<Self, String> {
        let name = domain.trim_end_matches('.');
        if name.len() > 253 {
            return Err("Проверка DNS: слишком длинное имя".into());
        }
        let mut packet = vec![0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            if label.is_empty()
                || label.len() > 63
                || !label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-')
            {
                return Err("Проверка DNS: некорректное имя".into());
            }
            packet.push(label.len() as u8);
            packet.extend(label.bytes());
        }
        packet.extend([0, 0, 1, 0, 1]); // root, A, IN
        Ok(Self {
            domain: name.to_owned(),
            address,
            packet,
            id,
        })
    }

    pub(super) fn domain(&self) -> &str {
        &self.domain
    }

    pub(super) fn check(&mut self) -> (u16, bool) {
        self.id = self.id.wrapping_add(1);
        let id = self.id.to_be_bytes();
        self.packet[..2].copy_from_slice(&id);
        let exchange = || -> std::io::Result<bool> {
            let socket = UdpSocket::bind("127.0.0.1:0")?;
            socket.set_read_timeout(Some(Duration::from_secs(3)))?;
            socket.connect(self.address)?;
            socket.send(&self.packet)?;
            let mut answer = [0; 4096];
            let len = socket.recv(&mut answer)?;
            Ok(has_address(&self.packet, &answer[..len]).unwrap_or(false))
        };
        (self.id, exchange().unwrap_or(false))
    }
}

// Сохраняем длины меток, чтобы точка внутри метки не меняла смысл имени.
fn read_name(packet: &[u8], cursor: &mut usize) -> Option<Vec<u8>> {
    let mut pos = *cursor;
    let mut limit = packet.len();
    let mut name = Vec::new();
    loop {
        let size = *packet.get(pos)? as usize;
        if size & 0xc0 == 0xc0 {
            let target = ((size & 0x3f) << 8) | *packet.get(pos + 1)? as usize;
            // Указатели могут ссылаться только на уже прочитанные части сообщения.
            if target < 12 || target >= pos || pos + 2 > limit {
                return None;
            }
            if limit == packet.len() {
                *cursor = pos + 2;
            }
            limit = pos;
            pos = target;
            continue;
        }
        let end = pos + 1 + size;
        if size > 63 || end > limit || name.len() + 1 + size > 255 {
            return None;
        }
        name.extend_from_slice(&packet[pos..end]);
        pos = end;
        if size == 0 {
            if limit == packet.len() {
                *cursor = pos;
            }
            name.make_ascii_lowercase();
            return Some(name);
        }
    }
}

// Проверяем только вопрос и секцию ответов. Записи из Additional не подтверждают запрос.
fn has_address(query: &[u8], packet: &[u8]) -> Option<bool> {
    let header = packet.get(..12)?;
    if header[..2] != query[..2]
        || header[2] & 0xfa != 0x80
        || header[3] & 0x0f != 0
        || header[4..6] != [0, 1]
        || !packet
            .get(12..query.len())?
            .eq_ignore_ascii_case(&query[12..])
    {
        return None;
    }
    let count = u16::from_be_bytes([header[6], header[7]]);
    let mut cursor = query.len();
    let mut addresses = Vec::new();
    let mut aliases = std::collections::HashMap::new();
    for _ in 0..count {
        let owner = read_name(packet, &mut cursor)?;
        let fields = packet.get(cursor..cursor + 10)?;
        cursor += 10;
        let size = u16::from_be_bytes([fields[8], fields[9]]) as usize;
        let end = cursor + size;
        packet.get(cursor..end)?;
        match &fields[..4] {
            [0, 1, 0, 1] if size == 4 => addresses.push(owner),
            [0, 5, 0, 1] => {
                let target = read_name(packet, &mut cursor)?;
                if cursor != end {
                    return None;
                }
                aliases.insert(owner, target);
            }
            _ => {}
        }
        cursor = end;
    }
    let mut name = query[12..query.len() - 4].to_ascii_lowercase();
    while let Some(next) = aliases.remove(&name) {
        name = next;
    }
    Some(addresses.contains(&name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_probe_rejects_an_answer_count_without_a_record() {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut probe =
            DnsProbe::for_name(socket.local_addr().unwrap(), 10, "example.test").unwrap();
        let server = std::thread::spawn(move || {
            let mut buf = [0; 512];
            let (len, peer) = socket.recv_from(&mut buf).unwrap();
            buf[2] = 0x81;
            buf[7] = 1;
            socket.send_to(&buf[..len + 1], peer).unwrap();
        });
        let result = probe.check();
        server.join().unwrap();
        assert_eq!(result, (11, false));
    }

    #[test]
    fn checks_question_owner_record_length_and_compression() {
        let probe = DnsProbe::for_name("127.0.0.1:53".parse().unwrap(), 0, "Example.test").unwrap();
        let query = &probe.packet;
        let mut reply = query.clone();
        reply[2] = 0x81;
        reply[7] = 1;
        reply.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 10, 0, 4, 192, 0, 2, 1]);
        let valid = |packet: &[u8]| has_address(query, packet) == Some(true);
        assert!(valid(&reply));
        for len in 0..reply.len() {
            assert!(!valid(&reply[..len]));
        }
        for (index, value) in [
            (0, 1),
            (2, 0x83),
            (3, 3),
            (7, 2),
            (13, b'x'),
            (query.len() + 1, 20),
            (query.len() + 1, query.len() as u8),
            (query.len() + 3, 28),
            (query.len() + 11, 3),
        ] {
            let mut bad = reply.clone();
            bad[index] = value;
            assert!(!valid(&bad), "field {index}");
        }

        // Example.test -> alias.test -> IPv4
        reply.truncate(query.len());
        reply.extend([0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 10, 0, 8, 5]);
        reply.extend(b"alias");
        reply.extend([0xc0, 20]);
        assert!(!valid(&reply));
        reply[7] = 2;
        reply.extend([
            0xc0,
            (query.len() + 12) as u8,
            0,
            1,
            0,
            1,
            0,
            0,
            0,
            10,
            0,
            4,
            192,
            0,
            2,
            1,
        ]);
        assert!(valid(&reply));
    }
}
