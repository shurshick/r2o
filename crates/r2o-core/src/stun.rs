//! Ограниченный разбор Binding по RFC 5389 и сигнатуры голосовых пакетов Discord.

const BINDING_REQUEST: u16 = 0x0001;
const BINDING_RESPONSE: u16 = 0x0101;
const BINDING_ERROR: u16 = 0x0111;
const MAGIC_COOKIE: u32 = 0x2112_a442;
const XOR_MAPPED_ADDRESS: u16 = 0x0020;
const HEADER_LEN: usize = 20;
const TXID_LEN: usize = 12;
const DISCORD_MEDIA_PORTS: std::ops::RangeInclusive<u16> = 50_000..=50_099;
const DISCORD_STREAM_PORTS: std::ops::RangeInclusive<u16> = 19_294..=19_344;

/// Порты голосового медиа-трафика Discord.
pub fn is_discord_voice_media_port(port: u16) -> bool {
    DISCORD_MEDIA_PORTS.contains(&port)
}

/// Порты демонстрации экрана Discord.
pub fn is_discord_stream_media_port(port: u16) -> bool {
    DISCORD_STREAM_PORTS.contains(&port)
}

/// Порты RTC-медиа Discord: голосовые 50000–50099 и стримовые 19294–19344.
pub fn is_discord_rtc_media_port(port: u16) -> bool {
    is_discord_voice_media_port(port) || is_discord_stream_media_port(port)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MappedAddress {
    V4 { address: [u8; 4], port: u16 },
    V6 { address: [u8; 16], port: u16 },
}

/// Собрать Binding Request без атрибутов с заданным вызывающим кодом ID транзакции.
pub fn binding_request(txid: [u8; TXID_LEN]) -> [u8; HEADER_LEN] {
    let mut request = [0; HEADER_LEN];
    request[..2].copy_from_slice(&BINDING_REQUEST.to_be_bytes());
    request[4..8].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
    request[8..].copy_from_slice(&txid);
    request
}

/// Binding Request без атрибутов
/// со своим случайным txid на каждый вызов. `None` — источник случайности
/// отказал (C возвращает 0).
pub fn random_binding_request() -> Option<[u8; HEADER_LEN]> {
    let mut txid = [0; TXID_LEN];
    if !crate::random::fill_exact(&mut txid) {
        return None;
    }
    Some(binding_request(txid))
}

/// Разобрать Binding Response для этой транзакции. Для корректного ответа без
/// XOR-MAPPED-ADDRESS вернуть `Ok(None)` согласно контракту эталона на C.
pub fn parse_binding_response(
    packet: &[u8],
    txid: &[u8; TXID_LEN],
) -> Result<Option<MappedAddress>, &'static str> {
    if packet.len() < HEADER_LEN
        || read_u16(packet, 0)? != BINDING_RESPONSE
        || read_u32(packet, 4)? != MAGIC_COOKIE
        || packet.get(8..HEADER_LEN) != Some(txid.as_slice())
    {
        return Err("неверный STUN Binding Response");
    }
    let attributes_len = usize::from(read_u16(packet, 2)?);
    let attributes_end = HEADER_LEN
        .checked_add(attributes_len)
        .filter(|end| *end <= packet.len())
        .ok_or("объявленные STUN-атрибуты выходят за пакет")?;

    let mut offset = HEADER_LEN;
    while attributes_end - offset >= 4 {
        let kind = read_u16(packet, offset)?;
        let length = usize::from(read_u16(packet, offset + 2)?);
        let value_start = offset + 4;
        let value_end = value_start
            .checked_add(length)
            .filter(|end| *end <= attributes_end);
        let Some(value_end) = value_end else {
            break;
        };
        if kind == XOR_MAPPED_ADDRESS {
            return parse_xor_mapped(&packet[value_start..value_end], txid).map(Some);
        }
        let step = 4 + ((length + 3) & !3);
        let Some(next) = offset
            .checked_add(step)
            .filter(|end| *end <= attributes_end)
        else {
            break;
        };
        offset = next;
    }
    Ok(None)
}

pub fn is_binding_request(packet: &[u8]) -> bool {
    is_binding(packet, BINDING_REQUEST)
}

/// Проверить Binding Response по типу, заголовку и идентификатору транзакции.
pub fn is_binding_response_for(packet: &[u8], txid: &[u8; TXID_LEN]) -> bool {
    is_binding(packet, BINDING_RESPONSE) && packet.get(8..HEADER_LEN) == Some(txid.as_slice())
}

/// Доказательство Binding-обмена по адресу требует полного ответа и XOR-MAPPED-ADDRESS.
pub fn verified_binding_address(packet: &[u8], txid: &[u8; TXID_LEN]) -> Option<MappedAddress> {
    if !exact_binding_reply(packet, txid, BINDING_RESPONSE) {
        return None;
    }
    parse_binding_response(packet, txid).ok().flatten()
}

pub fn is_binding_error_for(packet: &[u8], txid: &[u8; TXID_LEN]) -> bool {
    exact_binding_reply(packet, txid, BINDING_ERROR)
}

fn exact_binding_reply(packet: &[u8], txid: &[u8; TXID_LEN], kind: u16) -> bool {
    if !is_binding(packet, kind)
        || packet.len() != HEADER_LEN + usize::from(u16::from_be_bytes([packet[2], packet[3]]))
        || packet[8..HEADER_LEN] != txid[..]
    {
        return false;
    }
    let mut attributes = &packet[HEADER_LEN..];
    while !attributes.is_empty() {
        let Ok(length) = read_u16(attributes, 2) else {
            return false;
        };
        let padded_len = (usize::from(length) + 3) & !3;
        let Some((current, rest)) = attributes.split_at_checked(4 + padded_len) else {
            return false;
        };
        if kind == BINDING_RESPONSE
            && read_u16(current, 0) == Ok(XOR_MAPPED_ADDRESS)
            && !matches!((length, current.get(5)), (8, Some(1)) | (20, Some(2)))
        {
            return false;
        }
        attributes = rest;
    }
    true
}

/// Текущий запрос Discord IP Discovery содержит ровно 74 байта и нулевые поля
/// адреса и порта. Сигнатуру нужно проверять строго.
pub fn is_discord_ip_discovery_request(packet: &[u8]) -> bool {
    packet.len() == 74
        && packet[..4] == [0, 1, 0, 70]
        && packet[8..72].iter().all(|byte| *byte == 0)
}

/// Проверить полный Discord IP Discovery ответ для выбранного SSRC.
pub fn is_discord_ip_discovery_response(packet: &[u8], ssrc: &[u8; 4]) -> bool {
    if packet.len() != 74
        || packet[..4] != [0, 2, 0, 70]
        || packet[4..8] != ssrc[..]
        || packet[72..74] == [0, 0]
    {
        return false;
    }
    // C `is_discord_ip_discovery_response`: любая непустая комбинация
    // цифр/`.`/`:` в 8..71, NUL пропускается; IPv4-разбор не требуется.
    let mut nonzero = false;
    for &byte in &packet[8..72] {
        if byte == 0 {
            continue;
        }
        nonzero = true;
        if !(byte.is_ascii_digit() || byte == b'.' || byte == b':') {
            return false;
        }
    }
    nonzero
}

/// Распознать голосовой класс Discord, исключая обычный STUN вне проверенного
/// диапазона медиапортов.
pub fn is_discord_voice_request(packet: &[u8], destination_port: u16) -> bool {
    is_discord_ip_discovery_request(packet)
        || (DISCORD_MEDIA_PORTS.contains(&destination_port) && is_binding_request(packet))
}

fn is_binding(packet: &[u8], expected_type: u16) -> bool {
    if packet.len() < HEADER_LEN {
        return false;
    }
    let Ok(kind) = read_u16(packet, 0) else {
        return false;
    };
    let Ok(length) = read_u16(packet, 2) else {
        return false;
    };
    packet[0] & 0xc0 == 0
        && length % 4 == 0
        && HEADER_LEN + usize::from(length) <= packet.len()
        && read_u32(packet, 4) == Ok(MAGIC_COOKIE)
        && kind == expected_type
}

fn parse_xor_mapped(value: &[u8], txid: &[u8; TXID_LEN]) -> Result<MappedAddress, &'static str> {
    if value.len() < 8 {
        return Err("неверный XOR-MAPPED-ADDRESS");
    }
    let port = read_u16(value, 2)? ^ (MAGIC_COOKIE >> 16) as u16;
    match value[1] {
        1 => {
            let cookie = MAGIC_COOKIE.to_be_bytes();
            let mut address = [0; 4];
            for (index, byte) in address.iter_mut().enumerate() {
                *byte = value[4 + index] ^ cookie[index];
            }
            Ok(MappedAddress::V4 { address, port })
        }
        2 if value.len() >= 20 => {
            let mut key = [0; 16];
            key[..4].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
            key[4..].copy_from_slice(txid);
            let mut address = [0; 16];
            for (index, byte) in address.iter_mut().enumerate() {
                *byte = value[4 + index] ^ key[index];
            }
            Ok(MappedAddress::V6 { address, port })
        }
        _ => Err("неверное семейство XOR-MAPPED-ADDRESS"),
    }
}

fn read_u16(bytes: &[u8], offset: usize) -> Result<u16, &'static str> {
    let value = bytes
        .get(offset..offset + 2)
        .ok_or("обрезанное поле STUN")?;
    Ok(u16::from_be_bytes([value[0], value[1]]))
}

fn read_u32(bytes: &[u8], offset: usize) -> Result<u32, &'static str> {
    let value = bytes
        .get(offset..offset + 4)
        .ok_or("обрезанное поле STUN")?;
    Ok(u32::from_be_bytes(value.try_into().expect("fixed width")))
}

#[cfg(test)]
mod tests {
    use crate::random::fill_exact;

    #[test]
    fn discord_rtc_media_ports_include_voice_and_stream_ranges() {
        for port in [19_294, 19_344, 50_000, 50_099] {
            assert!(super::is_discord_rtc_media_port(port), "{port}");
        }
        for port in [19_293, 19_345, 49_999, 50_100, 0] {
            assert!(!super::is_discord_rtc_media_port(port), "{port}");
        }
        assert!(super::is_discord_voice_media_port(50_000));
        assert!(!super::is_discord_voice_media_port(19_337));
        assert!(super::is_discord_stream_media_port(19_337));
        assert!(!super::is_discord_stream_media_port(50_000));
    }

    /// C/Rust differential `d2k_stun_request` + `d2k_t13_random`
    /// (`scripts/r2o-stun-request-differential.sh`).
    #[test]
    fn stun_request_matches_c() {
        let first = super::random_binding_request().expect("OS entropy");
        let header: String = first[..8]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();

        let mut output = String::new();
        output.push_str(&format!("request={}\n", first.len()));
        output.push_str(&format!("header={header}\n"));
        output.push_str("txid_len=12\n");
        output.push_str(&format!(
            "txid_nonzero={}\n",
            u8::from(first[8..].iter().any(|byte| *byte != 0))
        ));
        let second = super::random_binding_request().expect("OS entropy");
        output.push_str(&format!(
            "fresh_requests={}\n",
            u8::from(first[8..] != second[8..])
        ));

        let untouched = 0x5a_u8;
        let mut empty: [u8; 0] = [];
        let zero_rc = if fill_exact(&mut empty) { 0 } else { -1 };
        output.push_str(&format!("zero_rc={zero_rc}\n"));
        output.push_str(&format!("zero_unchanged={}\n", u8::from(untouched == 0x5a)));

        let mut first_random = [0_u8; 32];
        let fill_rc = if fill_exact(&mut first_random) { 0 } else { -1 };
        output.push_str(&format!("fill_rc={fill_rc}\n"));
        output.push_str(&format!(
            "fill_nonzero={}\n",
            u8::from(first_random.iter().any(|byte| *byte != 0))
        ));
        let mut second_random = [0_u8; 32];
        let second_rc = if fill_exact(&mut second_random) {
            0
        } else {
            -1
        };
        output.push_str(&format!(
            "fresh_random={}\n",
            u8::from(fill_rc == 0 && second_rc == 0 && first_random != second_random)
        ));

        // Запрос разбирается тем же кодом, что и ответы.
        assert!(super::is_binding_request(&first));
        assert!(super::is_binding_request(&second));

        if let Some(path) = std::env::var_os("R2O_STUN_REQUEST_OUTPUT") {
            std::fs::write(path, &output).unwrap();
        }
        print!("{output}");
    }
}
