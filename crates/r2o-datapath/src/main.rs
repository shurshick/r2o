#[cfg(target_os = "linux")]
mod diagnostic_evidence;

#[cfg(target_os = "linux")]
mod app {
    use super::diagnostic_evidence::Evidence;
    use r2o_core::control::{
        ACK_BAD_ARGS, ACK_OK, Ack, AppliedEvent, COMMAND_SET_TCP_STALL_BUDGETS, EVENT_APPLIED,
        EVENT_HELLO, EVENT_HTTP_PORTAL, EVENT_HTTP_RESPONSE, EVENT_R2O_QUIC_STALL,
        EVENT_R2O_QUIC_SUSPECT, EVENT_R2O_TCP_CLEAN_HANDSHAKE, EVENT_R2O_TCP_EARLY,
        EVENT_R2O_TCP_EARLY_RST, EVENT_R2O_TCP_EXCHANGE, EVENT_R2O_TCP_FIN_RETRY,
        EVENT_R2O_TCP_REPEAT, EVENT_R2O_TCP_RST_AFTER_APP, EVENT_R2O_TCP_RST_CUT,
        EVENT_R2O_TCP_SILENT, EVENT_R2O_TCP_STALL, EVENT_R2O_TCP_SYN, EVENT_R2O_VOICE_SUSPECT,
        EVENT_REFUSED, EVENT_STATS, Frame, HttpPortalEvent, HttpResponseEvent, PROTOCOL_VERSION,
        R2oTcpCleanHandshakeEvent, R2oTcpEarlyRstEvent,
        R2oTcpExchangeEvent as R2oTcpExchangeControlEvent, R2oTcpFinRetryEvent, R2oTcpRepeatEvent,
        R2oTcpRstCutSignalEvent, R2oTcpSynEvent, RELEASE_ID, RefusedEvent, decode_early_tcp_drop,
        decode_early_tcp_release, decode_set_tcp_stall_budgets,
    };
    use r2o_core::plan::{EmitKind, OriginalFate, PROTO_VOICE, Plan};
    use r2o_datapath::capture::{tcp_hello_from_packet, tcp_http_hello_from_packet};
    use r2o_datapath::conntrack::{
        R2oConntrackClient, R2oConntrackObservation, R2oConntrackOrigin, R2oConntrackTuple,
        R2oConntrackWatchResult,
    };
    use r2o_datapath::control::{ControlServer, NamePlans};
    use r2o_datapath::early_tcp::{EarlyTcpStats, EarlyTcpTable, EarlyVerdict};
    use r2o_datapath::engine::{
        PacketDecision, R2oTcpExchangeEvent, R2oTcpRstCutEvent, R2oTcpRstEvent, TcpSessions,
        WirePacket, decide_with_session, decide_with_session_mtu, decide_with_session_probe,
        decide_with_session_probe_mtu, validate_runtime_plan,
    };
    use r2o_datapath::flow_capacity::R2oFlowCapacity;
    use r2o_datapath::flow_journal::{R2oFlowJournal, R2oFlowJournalEntry, R2oFlowJournalSummary};
    use r2o_datapath::hold::{HoldOptions, HoldOutcome, HoldTable};
    use r2o_datapath::http_replace::build_http_redirect_packets;
    use r2o_datapath::netlink::{
        MessageIter, NF_ACCEPT, NF_DROP, NFNL_SUBSYS_QUEUE, NFQNL_MSG_PACKET, QueuePacket,
    };
    use r2o_datapath::nfqueue::{QueueSocket, RECEIVE_CAPACITY, ReceiveError};
    use r2o_datapath::proc_nat::{PROC_CONNTRACK_PATH, R2oProcMatch, R2oProcSnapshot};
    use r2o_datapath::r2o_conntrack_gate::{
        R2oConntrackGate, R2oConntrackPacket, guard_packet_decision,
    };
    use r2o_datapath::r2o_icmp_guard::R2oIcmpGuard;
    use r2o_datapath::r2o_quic::R2oQuicSessions;
    use r2o_datapath::r2o_route::{
        R2O_ROUTE_OTHER_DEV, R2O_ROUTE_OUTSIDE, R2O_ROUTE_REFRESH_INTERVAL,
        R2O_ROUTE_SETTLE_INTERVAL, R2oEffectiveRoute, R2oPolicyCheck, R2oRouteCheck,
        R2oRouteFamily, R2oRouteGate, R2oRouteMonitor, R2oRoutePacket, R2oRoutePolicy,
        R2oRouteRefreshStatus, R2oRoutedFlows, R2oRoutesChange, R2oRoutesRefreshLog,
        r2o_routes_change_line, r2o_routes_quiet_line,
    };
    use r2o_datapath::r2o_udp_hold::{
        R2oUdpDeferredEnqueueError, R2oUdpDeferredResends, R2oUdpDeferredVerdicts,
        R2oUdpFollowTable, R2oUdpHeldPacket, R2oUdpHoldBatch, R2oUdpHoldFeed, R2oUdpHoldTable,
        r2o_release_batch_with, r2o_udp_hold_candidate, r2o_udp_send_busy,
    };
    use r2o_datapath::r2o_udp_sessions::R2oUdpSessions;
    use r2o_datapath::r2o_voice::{R2oVoiceSessions, R2oVoiceTrialProofs};
    use r2o_datapath::raw::{RawSocket, r2o_pick_maxlen};
    use r2o_datapath::scheduler::{
        FlowTicket, MAX_SCHEDULED_PACKETS, ScheduledOwner, ScheduledPop, ScheduledQueue,
    };
    use r2o_datapath::session_stats::R2oAtomicU64;
    use sha2::{Digest, Sha256};
    use std::cell::RefCell;
    use std::collections::HashMap;
    use std::error::Error;
    use std::io;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    static STOP: AtomicBool = AtomicBool::new(false);
    static R2O_SEND_FAIL_BUSY_LINES: std::sync::atomic::AtomicU32 =
        std::sync::atomic::AtomicU32::new(0);
    /// C `st.hold_owned/hold_resent/hold_resend_fail`.
    static R2O_HOLD_OWNED: R2oAtomicU64 = R2oAtomicU64::new(0);
    static R2O_HOLD_RESENT: R2oAtomicU64 = R2oAtomicU64::new(0);
    static R2O_HOLD_RESEND_FAIL: R2oAtomicU64 = R2oAtomicU64::new(0);
    /// C `st.deferred/emitted_late/stale_deferred`.
    static R2O_DEFERRED: R2oAtomicU64 = R2oAtomicU64::new(0);
    static R2O_EMITTED_LATE: R2oAtomicU64 = R2oAtomicU64::new(0);
    static R2O_STALE_DEFERRED: R2oAtomicU64 = R2oAtomicU64::new(0);

    const R2O_SYN_EVENT_CAPACITY: usize = 256;
    const R2O_SYN_EVENT_TTL: Duration = Duration::from_secs(10);
    type R2oSynEventKey = ([u8; r2o_core::control::KEY_LEN], u32);

    fn r2o_remember_syn_notification(
        events: &mut HashMap<R2oSynEventKey, Instant>,
        key: R2oSynEventKey,
        now: Instant,
        send: impl FnOnce() -> bool,
    ) {
        // Возраст совпадения учитывается и в неполном кэше.
        let fresh = |seen: Instant| now.saturating_duration_since(seen) < R2O_SYN_EVENT_TTL;
        if events.get(&key).is_some_and(|&seen| fresh(seen)) {
            return;
        }
        if events.len() >= R2O_SYN_EVENT_CAPACITY {
            events.retain(|_, seen| fresh(*seen));
        }
        if events.len() < R2O_SYN_EVENT_CAPACITY && send() {
            events.insert(key, now);
        }
    }

    fn r2o_note_counter(counter: &R2oAtomicU64, by: u64) {
        counter.fetch_add(by, Ordering::Relaxed);
    }

    /// C `log_send_fail` (`datapath/d2kd.c:253-261`): busy-ошибка сырой
    /// посылки (сокет полон) логируется не более 16 раз за процесс, на
    /// 16-й строке — предупреждение «дальше только счётчик». Не-busy ошибка
    /// логируется всегда.
    fn r2o_send_fail_line(what: &str, error: &io::Error, busy_lines: &mut u32) -> Option<String> {
        if r2o_udp_send_busy(error) {
            *busy_lines = busy_lines.saturating_add(1);
            if *busy_lines > 16 {
                return None;
            }
            let suffix = if *busy_lines == 16 {
                " (дальше только счётчик «сокет полон»)"
            } else {
                ""
            };
            return Some(format!("r2o-datapath: {what}{error}{suffix}"));
        }
        Some(format!("r2o-datapath: {what}{error}"))
    }

    fn r2o_log_send_fail(what: &str, error: &io::Error) {
        let line = {
            let mut busy_lines = R2O_SEND_FAIL_BUSY_LINES.load(Ordering::Relaxed);
            let line = r2o_send_fail_line(what, error, &mut busy_lines);
            R2O_SEND_FAIL_BUSY_LINES.store(busy_lines, Ordering::Relaxed);
            line
        };
        if let Some(line) = line {
            eprintln!("{line}");
        }
    }

    fn receive_error_requires_flush(error: &ReceiveError) -> bool {
        match error {
            ReceiveError::Wait(_) => false,
            ReceiveError::LostPackets => true,
            ReceiveError::Io(error) => !matches!(
                error.kind(),
                io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
            ),
        }
    }

    fn handle_control_command(
        name_plans: &mut NamePlans,
        tcp_sessions: &mut TcpSessions,
        frame: &Frame,
    ) -> Ack {
        if frame.kind != COMMAND_SET_TCP_STALL_BUDGETS {
            return name_plans.handle(frame);
        }
        let result = decode_set_tcp_stall_budgets(frame)
            .and_then(|budgets| tcp_sessions.set_tcp_stall_budgets(&budgets));
        Ack {
            command: frame.kind,
            ok: result.is_ok(),
            reason: if result.is_ok() { ACK_OK } else { ACK_BAD_ARGS },
            trial_id: None,
            area_id: None,
            binding_context: None,
        }
    }

    fn r2o_udp_packet_is_neutral(
        route_gate: &R2oRouteGate,
        probe_mark: u32,
        mark: u32,
        bytes: &[u8],
    ) -> bool {
        if mark == 0 || mark == probe_mark {
            return true;
        }
        let Some(view) = r2o_core::packet::PacketView::parse(bytes) else {
            return false;
        };
        let family = if view.family == 4 {
            R2oRouteFamily::Ipv4
        } else {
            R2oRouteFamily::Ipv6
        };
        !route_gate.r2o_mark_is_routed(family, mark)
    }

    static R2O_UDP_MARKED_KEPT: R2oAtomicU64 = R2oAtomicU64::new(0);

    /// C `out_marked` (`datapath/d2kd.c:615-635`): датаграмма с чужой меткой
    /// остаётся на пути ядра; первые 16 строк — с портами и меткой, на 16-й
    /// предупреждение «дальше только счётчик».
    fn r2o_udp_marked_line(kept: u64, mark: u32, sport: u16, dport: u16) -> Option<String> {
        if kept > 16 {
            return None;
        }
        let suffix = if kept == 16 {
            " (дальше только счётчик)"
        } else {
            ""
        };
        if mark == r2o_datapath::r2o_route::R2O_ROUTE_OTHER_DEV {
            Some(format!(
                "r2o-datapath: поток UDP {sport} -> {dport} уходит через другой интерфейс: \
                 хвосты идут ядром, не сырой посылкой{suffix}"
            ))
        } else {
            Some(format!(
                "r2o-datapath: поток UDP {sport} -> {dport} с меткой клиента 0x{mark:x}: \
                 хвосты идут ядром, не сырой посылкой{suffix}"
            ))
        }
    }

    fn r2o_log_udp_marked(packet: &[u8], mark: u32) {
        let kept = R2O_UDP_MARKED_KEPT.fetch_add(1, Ordering::Relaxed) + 1;
        let (sport, dport) = r2o_core::packet::PacketView::parse(packet)
            .filter(|view| view.protocol == 17)
            .and_then(|view| packet.get(view.l4_offset..view.l4_offset + 4))
            .map(|ports| {
                (
                    u16::from_be_bytes([ports[0], ports[1]]),
                    u16::from_be_bytes([ports[2], ports[3]]),
                )
            })
            .unwrap_or((0, 0));
        if let Some(line) = r2o_udp_marked_line(kept, mark, sport, dport) {
            eprintln!("{line}");
        }
    }

    fn r2o_udp_mark_plain_pass(
        sessions: &R2oUdpSessions,
        follow: &mut R2oUdpFollowTable,
        route_gate: &R2oRouteGate,
        probe_mark: u32,
        mark: u32,
        packet: &[u8],
        hook: Option<u8>,
        now: Instant,
        receive_seq: u64,
        can_resend: bool,
    ) -> bool {
        if !can_resend
            || !r2o_core::packet::PacketView::parse(packet).is_some_and(|view| {
                view.family == 4 && view.protocol == 17 && view.fragment & 0x3fff == 0
            })
            || !sessions.r2o_udp_opening_at_hook(packet, hook)
        {
            return false;
        }
        if !r2o_udp_packet_is_neutral(route_gate, probe_mark, mark, packet) {
            // `marked`-колбэк вызывается до отказа.
            r2o_log_udp_marked(packet, mark);
            return false;
        }
        follow.r2o_mark(packet, now, None, receive_seq)
    }

    fn r2o_udp_mark_planned(
        follow: &mut R2oUdpFollowTable,
        route_gate: &R2oRouteGate,
        probe_mark: u32,
        mark: u32,
        packet: &[u8],
        now: Instant,
        at: Option<Instant>,
        receive_seq: u64,
        can_resend: bool,
    ) -> bool {
        if !can_resend
            || !r2o_core::packet::PacketView::parse(packet).is_some_and(|view| {
                view.family == 4 && view.protocol == 17 && view.fragment & 0x3fff == 0
            })
            || !r2o_udp_packet_is_neutral(route_gate, probe_mark, mark, packet)
        {
            return false;
        }
        follow.r2o_mark(packet, now, at, receive_seq)
    }

    static R2O_UDP_REFUSED_LOGGED: R2oAtomicU64 = R2oAtomicU64::new(0);

    /// C `out_resend_failed` (`datapath/d2kd.c:651-671`): одна строка на
    /// поток при постоянном отказе raw-переиздания, первые 16 потоков.
    fn r2o_udp_resend_refused_line(
        packet: &[u8],
        error: &io::Error,
        logged: u64,
    ) -> Option<String> {
        if logged > 16 {
            return None;
        }
        let suffix = if logged == 16 {
            " (дальше только счётчик)"
        } else {
            ""
        };
        let (source, destination, source_port, destination_port, family) =
            match r2o_core::packet::PacketView::parse(packet) {
                Some(view)
                    if view.protocol == 17 && packet.len() >= view.l4_offset.saturating_add(4) =>
                {
                    let ports = &packet[view.l4_offset..view.l4_offset + 4];
                    (
                        view.src.as_ip_addr().to_string(),
                        view.dst.as_ip_addr().to_string(),
                        u16::from_be_bytes([ports[0], ports[1]]),
                        u16::from_be_bytes([ports[2], ports[3]]),
                        view.family,
                    )
                }
                _ => ("?".to_string(), "?".to_string(), 0, 0, 0),
            };
        Some(format!(
            "r2o-datapath: поток UDP {source}:{source_port} -> {destination}:{destination_port} \
             (IPv{family}, {} байт): хвост не переиздан, отдаю ядру, поток дальше без \
             переиздания: {error}{suffix}",
            packet.len()
        ))
    }

    fn r2o_log_udp_resend_refused(packet: &[u8], error: &io::Error) {
        let logged = R2O_UDP_REFUSED_LOGGED.fetch_add(1, Ordering::Relaxed) + 1;
        if let Some(line) = r2o_udp_resend_refused_line(packet, error, logged) {
            eprintln!("{line}");
        }
    }

    fn r2o_release_udp_batch(
        queue: &mut QueueSocket,
        raw: Option<&RawSocket>,
        route_gate: &R2oRouteGate,
        probe_mark: u32,
        now: Instant,
        batch: &R2oUdpHoldBatch,
        head_verdict: u32,
        head_already_released: bool,
        follow: &mut R2oUdpFollowTable,
        receive_seq: u64,
    ) {
        let head = batch.packets.first();
        let head_neutral = head.is_some_and(|packet| {
            raw.is_some()
                && r2o_udp_packet_is_neutral(route_gate, probe_mark, packet.mark, &packet.packet)
        });
        let stats = r2o_release_batch_with(
            batch,
            head_verdict,
            head_already_released,
            raw.is_some(),
            |packet| r2o_udp_packet_is_neutral(route_gate, probe_mark, packet.mark, &packet.packet),
            |packet| raw.expect("raw-сокет проверен").send_packet(&packet.packet),
            |packet, error| {
                if follow.r2o_mark_failed(&packet.packet) {
                    r2o_log_udp_resend_refused(&packet.packet, error);
                }
            },
            |id, verdict| queue.send_verdict(id, verdict),
        );
        follow.r2o_note_busy(stats.resend_busy);
        for _ in 0..stats.resend_queue_full {
            follow.r2o_note_queue_full();
        }
        if head_neutral && let Some(head) = head {
            follow.r2o_mark(&head.packet, now, None, receive_seq);
        }
        if stats.resend_failed != 0 {
            eprintln!(
                "r2o-datapath: {} хвостовых UDP-датаграмм не ушли raw и приняты ядром",
                stats.resend_failed
            );
        }
        if stats.verdict_failures != 0 {
            eprintln!(
                "r2o-datapath: не выданы {} вердиктов при освобождении UDP-пачки",
                stats.verdict_failures
            );
        }
    }

    fn r2o_release_udp_batches(
        queue: &mut QueueSocket,
        raw: Option<&RawSocket>,
        route_gate: &R2oRouteGate,
        probe_mark: u32,
        now: Instant,
        follow: &mut R2oUdpFollowTable,
        receive_seq: u64,
        batches: Vec<R2oUdpHoldBatch>,
    ) {
        for batch in batches {
            r2o_release_udp_batch(
                queue,
                raw,
                route_gate,
                probe_mark,
                now,
                &batch,
                NF_ACCEPT,
                false,
                follow,
                receive_seq,
            );
        }
    }

    /// C `d2k_udp_release_flush` + `d2k_udp_hold_flush`: выдать созревшие
    /// отложенные вердикты и повторно отправить созревшие UDP-хвосты.
    fn r2o_flush_deferred_udp(
        socket: &mut QueueSocket,
        raw: Option<&RawSocket>,
        follow: &mut R2oUdpFollowTable,
        deferred_verdicts: &mut R2oUdpDeferredVerdicts,
        deferred_resends: &mut R2oUdpDeferredResends,
        now: Instant,
    ) {
        let stats = deferred_resends.r2o_flush(
            now,
            |_id, packet| {
                let result = raw
                    .ok_or_else(|| {
                        io::Error::new(io::ErrorKind::NotConnected, "raw-сокет недоступен")
                    })?
                    .send_packet(packet);
                if let Err(error) = &result
                    && !r2o_udp_send_busy(error)
                {
                    follow.r2o_mark_failed(packet);
                }
                result
            },
            |id, verdict| socket.send_verdict(id, verdict),
        );
        r2o_note_counter(&R2O_EMITTED_LATE, stats.resent as u64);
        follow.r2o_note_busy(stats.resend_busy);
        if stats.resend_failed != 0 {
            eprintln!(
                "r2o-datapath: {} отложенных UDP-хвостов не отправлены raw и приняты ядром",
                stats.resend_failed
            );
        }
        if stats.verdict_failed != 0 {
            eprintln!(
                "r2o-datapath: {} вердиктов отложенных UDP-хвостов не выданы",
                stats.verdict_failed
            );
        }
        if let Err(error) =
            deferred_verdicts.r2o_flush(now, |id, verdict| socket.send_verdict(id, verdict))
        {
            eprintln!("r2o-datapath: ошибка выдачи отложенных UDP-вердиктов: {error}");
        }
    }

    #[derive(Clone, Copy, Eq, PartialEq)]
    enum R2oUdpLateTail {
        Unhandled,
        Deferred,
        Forwarded,
        Failed,
    }

    fn r2o_udp_handle_late_tail(
        queue: &mut QueueSocket,
        raw: Option<&RawSocket>,
        route_gate: &R2oRouteGate,
        probe_mark: u32,
        follow: &mut R2oUdpFollowTable,
        deferred_verdicts: &mut R2oUdpDeferredVerdicts,
        deferred_resends: &mut R2oUdpDeferredResends,
        id: u32,
        mark: u32,
        packet: &[u8],
        now: Instant,
        receive_seq: u64,
        deferred_only: bool,
    ) -> R2oUdpLateTail {
        let Some(matched) = follow.r2o_match(packet, now, receive_seq) else {
            return R2oUdpLateTail::Unhandled;
        };
        if matched.failed || deferred_only && matched.at.is_none() {
            return R2oUdpLateTail::Unhandled;
        }
        let neutral = r2o_udp_packet_is_neutral(route_gate, probe_mark, mark, packet);
        if let Some(due) = matched.at {
            if neutral && raw.is_some() {
                match deferred_resends.r2o_enqueue_with_error(due, id, packet) {
                    Ok(()) => {
                        r2o_note_counter(&R2O_DEFERRED, 1);
                        return R2oUdpLateTail::Deferred;
                    }
                    Err(R2oUdpDeferredEnqueueError::Full) => {
                        follow.r2o_note_queue_full();
                    }
                    Err(R2oUdpDeferredEnqueueError::NoMemory) => {
                        follow.r2o_mark_failed(packet);
                    }
                    Err(R2oUdpDeferredEnqueueError::InvalidPacket) => {}
                }
            }
            if deferred_verdicts.r2o_enqueue(due, &[id], &[NF_ACCEPT], Some(packet)) {
                return R2oUdpLateTail::Deferred;
            }
            return R2oUdpLateTail::Unhandled;
        }
        if !neutral {
            return R2oUdpLateTail::Unhandled;
        }
        let Some(raw) = raw else {
            return R2oUdpLateTail::Unhandled;
        };
        match raw.send_packet(packet) {
            Ok(()) => {
                if let Err(error) = queue.send_verdict(id, NF_DROP) {
                    eprintln!("r2o-datapath: не выдан DROP позднего UDP-хвоста: {error}");
                    if let Err(fallback) = queue.send_verdict(id, NF_ACCEPT) {
                        eprintln!("r2o-datapath: не выдан ACCEPT позднего UDP-хвоста: {fallback}");
                    }
                }
                R2oUdpLateTail::Forwarded
            }
            Err(error) => {
                if r2o_udp_send_busy(&error) {
                    follow.r2o_note_busy(1);
                } else {
                    follow.r2o_mark_failed(packet);
                }
                eprintln!("r2o-datapath: поздний UDP-хвост принят ядром: {error}");
                if let Err(verdict_error) = queue.send_verdict(id, NF_ACCEPT) {
                    eprintln!("r2o-datapath: не выдан ACCEPT позднего UDP-хвоста: {verdict_error}");
                    R2oUdpLateTail::Failed
                } else {
                    R2oUdpLateTail::Forwarded
                }
            }
        }
    }

    fn r2o_release_delayed_udp_batch(
        queue: &mut QueueSocket,
        batch: PendingUdpRelease,
        completed: bool,
    ) {
        r2o_release_delayed_udp_batch_with(
            &batch.packets,
            batch.fate,
            batch.payload_on_wire,
            completed,
            batch.head_already_released,
            false,
            |_| false,
            |_| {
                Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "raw UDP выключен",
                ))
            },
            |id, verdict| queue.send_verdict(id, verdict),
        );
    }

    fn r2o_release_delayed_udp_batch_with(
        packets: &[R2oUdpHeldPacket],
        fate: OriginalFate,
        payload_on_wire: bool,
        completed: bool,
        head_already_released: bool,
        can_resend: bool,
        mut is_neutral: impl FnMut(&R2oUdpHeldPacket) -> bool,
        mut resend: impl FnMut(&R2oUdpHeldPacket) -> io::Result<()>,
        mut send_verdict: impl FnMut(u32, u32) -> io::Result<()>,
    ) -> (bool, usize) {
        let mut complete = true;
        let mut sent = 0_usize;
        let head_fate = if completed {
            fate
        } else if fate == OriginalFate::Drop && payload_on_wire {
            OriginalFate::Drop
        } else {
            OriginalFate::Pass
        };
        let payload_sent = completed || payload_on_wire;
        if !head_already_released && let Some(head) = packets.first() {
            match release_with(head.id, head_fate, payload_sent, &mut send_verdict) {
                Ok(()) => sent += 1,
                Err(error) => {
                    complete = false;
                    eprintln!("r2o-datapath: не выдан вердикт отложенной UDP-головы: {error}");
                }
            }
        }
        for tail in packets.iter().skip(1) {
            let verdict =
                if completed && fate == OriginalFate::Drop && can_resend && is_neutral(tail) {
                    match resend(tail) {
                        Ok(()) => NF_DROP,
                        Err(_) => NF_ACCEPT,
                    }
                } else {
                    NF_ACCEPT
                };
            if let Err(error) = send_verdict(tail.id, verdict) {
                complete = false;
                eprintln!("r2o-datapath: не выдан вердикт отложенного UDP-хвоста: {error}");
                if verdict == NF_DROP
                    && let Err(fallback) = send_verdict(tail.id, NF_ACCEPT)
                {
                    eprintln!("r2o-datapath: не выдан ACCEPT отложенного UDP-хвоста: {fallback}");
                }
            } else {
                sent += 1;
            }
        }
        (complete, sent)
    }

    fn r2o_complete_delayed_udp_batch(
        queue: &mut QueueSocket,
        raw: Option<&RawSocket>,
        route_gate: &R2oRouteGate,
        probe_mark: u32,
        tcp_sessions: &mut TcpSessions,
        udp_sessions: &mut R2oUdpSessions,
        batch: PendingUdpRelease,
    ) {
        let packet = batch.packets.first().map(|head| head.packet.clone());
        let execution = batch.r2o_execution;
        let fate = batch.fate;
        let (complete, sent) = r2o_release_delayed_udp_batch_with(
            &batch.packets,
            batch.fate,
            batch.payload_on_wire,
            true,
            batch.head_already_released,
            raw.is_some(),
            |packet| {
                raw.is_some_and(|_| {
                    r2o_udp_packet_is_neutral(route_gate, probe_mark, packet.mark, &packet.packet)
                })
            },
            |packet| raw.expect("raw-сокет проверен").send_packet(&packet.packet),
            |id, verdict| queue.send_verdict(id, verdict),
        );
        r2o_delayed_verdict_done(
            tcp_sessions,
            udp_sessions,
            execution,
            packet.as_deref(),
            complete,
            sent,
            fate,
        );
    }

    /// C `delayed_verdict_done` (`d2kd.c:433-446`): token 0 — не исполнение
    /// плана; complete → `session_sent`; иначе `exec_failed(REFUSE_SEND)`.
    fn r2o_delayed_verdict_done(
        tcp_sessions: &mut TcpSessions,
        udp_sessions: &mut R2oUdpSessions,
        execution: Option<R2oTcpExecution>,
        packet: Option<&[u8]>,
        complete: bool,
        sent: usize,
        fate: OriginalFate,
    ) {
        let Some(execution) = execution else {
            return;
        };
        if execution.id == 0 {
            return;
        }
        if execution.key[37] == 6 {
            if complete {
                if !tcp_sessions.r2o_mark_plan_done_for_execution(&execution.key, execution.id) {
                    tcp_sessions.r2o_note_sent_lost();
                }
            } else {
                let original_taken = tcp_sessions.r2o_orig_taken(&execution.key).unwrap_or(false);
                if sent != 0 && original_taken {
                    tcp_sessions.r2o_mark_damaged_for_execution(&execution.key, execution.id);
                } else {
                    tcp_sessions
                        .r2o_mark_execution_failed_for_execution(&execution.key, execution.id);
                }
            }
        } else if !complete && let Some(packet) = packet {
            // C UDP-ветка `d2k_session_exec_failed`: payload_on_wire=0,
            // orig_spent = sent != 0; Rust plan_applied сбрасывается →
            // повторный Initial снова получает план.
            udp_sessions.r2o_note_execution_failure(
                packet,
                sent != 0,
                false,
                sent != 0,
                fate == OriginalFate::Drop,
            );
        }
    }

    fn r2o_cancel_delayed_udp_batch(
        queue: &mut QueueSocket,
        follow: &mut R2oUdpFollowTable,
        deferred_verdicts: &mut R2oUdpDeferredVerdicts,
        deferred_resends: &mut R2oUdpDeferredResends,
        batch: PendingUdpRelease,
    ) {
        let Some(head_packet) = batch.packets.first().map(|head| head.packet.as_slice()) else {
            return;
        };
        follow.r2o_mark_failed(head_packet);
        let mut late_ids = deferred_verdicts.r2o_cancel_flow(head_packet);
        late_ids.extend(deferred_resends.r2o_cancel_flow(head_packet));
        release_accepting(queue, &late_ids);
        r2o_release_delayed_udp_batch(queue, batch, false);
    }

    #[derive(Clone, Copy)]
    struct R2oTcpExecution {
        key: [u8; r2o_core::control::KEY_LEN],
        id: u64,
    }

    fn r2o_finish_tcp_execution(
        sessions: &mut TcpSessions,
        execution: Option<R2oTcpExecution>,
        successful: bool,
        payload_on_wire: bool,
        original_spent: bool,
        original_taken: bool,
    ) -> bool {
        let Some(execution) = execution else {
            return false;
        };
        if successful {
            if !sessions.r2o_mark_plan_done_for_execution(&execution.key, execution.id) {
                sessions.r2o_note_sent_lost();
            }
            false
        } else {
            // C `d2k_session_exec_failed` решает по сохранённому на потоке
            // `fl->orig_taken`, а не по аргументу вызывающего.
            let original_taken = sessions
                .r2o_orig_taken(&execution.key)
                .unwrap_or(original_taken);
            if payload_on_wire || (original_spent && original_taken) {
                sessions.r2o_mark_damaged_for_execution(&execution.key, execution.id)
            } else {
                sessions.r2o_mark_execution_failed_for_execution(&execution.key, execution.id);
                false
            }
        }
    }

    fn r2o_release_damaged_tcp_hold(
        queue: &mut QueueSocket,
        raw: Option<&RawSocket>,
        holding: &mut HoldTable,
        sessions: &mut TcpSessions,
        packet: Option<&[u8]>,
    ) {
        if let Some(packet) = packet {
            let ids = holding.r2o_release_damaged_flow(packet);
            r2o_flush_owned_hold_releases(holding, sessions, raw);
            release_accepting(queue, &ids);
        }
    }

    fn r2o_execution_is_damaged(
        protocol: u8,
        payload_on_wire: bool,
        original_spent: bool,
        original_taken: bool,
    ) -> bool {
        payload_on_wire || (protocol == 6 && original_spent && original_taken)
    }

    struct PendingApplied {
        event: Option<AppliedEvent>,
        tcp_execution: Option<R2oTcpExecution>,
        sequence: Option<u32>,
        voice_request: Option<Vec<u8>>,
        r2o_udp_packet: Option<Vec<u8>>,
        r2o_tcp_packet: Option<Vec<u8>>,
        r2o_sends_done: bool,
        payload_on_wire: bool,
        original_spent: bool,
        original_taken: bool,
    }

    fn r2o_fail_pending_applied(
        sessions: &mut TcpSessions,
        flow_journal: &mut R2oFlowJournal,
        at_ns: u64,
        pending: &PendingApplied,
        code: u8,
    ) -> bool {
        if pending
            .tcp_execution
            .is_some_and(|execution| !sessions.r2o_send_pending(&execution.key, execution.id))
        {
            return false;
        }
        let damaged = r2o_finish_tcp_execution(
            sessions,
            pending.tcp_execution,
            false,
            pending.payload_on_wire,
            pending.original_spent,
            pending.original_taken,
        );
        if let Some(event) = pending.event.as_ref() {
            flow_journal.record_execution_failure(
                at_ns,
                event,
                code,
                r2o_execution_is_damaged(
                    event.key[37],
                    pending.payload_on_wire,
                    pending.original_spent,
                    pending.original_taken,
                ),
            );
        }
        damaged
    }

    struct PendingUdpRelease {
        packets: Vec<R2oUdpHeldPacket>,
        fate: OriginalFate,
        payload_on_wire: bool,
        head_already_released: bool,
        /// Key/execution отложенной пачки.
        r2o_execution: Option<R2oTcpExecution>,
    }

    struct Options {
        plan_path: PathBuf,
        queue: Option<u16>,
        protocol_family: u16,
        mode: RuntimeMode,
        mark: u32,
        interface: Option<String>,
        probe_mark: u32,
        only_mark: Option<R2oRoutePolicy>,
        copy_range: u32,
        queue_len: u32,
        journal_capacity: u32,
        sched_slots: usize,
        flow_capacity: R2oFlowCapacity,
        stats_interval: Option<Duration>,
        duration: Option<Duration>,
        log_path: Option<PathBuf>,
        health_path: Option<PathBuf>,
        r2o_idle_timeout: Duration,
        receive_buffer: i32,
        control_path: Option<PathBuf>,
        controller_only: bool,
        control_wire: r2o_core::control::WireProfile,
        control_release_id: String,
        reverse_queue_visible: bool,
        plan_explicit: bool,
        fail_open: bool,
        check_only: bool,
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum RuntimeMode {
        Observe,
        Apply,
    }

    /// Причина
    /// отказа по виду отпущенного удержания.
    fn r2o_incomplete_note(kind: r2o_datapath::hold::R2oIncompleteCaptureKind) -> &'static str {
        match kind {
            r2o_datapath::hold::R2oIncompleteCaptureKind::Tls => {
                "составное приветствие не собралось — план не применён к его пакетам"
            }
            r2o_datapath::hold::R2oIncompleteCaptureKind::Http => {
                "HTTP: составной запрос отпущен — граница не доказана"
            }
        }
    }

    fn r2o_incomplete_refusal(
        diagnostic: &r2o_datapath::hold::R2oIncompleteCaptureDiagnostic,
        client_shape: u8,
    ) -> RefusedEvent {
        RefusedEvent {
            key: diagnostic.flow.wire_key(),
            code: r2o_datapath::flow_journal::R2O_JOURNAL_REFUSE_NONE,
            plan_id: [0; 16],
            trial_id: [0; 16],
            client_shape: Some(client_shape),
            execution_id: None,
            binding: None,
        }
    }

    fn r2o_report_incomplete_captures(
        holding: &mut HoldTable,
        sessions: &TcpSessions,
        control: &mut Option<ControlServer>,
        flow_journal: &mut R2oFlowJournal,
        journal_origin: &Instant,
    ) {
        for diagnostic in holding.r2o_take_incomplete_diagnostics() {
            match (diagnostic.kind, diagnostic.declared_record_bytes) {
                (r2o_datapath::hold::R2oIncompleteCaptureKind::Tls, Some(declared)) => {
                    eprintln!(
                        "r2o-datapath: составное приветствие отпущено без сборки: объявлено {} байт записи, в этом куске {}",
                        declared, diagnostic.captured_bytes
                    );
                }
                (r2o_datapath::hold::R2oIncompleteCaptureKind::Tls, None) => {
                    eprintln!(
                        "r2o-datapath: составное приветствие отпущено без сборки: заголовок записи не набран, непрерывно собрано {} байт",
                        diagnostic.captured_bytes
                    );
                }
                (r2o_datapath::hold::R2oIncompleteCaptureKind::Http, _) => {
                    eprintln!(
                        "r2o-datapath: HTTP-запрос отпущен без сборки: непрерывно собрано {} байт",
                        diagnostic.captured_bytes
                    );
                }
            }
            let key = diagnostic.flow.wire_key();
            let refused = r2o_incomplete_refusal(&diagnostic, sessions.session_client_shape(&key));
            r2o_refuse_coded(
                control,
                flow_journal,
                journal_timestamp(journal_origin),
                &refused,
                Some(r2o_incomplete_note(diagnostic.kind)),
                false,
            );
        }
    }

    fn r2o_process_cost_from_proc(
        stat: &str,
        statm: &str,
        clock_ticks: libc::c_long,
        page_size: libc::c_long,
    ) -> (u64, u64) {
        let cpu_ticks = stat.rfind(')').and_then(|end| {
            let mut fields = stat[end + 1..].split_ascii_whitespace();
            // После имени идёт буквенное состояние, utime и stime — поля 14 и 15.
            fields.next()?;
            let user = fields.nth(10)?.parse::<libc::c_ulong>().ok()?;
            let system = fields.next()?.parse::<libc::c_ulong>().ok()?;
            Some(user.wrapping_add(system))
        });
        let cpu_ms = if clock_ticks > 0 {
            cpu_ticks.map_or(0, |ticks| {
                (ticks as u64).wrapping_mul(1000) / clock_ticks as u64
            })
        } else {
            0
        };
        let rss_kb = if page_size > 0 {
            statm
                .split_ascii_whitespace()
                .nth(1)
                .and_then(|resident| resident.parse::<libc::c_ulong>().ok())
                .map_or(0, |pages| {
                    (pages as u64).wrapping_mul(page_size as u64) / 1024
                })
        } else {
            0
        };
        (cpu_ms, rss_kb)
    }

    fn r2o_process_cost() -> (u64, u64) {
        let stat = std::fs::read_to_string("/proc/self/stat").unwrap_or_default();
        let statm = std::fs::read_to_string("/proc/self/statm").unwrap_or_default();
        // SAFETY: sysconf reads constant system values and takes no pointers.
        let clock_ticks = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
        // SAFETY: sysconf reads constant system values and takes no pointers.
        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        r2o_process_cost_from_proc(&stat, &statm, clock_ticks, page_size)
    }

    fn r2o_process_stats_line(pid: u32, elapsed: Duration, cpu_ms: u64, rss_kb: u64) -> String {
        let elapsed_secs = elapsed.as_secs();
        let cpu_percent_hundredths = if elapsed_secs == 0 {
            0
        } else {
            cpu_ms.wrapping_mul(10) / elapsed_secs
        };
        format!(
            "--- r2o-datapath[{pid}], {elapsed_secs} с; процессор {cpu_ms} мс ({},{:02} %), RSS {rss_kb} КиБ ---",
            cpu_percent_hundredths / 100,
            cpu_percent_hundredths % 100,
        )
    }

    /// `EVENT_STATS` раз в секунду. Тело — нулевой
    /// ключ потока, затем `dropped` и `sent` по u32 big-endian.
    fn r2o_stats_event_body(dropped: u64, sent: u64) -> Vec<u8> {
        let mut body = vec![0_u8; r2o_core::control::KEY_LEN + 8];
        let dropped = dropped.min(u64::from(u32::MAX)) as u32;
        let sent = sent.min(u64::from(u32::MAX)) as u32;
        body[r2o_core::control::KEY_LEN..r2o_core::control::KEY_LEN + 4]
            .copy_from_slice(&dropped.to_be_bytes());
        body[r2o_core::control::KEY_LEN + 4..].copy_from_slice(&sent.to_be_bytes());
        body
    }

    fn r2o_log_process_stats(process_origin: &Instant, now: Instant) {
        let (cpu_ms, rss_kb) = r2o_process_cost();
        let elapsed = now.saturating_duration_since(*process_origin);
        eprintln!(
            "{}",
            r2o_process_stats_line(std::process::id(), elapsed, cpu_ms, rss_kb)
        );
    }

    fn r2o_log_http_trace(
        name_plans: &NamePlans,
        plan: &Plan,
        packet: &[u8],
        decision: &PacketDecision,
        mode: RuntimeMode,
        hook: Option<u8>,
        mark: Option<u32>,
        outdev: Option<u32>,
    ) {
        let selected = name_plans
            .select_with_quic_host(packet, None)
            .unwrap_or(plan);
        if selected.proto != r2o_core::plan::PROTO_HTTP {
            return;
        }
        let applied = matches!(
            decision,
            PacketDecision::Drop | PacketDecision::Replace(_) | PacketDecision::Transmit { .. }
        );
        let result = r2o_datapath::http_trace::HttpTraceResult {
            applied,
            plan_id: selected.id,
            execution_id: 0,
            skipped: None,
        };
        let outcome = r2o_datapath::http_trace::HttpTraceOutcome {
            apply: mode == RuntimeMode::Apply,
            hook: hook.unwrap_or(0),
            mark: mark.unwrap_or(0),
            outdev: outdev.unwrap_or(0),
            verdict: u32::from(matches!(decision, PacketDecision::Accept)),
            ..r2o_datapath::http_trace::HttpTraceOutcome::default()
        };
        let line = r2o_datapath::http_trace::http_trace(packet, &result, &outcome, 1600);
        if !line.is_empty() {
            eprintln!("{}", String::from_utf8_lossy(&line));
        }
    }

    fn r2o_log_reason_stats() {
        let reasons = r2o_datapath::reason_stats::reason_snapshot();
        if reasons.is_empty() {
            return;
        }
        let text = reasons
            .iter()
            .map(|(reason, count)| format!("{reason}: {count}"))
            .collect::<Vec<_>>()
            .join(", ");
        eprintln!("r2o-datapath: пропуски по причинам: {text}");
    }

    fn r2o_log_queue_stats(socket: &QueueSocket) {
        let stats = socket.stats();
        eprintln!(
            "r2o-datapath: пакетов {}, байт {}, пропущено {}, снято {}",
            stats.packets, stats.bytes, stats.accepted, stats.dropped
        );
        eprintln!(
            "r2o-datapath: обрезано {}, без нагрузки {}, без заголовка {}",
            stats.truncated, stats.no_payload, stats.no_header
        );
        eprintln!(
            "r2o-datapath: ошибок вердикта {}, ошибок чтения {}",
            stats.verdict_failures, stats.receive_errors
        );
    }

    struct NfqLatency {
        samples: u64,
        buckets: [u64; 33],
    }

    impl NfqLatency {
        const fn new() -> Self {
            Self {
                samples: 0,
                buckets: [0; 33],
            }
        }

        fn observe(&mut self, elapsed: Duration) {
            let Ok(micros) = u32::try_from(elapsed.as_nanos().div_ceil(1_000)) else {
                return;
            };
            let bucket = u32::BITS - micros.leading_zeros();
            self.buckets[bucket as usize] += 1;
            self.samples += 1;
        }

        fn upper_micros(&self, tail_divisor: u64) -> Option<u64> {
            if self.samples == 0 {
                return None;
            }
            let rank = self.samples - self.samples / tail_divisor;
            let mut seen = 0;
            for (bucket, count) in self.buckets.iter().enumerate() {
                seen += count;
                if seen >= rank {
                    return Some((1_u64 << bucket) - 1);
                }
            }
            None
        }

        fn log_and_reset(&mut self, stage: &str, queue: u16, packets: u64) {
            if let (Some(p95), Some(p99)) = (self.upper_micros(20), self.upper_micros(100)) {
                eprintln!(
                    "r2o-datapath: NFQUEUE {stage} q={queue} n={}/{} p95_le_us={p95} p99_le_us={p99}",
                    self.samples, packets,
                );
            } else if packets != 0 {
                eprintln!("r2o-datapath: NFQUEUE {stage} q={queue} n=0/{packets}");
            }
            *self = Self::new();
        }
    }

    struct NfqPacketTimer<'a> {
        started: Instant,
        latency: &'a mut NfqLatency,
    }

    impl Drop for NfqPacketTimer<'_> {
        fn drop(&mut self) {
            self.latency.observe(self.started.elapsed());
        }
    }

    fn r2o_log_raw_stats(raw: Option<&RawSocket>) {
        if let Some(raw) = raw {
            let stats = raw.send_stats();
            eprintln!(
                "r2o-datapath: сырым сокетом отправлено {}, ошибок {} (из них сокет полон {})",
                stats.sent, stats.errors, stats.busy
            );
        }
    }

    fn r2o_log_udp_follow_stats(follow: &R2oUdpFollowTable, route_notifications: u64) {
        let stats = follow.r2o_stats();
        eprintln!(
            "r2o-datapath: UDP переиздание: отказано потоков {}, сокет полон {} раз, очередь отложенных полна {} раз; уведомлений о правилах/маршрутах {}",
            stats.refused, stats.busy, stats.queue_full, route_notifications
        );
    }

    fn r2o_log_flow_table_stats(tcp_sessions: &TcpSessions, udp_sessions: &R2oUdpSessions) {
        let udp_stats = udp_sessions.stats();
        eprintln!(
            "r2o-datapath: TCP-потоки {} из {} (отказов {}), UDP-потоки {} из {} (отказов {})",
            tcp_sessions.len(),
            tcp_sessions.r2o_tcp_flow_capacity(),
            tcp_sessions.r2o_tcp_flow_refusals(),
            udp_stats.flows,
            udp_stats.capacity,
            udp_stats.refusals
        );
    }

    fn r2o_log_scheduler_stats(scheduled: &ScheduledQueue) {
        eprintln!(
            "r2o-datapath: в очереди отправки {}, отказов расписания {}",
            scheduled.len(),
            scheduled.refusals()
        );
    }

    fn r2o_log_capture_stats(tcp_sessions: &TcpSessions) {
        let capture_stats = tcp_sessions.r2o_tcp_capture_stats();
        eprintln!(
            "r2o-datapath: снимки TLS/TCP: завершено {}, отклонено {}, истекло {}, отказов ёмкости {}",
            capture_stats.tls_completed,
            capture_stats.tls_rejected,
            capture_stats.tls_expired,
            capture_stats.tls_full
        );
    }

    fn r2o_log_http80_stats(holding: &HoldTable) {
        let stats = holding.r2o_http80_stats();
        if stats.requests != 0
            || stats.injections != 0
            || stats.untracked != 0
            || stats.unparsed != 0
            || stats.later != 0
        {
            eprintln!(
                "r2o-datapath: HTTP: запросов {}, вставок провайдера {}, потоков вытеснено {}; \
                 не разобрать, пакетов клиента: поток без SYN {}, не целый запрос {}, \
                 после первой нагрузки потока {}",
                stats.requests,
                stats.injections,
                stats.evicted,
                stats.untracked,
                stats.unparsed,
                stats.later
            );
        }
    }

    fn r2o_plan_stats_line(
        applied: u64,
        done: u64,
        emitted: u64,
        deferred: u64,
        immediate: u64,
        late: u64,
        damaged: u64,
        stale: u64,
        lost: u64,
    ) -> String {
        format!(
            "r2o-datapath: план подготовлен {applied}, ДОИСПОЛНЕН {done}, выпущено {emitted}, отложено {deferred} (сразу {immediate}, из очереди {late}), потоков испорчено {damaged}, отложенных протухло {stale}, уведомлений потеряно {lost}"
        )
    }

    fn r2o_log_plan_stats(tcp_sessions: &TcpSessions, raw: Option<&RawSocket>) {
        let emitted = raw.map_or(0, |raw| raw.send_stats().sent);
        let late = R2O_EMITTED_LATE.load(Ordering::Relaxed);
        let immediate = emitted.saturating_sub(late);
        eprintln!(
            "{}",
            r2o_plan_stats_line(
                tcp_sessions.session_applied(),
                tcp_sessions.session_done(),
                emitted,
                R2O_DEFERRED.load(Ordering::Relaxed),
                immediate,
                late,
                tcp_sessions.session_damaged(),
                R2O_STALE_DEFERRED.load(Ordering::Relaxed),
                tcp_sessions.session_sent_lost(),
            )
        );
    }

    fn r2o_hold_ownership_line(owned: u64, resent: u64, fail: u64) -> String {
        format!(
            "r2o-datapath: владение приветствием: взято у ядра={owned} возвращено на провод оригиналов={resent} не возвращено={fail}"
        )
    }

    fn r2o_log_hold_ownership() {
        eprintln!(
            "{}",
            r2o_hold_ownership_line(
                R2O_HOLD_OWNED.load(Ordering::Relaxed),
                R2O_HOLD_RESENT.load(Ordering::Relaxed),
                R2O_HOLD_RESEND_FAIL.load(Ordering::Relaxed),
            )
        );
    }

    fn r2o_log_nat_stats(gate: &R2oConntrackGate) {
        let (ok, miss, none, retried) = gate.nat_stats();
        eprintln!(
            "r2o-datapath: поток ведётся conntrack: да {ok}, нет {miss}, таблицы нет {none}, спасла перепроверка {retried}"
        );
    }

    /// C `routes_refresh` (`d2kd.c:300-368`): печать переходов и quiet-строки
    /// смен не чаще раза в 600 с.
    /// C `cap_refresh`: после adopt egress MTU — grow sched → send_maxlen →
    /// greet. Ошибка роста оставляет контроллеру прежний предел.
    fn r2o_apply_route_maxlen(
        maxlen: usize,
        grow: impl FnOnce(usize) -> i32,
        set_name_maxlen: impl FnOnce(usize),
        greet: impl FnOnce(usize) -> io::Result<()>,
    ) -> io::Result<bool> {
        if grow(maxlen) < 0 {
            return Ok(false);
        }
        set_name_maxlen(maxlen);
        greet(maxlen)?;
        Ok(true)
    }

    /// C main `poll`: extra fd готов, если POLLIN/POLLERR/POLLHUP.
    /// `rseq++` без насыщения; переполнение
    /// u64 заворачивается, отдельного DROP/счётчика в C нет.
    fn r2o_next_udp_receive_seq(sequence: u64) -> u64 {
        sequence.wrapping_add(1)
    }

    fn r2o_poll_extra_ready(revents: &[libc::c_short], index: Option<usize>) -> bool {
        index.is_some_and(|index| {
            revents.get(index).is_some_and(|revents| {
                revents & (libc::POLLIN | libc::POLLERR | libc::POLLHUP) != 0
            })
        })
    }

    fn r2o_log_routes_refresh(
        log: &mut R2oRoutesRefreshLog,
        gate: &R2oRouteGate,
        status: &R2oRouteRefreshStatus,
        now: Instant,
    ) {
        for change in log.r2o_observe(status, now) {
            if let R2oRoutesChange::Changed { changes } = change {
                let rules = gate.r2o_describe_rules(512);
                let oifs4 = gate.r2o_describe_default_ifindices(R2oRouteFamily::Ipv4, 128);
                let oifs6 = gate.r2o_describe_default_ifindices(R2oRouteFamily::Ipv6, 128);
                eprintln!(
                    "r2o-datapath: {}; разрешены политикой: {}",
                    r2o_routes_quiet_line(&rules, &oifs4, &oifs6, changes),
                    gate.r2o_describe_policy()
                );
            } else if let Some(line) = r2o_routes_change_line(change, status.first_error.as_deref())
            {
                eprintln!("r2o-datapath: {line}");
            }
        }
    }

    fn r2o_log_routed_stats(routed_flows: u64, scope: &RouteScopeStats, keenetic: bool) {
        eprintln!(
            "r2o-datapath: с запуска пропущено по маршрутизации: потоков {routed_flows}, пакетов {}; записей о передаче UDP ядру {}",
            scope.total,
            R2O_UDP_MARKED_KEPT.load(Ordering::Relaxed)
        );
        if keenetic {
            eprintln!(
                "r2o-datapath: причины пропуска пакетов с запуска: вне политики {}, другой выход {}, метка маршрутизации {}, ранее исключённый поток {}",
                scope.policy, scope.egress, scope.marked, scope.known_flow
            );
        }
    }

    fn r2o_log_plan_table_stats(name_plans: &NamePlans) {
        eprintln!(
            "r2o-datapath: отказов по форме приветствия {}",
            name_plans.r2o_shape_misses()
        );
        eprintln!(
            "r2o-datapath: планов по целям {} из {}",
            name_plans.r2o_plan_count(),
            name_plans.r2o_plan_capacity()
        );
    }

    fn r2o_log_hold_stats(holding: &HoldTable) {
        let stats = holding.r2o_hold_stats();
        eprintln!(
            "r2o-datapath: составной вход: начато={} собрано={} отпущено={} таймаутов={} (пакетов в них={}) по смене плана={} по сбросу={} добавлено к голове={} несовместимых={} с другой стороны={} отказов ёмкости={} ожидающих пакетов={}",
            stats.started,
            stats.ready,
            stats.released,
            stats.timed_out,
            stats.timed_out_packets,
            stats.plan_changed,
            stats.dropped_all,
            stats.joined,
            stats.mismatched,
            stats.sided,
            stats.full,
            stats.pending
        );
    }

    fn r2o_log_early_tcp_stats(early: &EarlyTcpTable) {
        let stats: EarlyTcpStats = early.stats();
        eprintln!(
            "r2o-datapath: ранний TCP-preflight: удержано={} освобождено={} таймаутов={} дублей={} отменено={} нет_кандидата={} ёмкость={} имён_DNS={} запросов_DNS={} ответов_DNS={} отказов_DNS={}",
            stats.held,
            stats.released,
            stats.timed_out,
            stats.duplicates,
            stats.cancelled,
            stats.no_candidate,
            stats.full,
            stats.dns_names,
            stats.dns_queries,
            stats.dns_answers,
            stats.dns_rejected
        );
    }

    fn r2o_log_payload_stats(tcp_sessions: &TcpSessions) {
        let payload_stats = tcp_sessions.r2o_tcp_payload_stats();
        eprintln!(
            "r2o-datapath: нагрузка мимо приветствия: обратная {}, после приветствия {}, за окном {}, не приветствие {} (первый байт {:#04x})",
            payload_stats.reverse,
            payload_stats.after_hello,
            payload_stats.late,
            payload_stats.not_hello,
            payload_stats.last_first_byte
        );
        eprintln!(
            "r2o-datapath: имя ClientHello в следующем сегменте: {}",
            payload_stats.sni_next_seg
        );
    }

    fn r2o_log_session_stats(tcp_sessions: &TcpSessions, udp_sessions: &R2oUdpSessions) {
        eprintln!(
            "r2o-datapath: ответ невидим очереди: {} из {} TCP-потоков с приветствием",
            tcp_sessions.r2o_reply_hidden(),
            tcp_sessions.r2o_tcp_hello_flows()
        );
        eprintln!(
            "r2o-datapath: распознано TCP ClientHello {}, из них с именем {}",
            tcp_sessions.r2o_tcp_hellos_all(),
            tcp_sessions.r2o_tcp_hellos_with_sni()
        );
        // C `print_stats` печатает `d2k_session_hellos/with_sni`: TCP+QUIC,
        // включая зонды контроллера.
        eprintln!(
            "r2o-datapath: узнано приветствий {}, из них с именем {}",
            r2o_datapath::engine::r2o_session_hellos(tcp_sessions, udp_sessions),
            r2o_datapath::engine::r2o_session_with_sni(tcp_sessions, udp_sessions)
        );
        eprintln!(
            "r2o-datapath: снято чужих сбросов {}",
            tcp_sessions.r2o_tcp_rst_dropped()
        );
        let http_stats = tcp_sessions.r2o_http_keepalive_stats();
        if http_stats.later != 0 || http_stats.unaligned != 0 || http_stats.open_end != 0 {
            eprintln!(
                "r2o-datapath: HTTP с постоянным соединением: следующих запросов распознано {}, границ потеряно или пересечено {}, концов запроса неизвестно {}",
                http_stats.later, http_stats.unaligned, http_stats.open_end
            );
        }
    }

    thread_local! {
        // Аргументы семейного обработчика в режиме --both. Каждый поток
        // проходит тот же разбор и тот же движок, что и одиночный процесс;
        // общими остаются только код и сигнал остановки.
        static R2O_THREAD_ARGUMENTS: RefCell<Option<Vec<String>>> = const { RefCell::new(None) };
    }

    fn r2o_thread_arguments() -> Vec<String> {
        R2O_THREAD_ARGUMENTS
            .with(|arguments| arguments.borrow().clone())
            .unwrap_or_else(|| std::env::args().skip(1).collect())
    }

    /// Разобрать общие аргументы `--both` и собрать независимые наборы для
    /// каждого семейства. Чистая функция: её проверяют unit-тесты, а потоки
    /// получают уже готовые аргументы.
    fn r2o_both_family_arguments(
        arguments: &[String],
    ) -> Result<Vec<(&'static str, Vec<String>)>, String> {
        let mut common = Vec::new();
        let mut queue4 = None;
        let mut queue6 = None;
        let mut control4 = None;
        let mut control6 = None;
        let mut cursor = 0;
        while cursor < arguments.len() {
            let option = arguments[cursor].as_str();
            cursor += 1;
            let mut next = |name: &str| -> Result<String, String> {
                let value = arguments
                    .get(cursor)
                    .ok_or_else(|| format!("{name} требует значение"))?;
                cursor += 1;
                Ok(value.clone())
            };
            match option {
                "--both" => {}
                "--queue4" => queue4 = Some(next("--queue4")?),
                "--queue6" => queue6 = Some(next("--queue6")?),
                "--control4" => control4 = Some(next("--control4")?),
                "--control6" => control6 = Some(next("--control6")?),
                "--queue" | "--control" | "--family" => {
                    return Err(format!(
                        "{option} несовместим с --both; используйте --queue4/--queue6 и --control4/--control6"
                    ));
                }
                _ => common.push(option.to_owned()),
            }
        }
        let mut jobs = Vec::new();
        if let Some(queue) = queue4 {
            let mut family = common.clone();
            family.extend(["--family".into(), "ipv4".into(), "--queue".into(), queue]);
            if let Some(control) = control4 {
                family.extend(["--control".into(), control]);
            }
            jobs.push(("IPv4", family));
        }
        if let Some(queue) = queue6 {
            let mut family = common.clone();
            family.extend(["--family".into(), "ipv6".into(), "--queue".into(), queue]);
            if let Some(control) = control6 {
                family.extend(["--control".into(), control]);
            }
            jobs.push(("IPv6", family));
        }
        if jobs.is_empty() {
            return Err("--both требует --queue4 и/или --queue6".into());
        }
        Ok(jobs)
    }

    fn run_both(arguments: &[String]) -> Result<(), Box<dyn Error>> {
        let jobs = r2o_both_family_arguments(arguments).map_err(|error| invalid(error))?;
        let handles: Vec<_> = jobs
            .into_iter()
            .map(|(name, arguments)| {
                std::thread::spawn(move || {
                    R2O_THREAD_ARGUMENTS.with(|slot| {
                        *slot.borrow_mut() = Some(arguments);
                    });
                    let result = run().map_err(|error| error.to_string());
                    (name, result)
                })
            })
            .collect();
        let mut succeeded = 0_usize;
        let mut first_error = None;
        for handle in handles {
            match handle.join() {
                Ok((name, Ok(()))) => {
                    succeeded += 1;
                    eprintln!("r2o-datapath: обработчик {name} остановлен штатно");
                }
                Ok((name, Err(error))) => {
                    eprintln!("r2o-datapath: обработчик {name} отказал: {error}");
                    if first_error.is_none() {
                        first_error = Some(format!("{name}: {error}"));
                    }
                }
                Err(_) => {
                    if first_error.is_none() {
                        first_error = Some("семейный обработчик паниковал".into());
                    }
                }
            }
        }
        if succeeded == 0 {
            Err(first_error
                .unwrap_or_else(|| "оба семейных обработчика завершились".into())
                .into())
        } else {
            Ok(())
        }
    }

    /// C `offline_self_check` (`d2kd.c:1118-1123`): wire-версия и
    /// SHA-256("abc") должны совпасть с эталоном.
    fn offline_self_check() -> Result<(), String> {
        const R2O_RUNTIME_WIRE: u16 = 48;
        const WANT: [u8; 32] = [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
            0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
            0xf2, 0x00, 0x15, 0xad,
        ];
        if PROTOCOL_VERSION != R2O_RUNTIME_WIRE {
            return Err(format!(
                "wire-версия {PROTOCOL_VERSION} не совпала с {R2O_RUNTIME_WIRE}"
            ));
        }
        let got = Sha256::digest(b"abc");
        if got.as_slice() != WANT {
            return Err("SHA-256(\"abc\") не совпал с эталоном".into());
        }
        Ok(())
    }

    fn runtime_preflight(args: &[String]) -> Result<(), Box<dyn Error>> {
        let (mode, ipv6) = match args {
            [mode, ipv6]
                if matches!(mode.as_str(), "apply" | "observe")
                    && matches!(ipv6.as_str(), "0" | "1") =>
            {
                (mode, ipv6 == "1")
            }
            _ => return Err(invalid("нужны --runtime-preflight apply|observe 0|1")),
        };
        QueueSocket::check_kernel().map_err(|error| invalid(format!("NFQUEUE: {error}")))?;
        if !R2oConntrackClient::open_unprobed().is_some_and(|mut socket| socket.r2o_probe(200)) {
            return Err(invalid("conntrack: ядро не подтвердило запрос ctnetlink"));
        }
        if mode == "apply" {
            RawSocket::open(libc::AF_INET, 1, None)
                .map_err(|error| invalid(format!("IPv4 raw socket: {error}")))?;
            if ipv6 {
                RawSocket::open(libc::AF_INET6, 1, None)
                    .map_err(|error| invalid(format!("IPv6 raw socket: {error}")))?;
            }
        }
        println!("r2o-datapath: ядро подтвердило NFQUEUE и conntrack");
        Ok(())
    }

    // Один набор селекторов для обеих таблиц NAT. Фильтры и их приоритет
    // совпадают с запуском очередей, включая ONLY_MARK=none и маски.
    fn telegram_marks() -> Result<(), Box<dyn Error>> {
        use r2o_datapath::platform::PolicyMonitor;

        if let Some(value) = std::env::var_os("ONLY_MARK").filter(|s| !s.is_empty()) {
            let manual = value
                .to_str()
                .ok_or_else(|| invalid("неверная метка ONLY_MARK"))?;
            if manual.starts_with('/') {
                return Err(invalid("неверная метка ONLY_MARK"));
            }
            let policy = parse_only_mark(manual)?;
            if !policy.found {
                println!("none");
            } else if policy.mask == u32::MAX {
                println!("{:#x}", policy.mark);
            } else {
                println!("{:#x}/{:#x}", policy.mark, policy.mask);
            }
            return Ok(());
        }
        let mut policies =
            PolicyMonitor::configured().ok_or_else(|| invalid("не задана политика Keenetic"))?;
        let marks = policies.refresh();
        if marks.is_empty() {
            println!("none");
        } else {
            for mark in marks.iter() {
                println!("{mark:#x}");
            }
        }
        Ok(())
    }

    pub fn run() -> Result<(), Box<dyn Error>> {
        let arguments = r2o_thread_arguments();
        if arguments.first().is_some_and(|arg| arg == "--platform") {
            if arguments[1..] == ["telegram-marks"] {
                return telegram_marks();
            }
            return r2o_datapath::platform::cli(&arguments[1..]).map_err(Into::into);
        }
        if arguments
            .first()
            .is_some_and(|arg| arg == "--runtime-preflight")
        {
            return runtime_preflight(&arguments[1..]);
        }
        if arguments
            .iter()
            .any(|argument| argument == "--help" || argument == "-h")
        {
            print_help();
            return Ok(());
        }
        if arguments
            .iter()
            .any(|argument| argument == "--version" || argument == "-V")
        {
            println!("r2o-datapath release={RELEASE_ID} wire={PROTOCOL_VERSION}");
            return Ok(());
        }
        if arguments
            .iter()
            .any(|argument| argument == "--offline-self-check")
        {
            return offline_self_check().map_err(|error| error.into());
        }
        if arguments.iter().any(|argument| argument == "--both") {
            return run_both(&arguments);
        }
        let options = parse_options(&arguments)?;
        if let Some(path) = options.log_path.as_deref()
            && let Err(error) = r2o_install_log(path)
        {
            return Err(invalid(format!(
                "не открыть журнал {}: {error}",
                path.display()
            )));
        }
        let plan = load_plan(&options)?;
        let mode = if options.mode == RuntimeMode::Observe {
            "observe"
        } else if options.controller_only {
            "controller-only"
        } else if plan.qsplit != 0 {
            "quicsplit"
        } else if plan.qdeny != 0 {
            "quicdeny"
        } else if plan.transport == 6 {
            "tcp"
        } else if plan.proto == PROTO_VOICE {
            "voice"
        } else {
            "udplen"
        };
        if options.check_only {
            println!(
                "план {}: формат исправен, режим {mode}",
                options.plan_path.display()
            );
            return Ok(());
        }
        let send_maxlen = if options.mode == RuntimeMode::Apply {
            r2o_pick_maxlen(options.interface.as_deref())
        } else {
            0
        };

        let queue = options
            .queue
            .ok_or_else(|| invalid("для запуска NFQUEUE укажите --queue N"))?;
        let raw = if needs_raw_socket(options.mode, &plan, options.control_path.is_some()) {
            if options.mark == 0 {
                return Err(invalid("raw-send требует ненулевую --mark"));
            }
            Some(RawSocket::open(
                i32::from(options.protocol_family),
                options.mark,
                options.interface.as_deref(),
            )?)
        } else {
            None
        };
        let family_name = if options.protocol_family == libc::AF_INET as u16 {
            "IPv4"
        } else {
            "IPv6"
        };
        let mut route_gate = R2oRouteGate::default();
        if let Some(policy) = options.only_mark {
            route_gate.r2o_set_policy(Some(policy));
            if policy.found {
                eprintln!(
                    "r2o-datapath: обслуживаю только метку политики 0x{:x}/0x{:x}",
                    policy.mark, policy.mask
                );
            } else {
                eprintln!(
                    "r2o-datapath: выбранная политика не найдена, клиентские потоки пропускаю ядру"
                );
            }
        }
        let router_runtime = std::env::var("R2O_PLATFORM_RUNTIME").as_deref() == Ok("1");
        let keenetic_runtime = router_runtime && r2o_datapath::platform::is_keenetic();
        let mut policies = if keenetic_runtime && options.only_mark.is_none() {
            r2o_datapath::platform::PolicyMonitor::configured()
        } else {
            None
        };
        if let Some(policy) = policies.as_mut() {
            route_gate.set_keenetic_marks(policy.refresh());
        }
        let raw_mark = options.mark;
        let check_effective_routes =
            router_runtime && r2o_datapath::platform::checks_effective_routes();
        let route_family = if options.protocol_family == libc::AF_INET6 as u16 {
            R2oRouteFamily::Ipv6
        } else {
            R2oRouteFamily::Ipv4
        };
        let measure_mark = std::env::var("MEASURE_MARK")
            .ok()
            .and_then(|mark| parse_mark(&mark))
            .unwrap_or(0);
        let mut route_context_reported = false;
        let new_route_monitor = move || {
            if keenetic_runtime {
                R2oRouteMonitor::for_keenetic_egress(raw_mark)
            } else {
                R2oRouteMonitor::default()
            }
        };
        let mut route_monitor = new_route_monitor();
        let mut route_watch_notifications = 0_u64;
        let mut routes_log = R2oRoutesRefreshLog::default();
        let watch_routes = match route_monitor.r2o_open_watch() {
            Ok(()) => true,
            Err(error) => {
                eprintln!(
                    "r2o-datapath: уведомления rtnetlink недоступны ({error}); оставляю опрос раз в 30 секунд"
                );
                false
            }
        };
        if (raw.is_some() || router_runtime && options.protocol_family == libc::AF_INET as u16)
            && let Err(error) = route_monitor.r2o_watch_platform()
        {
            eprintln!("r2o-platform: неполная подписка на события сети: {error}");
        }
        let (_, route_status) = route_monitor.r2o_refresh_with_status(&mut route_gate);
        r2o_log_routes_refresh(&mut routes_log, &route_gate, &route_status, Instant::now());
        enum RouteRequest {
            Refresh(u64),
            Check(u64, R2oRouteCheck),
            ClientTls(r2o_datapath::client_tls::ClientTlsSignal),
        }
        let (route_requests, route_request_rx) = std::sync::mpsc::sync_channel(16);
        let (send_route_snapshot, route_snapshots) = std::sync::mpsc::channel();
        let (send_route_check, route_checks) = std::sync::mpsc::sync_channel(16);
        let (send_client_path, client_paths) = std::sync::mpsc::sync_channel(1);
        let mut client_route_watch_healthy = watch_routes;
        let mut client_path_pending = false;
        let mut next_client_lookup = Instant::now();
        let mut worker_gate = route_gate.clone();
        std::thread::Builder::new()
            .name("r2o-rtnetlink".into())
            .spawn(move || {
                let mut monitor = new_route_monitor();
                while let Ok(request) = route_request_rx.recv() {
                    match request {
                        RouteRequest::Refresh(generation) => {
                            let (_, mut status) = monitor.r2o_refresh_with_status(&mut worker_gate);
                            if let Some(policy) = policies.as_mut() {
                                status.changed |= worker_gate.set_keenetic_marks(policy.refresh());
                            }
                            if send_route_snapshot
                                .send((generation, worker_gate.clone(), status))
                                .is_err()
                            {
                                break;
                            }
                        }
                        RouteRequest::Check(generation, query) => {
                            let result = monitor.r2o_check_effective_route(query);
                            if send_route_check.send((generation, query, result)).is_err() {
                                break;
                            }
                        }
                        RouteRequest::ClientTls(mut signal) => {
                            if let Some(route) = signal.route {
                                signal.event.path =
                                    monitor.r2o_client_verifier_path(&worker_gate, route);
                            }
                            if send_client_path.send(signal).is_err() {
                                break;
                            }
                        }
                    }
                }
            })?;
        if let (Some(raw), Some(ifindices)) = (raw.as_ref(), route_gate.r2o_egress_ifindices())
            && let Some(maxlen) = raw.r2o_adopt_egress(&ifindices)
        {
            eprintln!(
                "r2o-datapath: предел посылки {} байт выбран по MTU выходного маршрута",
                maxlen
            );
        }
        let effective_send_maxlen = raw.as_ref().map_or(send_maxlen, RawSocket::maxlen);
        if effective_send_maxlen != 0 && plan.max_emit() > effective_send_maxlen {
            return Err(invalid(format!(
                "план требует посылку до {} байт, а общий предел равен {}",
                plan.max_emit(),
                effective_send_maxlen
            )));
        }
        let mut control = options
            .control_path
            .as_ref()
            .map(|path| {
                ControlServer::open_with_profile(
                    path,
                    raw.as_ref()
                        .map_or(u16::MAX as u32, |raw| raw.maxlen() as u32),
                    options.control_wire,
                    &options.control_release_id,
                )
            })
            .transpose()?;
        let mut r2o_snapshot_control = options
            .control_path
            .as_ref()
            .map(|path| r2o_core::control::r2o_snapshot_socket_path(path))
            .map(|path| ControlServer::open(path, u16::MAX as u32))
            .transpose()?;
        let mut name_plans = NamePlans::with_capacity(options.flow_capacity.slots());
        if let Some(state) =
            std::env::var_os("STATE_DIR").or_else(|| std::env::var_os("R2O_META_STATE_DIR"))
        {
            name_plans.set_domain_exclusions(
                r2o_core::cidr::Cidrs::load(std::path::Path::new(&state))?.domains,
            );
        }
        name_plans.r2o_set_send_maxlen(effective_send_maxlen);
        let early_tcp_enabled = std::env::var("R2O_EARLY_TCP_PREFLIGHT").as_deref() == Ok("1")
            && options.mode == RuntimeMode::Apply
            && !options.check_only
            && options.control_wire == r2o_core::control::WireProfile::V48;
        let ipv4_preference = std::env::var("R2O_IPV4_PREFERENCE").as_deref() == Ok("1");
        let mut early_tcp = EarlyTcpTable::new();
        if early_tcp_enabled {
            eprintln!(
                "r2o-datapath: экспериментальный ранний TCP-preflight включён (удержание SYN до {} мс)",
                r2o_datapath::early_tcp::EARLY_SYN_HOLD.as_millis()
            );
        }
        let mut socket = QueueSocket::open(
            queue,
            options.protocol_family,
            options.copy_range,
            options.queue_len,
            options.fail_open,
            options.receive_buffer,
        )?;
        let mut tls_records = r2o_datapath::tls_record_runtime::RecordBackend::new(
            queue,
            options.protocol_family,
            options.receive_buffer,
            options.mode == RuntimeMode::Apply,
        );
        name_plans.set_tls_record_available(tls_records.available());
        let platform_worker = if router_runtime {
            let (owner, port_id) = socket.owner_capability()?;
            r2o_datapath::platform::Worker::start(queue, options.protocol_family, owner, port_id)?
        } else {
            None
        };
        let mut flow_journal = R2oFlowJournal::with_capacity(options.journal_capacity as usize)?;
        let journal_origin = Instant::now();
        let meta_state_dir = std::env::var_os("R2O_META_STATE_DIR").map(std::path::PathBuf::from);
        let mut meta_observed_dns_at = None;
        let journal_origin_ns = r2o_now_ns();
        let mut journal_seen = 0_u64;
        let mut journal_peer_connected = false;
        eprintln!(
            "r2o-datapath: очередь {queue}, {family_name}, режим {mode}, fail-open {}",
            if options.fail_open {
                "включён"
            } else {
                "выключен"
            }
        );

        let packet_type = (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_PACKET as u16;
        let mut batch = vec![0; RECEIVE_CAPACITY];
        let mut borrowed = Vec::with_capacity(5);
        let mut extra_revents = [0; 6];
        let observe_plan = Plan::default();
        // C `s->plan == NULL`: в observe без явного --plan и в controller-only
        // общего плана нет.
        let global_plan_present = options.plan_explicit;
        let mut scheduled = ScheduledQueue::with_limits(options.sched_slots, 65536)?;
        // C `cap_refresh`: предел слота очереди догоняет принятый MTU ДО
        // первого объявления `send_maxlen` контроллеру.
        let initial_slot_size = raw.as_ref().map_or(send_maxlen, RawSocket::maxlen);
        let _ = scheduled.grow_slot_size(initial_slot_size);
        let mut pending_applied = HashMap::<FlowTicket, PendingApplied>::new();
        let mut pending_udp_releases = HashMap::<FlowTicket, PendingUdpRelease>::new();
        let mut holding = HoldTable::default();
        let mut syn_events = HashMap::new();
        let mut tcp_sessions = TcpSessions::try_with_capacity(options.flow_capacity)?;
        let mut conntrack = None;
        let mut ct_up = false;
        let mut ct_told_off = false;
        r2o_ct_probe(&mut conntrack, &mut ct_up, &mut ct_told_off, true);
        let mut conntrack_gate = R2oConntrackGate::with_idle_timeout(
            options.flow_capacity.limit(),
            options.r2o_idle_timeout,
        );
        let mut voice_sessions = R2oVoiceSessions::try_with_capacity(options.flow_capacity)?;
        let mut voice_trial_proofs = R2oVoiceTrialProofs::default();
        let mut quic_sessions = R2oQuicSessions::try_with_capacity(options.flow_capacity)?;
        let mut udp_sessions = R2oUdpSessions::with_capacity(options.flow_capacity)?;
        voice_sessions.r2o_set_idle_timeout(options.r2o_idle_timeout);
        quic_sessions.r2o_set_idle_timeout(options.r2o_idle_timeout);
        udp_sessions.r2o_set_idle_timeout(options.r2o_idle_timeout);
        let mut udp_holds = R2oUdpHoldTable::new();
        let mut udp_deferred_verdicts = R2oUdpDeferredVerdicts::new();
        let mut udp_deferred_resends = R2oUdpDeferredResends::new();
        let mut udp_follow = R2oUdpFollowTable::new();
        let mut udp_receive_seq = 0_u64;
        let mut icmp_guard = R2oIcmpGuard::default();
        let mut next_execution_id = 1_u64;
        let raw_setting = r2o_core::raw_flow::Setting::from_env();
        let raw_reason = raw_setting.reason().or_else(|| {
            if options.control_wire != r2o_core::control::WireProfile::V48 {
                Some("unsupported-wire")
            } else if options.mode != RuntimeMode::Apply {
                Some("observe-mode")
            } else if global_plan_present {
                Some("static-plan")
            } else if control.is_none() {
                Some("no-control")
            } else if raw.is_none() {
                Some("no-raw-socket")
            } else if name_plans.epoch() == [0; 16] {
                Some("no-control-epoch")
            } else {
                None
            }
        });
        let mut opaque_flows = raw_reason
            .is_none()
            .then(|| r2o_datapath::raw_discovery::RawDiscovery::new(name_plans.epoch()))
            .flatten();
        eprintln!(
            "r2o-datapath: RAW TCP requested={} ready={} reason={}",
            raw_setting.requested(),
            opaque_flows.is_some(),
            raw_reason.unwrap_or("ready"),
        );
        let mut next_session_sweep = Instant::now();
        let mut next_stats = options
            .stats_interval
            .map(|interval| Instant::now() + interval);
        let mut nfq_age = NfqLatency::new();
        let mut nfq_health_age = NfqLatency::new();
        let mut nfq_processing = NfqLatency::new();
        let mut nfq_diagnostic_processing = NfqLatency::new();
        let mut next_ctl_stats = Instant::now() + Duration::from_secs(1);
        let diagnostics = std::env::var_os("R2O_META_STATE_DIR")
            .zip(std::env::var_os("R2O_RUNTIME_DIR").or_else(|| std::env::var_os("R2O_RUN_DIR")))
            .map(|(state, run)| {
                (
                    std::path::PathBuf::from(state).join("diagnostics"),
                    std::path::PathBuf::from(run).join(format!(
                        "datapath-health.{}.json",
                        if route_family == R2oRouteFamily::Ipv4 {
                            4
                        } else {
                            6
                        },
                    )),
                )
            });
        let mut next_diagnostics = Instant::now();
        let mut diagnostic_write_failed = false;
        let mut diagnostic_evidence = Evidence::default();
        let mut rpdb_observe_only_packets = 0u64;
        let mut rpdb_checked_packets = [0u64; 4];
        const ROUTE_CHECK_LIMIT: usize = 16;
        const ROUTE_PROOF_TTL: Duration = Duration::from_secs(10);
        let mut route_checks_in_flight = 0usize;
        let mut route_checks_started = 0u64;
        let mut route_checks_deferred = 0u64;
        let mut next_proof_cleanup = Instant::now() + ROUTE_PROOF_TTL;
        let mut effective_routes =
            HashMap::<R2oRouteCheck, (Instant, Option<R2oEffectiveRoute>)>::new();
        let mut rpdb_observe_only_flows: Option<R2oRoutedFlows> = None;
        let mut route_scope = RouteScopeStats::default();
        let nfq_health_enabled =
            control.is_some() && options.control_wire == r2o_core::control::WireProfile::V48;
        let nfq_owner = if nfq_health_enabled {
            std::fs::read_to_string("/proc/net/netfilter/nfnetlink_queue")
                .ok()
                .and_then(|text| r2o_core::control::nfqueue_kernel_entry(&text, queue))
                .map_or(0, |(owner, _)| owner)
        } else {
            0
        };
        let mut routed_flows = R2oRoutedFlows::default();
        let mut last_route_refresh = Instant::now();
        let mut next_route_refresh = last_route_refresh + R2O_ROUTE_REFRESH_INTERVAL;
        let mut route_refresh_pending = false;
        let mut route_generation = 0u64;
        install_signal_handlers()?;
        loop {
            if let Some(path) = options.health_path.as_deref() {
                r2o_write_heartbeat(
                    path,
                    control.as_ref().is_some_and(ControlServer::is_connected),
                );
            }
            let duration_done = options
                .duration
                .is_some_and(|limit| journal_origin.elapsed() >= limit);
            if STOP.load(Ordering::Relaxed) || duration_done {
                if STOP.load(Ordering::Relaxed) {
                    eprintln!("r2o-datapath: завершение по сигналу, освобождаю удержанные пакеты");
                } else {
                    eprintln!(
                        "r2o-datapath: завершение по --duration, освобождаю удержанные пакеты"
                    );
                }
                drain_queued(&mut socket, &mut batch, packet_type);
                let early_released = early_tcp.flush();
                release_accepting(&mut socket, &early_released);
                let released = holding.flush(Instant::now(), name_plans.revision(), true);
                r2o_report_incomplete_captures(
                    &mut holding,
                    &tcp_sessions,
                    &mut control,
                    &mut flow_journal,
                    &journal_origin,
                );
                r2o_flush_owned_hold_releases(&mut holding, &mut tcp_sessions, raw.as_ref());
                release_accepting(&mut socket, &released);
                r2o_drain_scheduled_shutdown(
                    &mut socket,
                    raw.as_ref(),
                    &mut scheduled,
                    &mut pending_applied,
                    &mut pending_udp_releases,
                    &mut udp_follow,
                    &mut udp_deferred_verdicts,
                    &mut udp_deferred_resends,
                    &mut tcp_sessions,
                    &mut udp_sessions,
                    &mut holding,
                    &mut flow_journal,
                    &journal_origin,
                );
                for (ticket, pending) in pending_udp_releases.drain() {
                    scheduled.cancel(ticket);
                    r2o_cancel_delayed_udp_batch(
                        &mut socket,
                        &mut udp_follow,
                        &mut udp_deferred_verdicts,
                        &mut udp_deferred_resends,
                        pending,
                    );
                }
                let shutdown_at_ns = journal_timestamp(&journal_origin);
                for (ticket, pending) in pending_applied.drain() {
                    scheduled.cancel(ticket);
                    let damaged = r2o_fail_pending_applied(
                        &mut tcp_sessions,
                        &mut flow_journal,
                        shutdown_at_ns,
                        &pending,
                        r2o_datapath::flow_journal::R2O_JOURNAL_REFUSE_QUEUE,
                    );
                    if damaged {
                        r2o_release_damaged_tcp_hold(
                            &mut socket,
                            raw.as_ref(),
                            &mut holding,
                            &mut tcp_sessions,
                            pending.r2o_tcp_packet.as_deref(),
                        );
                    }
                    if let Some(packet) = pending.r2o_udp_packet.as_deref() {
                        udp_sessions.r2o_note_execution_failure(
                            packet,
                            pending.r2o_sends_done,
                            pending.payload_on_wire,
                            pending.original_spent,
                            pending.original_taken,
                        );
                    }
                }
                r2o_release_udp_batches(
                    &mut socket,
                    raw.as_ref(),
                    &route_gate,
                    options.probe_mark,
                    Instant::now(),
                    &mut udp_follow,
                    0,
                    udp_holds.r2o_drain(),
                );
                release_accepting(&mut socket, &udp_deferred_verdicts.r2o_drain_accept());
                release_accepting(&mut socket, &udp_deferred_resends.r2o_drain_accept());
                eprintln!(
                    "r2o-datapath: журнал потоков: {} записей, всего {}, вытеснено {}",
                    flow_journal.count(),
                    flow_journal.added(),
                    flow_journal.dropped()
                );
                r2o_log_process_stats(&journal_origin, Instant::now());
                eprintln!("r2o-datapath: потеряно ядром {}", socket.lost_packets());
                r2o_log_queue_stats(&socket);
                r2o_log_flow_table_stats(&tcp_sessions, &udp_sessions);
                r2o_log_scheduler_stats(&scheduled);
                r2o_log_session_stats(&tcp_sessions, &udp_sessions);
                r2o_log_reason_stats();
                r2o_log_payload_stats(&tcp_sessions);
                r2o_log_capture_stats(&tcp_sessions);
                r2o_log_hold_stats(&holding);
                r2o_log_early_tcp_stats(&early_tcp);
                r2o_log_http80_stats(&holding);
                r2o_log_plan_stats(&tcp_sessions, raw.as_ref());
                r2o_log_hold_ownership();
                r2o_log_nat_stats(&conntrack_gate);
                r2o_log_routed_stats(routed_flows.routed_flows(), &route_scope, keenetic_runtime);
                r2o_log_plan_table_stats(&name_plans);
                r2o_log_raw_stats(raw.as_ref());
                if raw.is_some() {
                    r2o_log_udp_follow_stats(&udp_follow, route_watch_notifications);
                }
                if let Some(line) = icmp_guard.r2o_stats_line() {
                    eprintln!("r2o-datapath: {line}");
                }
                r2o_print_journal(&flow_journal, journal_origin_ns);
                return Ok(());
            }
            name_plans.r2o_set_send_maxlen(raw.as_ref().map_or(send_maxlen, RawSocket::maxlen));
            let now = Instant::now();
            if let Some((dir, output)) = &diagnostics
                && now >= next_diagnostics
            {
                next_diagnostics = now + Duration::from_secs(5);
                diagnostic_evidence
                    .set_enabled(dir.join("enabled").is_file() && !dir.join("paused").is_file());
                if diagnostic_evidence.enabled() {
                    let stats = socket.stats();
                    let udp_stats = udp_sessions.stats();
                    let start_ticks = r2o_proc_start_ticks();
                    let _ = r2o_core::memory_diagnostics::publish(
                        &output.with_extension("memory"),
                        start_ticks,
                    );
                    let default_egress =
                        route_gate.r2o_describe_default_ifindices(route_family, 128);
                    let raw_inactive_reason = raw_reason.or_else(|| {
                        (!control.as_ref().is_some_and(ControlServer::is_connected))
                            .then_some("controller-disconnected")
                    });
                    let processing = if next_stats.is_some() {
                        &nfq_processing
                    } else {
                        &nfq_diagnostic_processing
                    };
                    let mut health = serde_json::json!({
                        "pid": std::process::id(),
                        "start_ticks": start_ticks,
                        "family": if route_family == R2oRouteFamily::Ipv4 { 4 } else { 6 },
                        "captured_at_ms": SystemTime::now().duration_since(UNIX_EPOCH).ok().map(|time| time.as_millis()),
                        "boot_monotonic_ns": r2o_now_ns(),
                        "queue": queue,
                        "flows": tcp_sessions.len() + udp_stats.flows,
                        "tcp_flows": tcp_sessions.len(),
                        "udp_flows": udp_stats.flows,
                        "memory_tables": {
                            "TCP": tcp_sessions.diagnostic_capacity(),
                            "UDP": udp_sessions.diagnostic_capacity(),
                            "QUIC": quic_sessions.diagnostic_capacity(),
                            "conntrack": conntrack_gate.diagnostic_capacity(),
                            "RPDB": [effective_routes.len(), effective_routes.capacity()],
                            "pending-applied": [pending_applied.len(), pending_applied.capacity()],
                            "pending-udp": [pending_udp_releases.len(), pending_udp_releases.capacity()],
                        },
                        "table_slot_bytes_lower_bound": {
                            "TCP": tcp_sessions.diagnostic_slot_bytes(),
                            "UDP": udp_sessions.diagnostic_slot_bytes(),
                            "QUIC": quic_sessions.diagnostic_slot_bytes(),
                            "conntrack": conntrack_gate.diagnostic_slot_bytes(),
                            "RPDB": r2o_datapath::diagnostic_map_slot_bytes(&effective_routes),
                            "pending-applied": r2o_datapath::diagnostic_map_slot_bytes(&pending_applied),
                            "pending-udp": r2o_datapath::diagnostic_map_slot_bytes(&pending_udp_releases),
                        },
                        "journal_entries": flow_journal.count(),
                        "flow_evidence": diagnostic_evidence.snapshot(&flow_journal, r2o_now_ns()),
                        "route_monitor": {
                            "default_egress": default_egress,
                            "fwmark_selectors": route_gate.r2o_rule_count(route_family),
                            "updates": route_watch_notifications,
                            "effective_lookup_enabled": check_effective_routes,
                            "configuration_is_flow_proof": false,
                        },
                        "raw_discovery_active": raw_inactive_reason.is_none(),
                        "raw_discovery": {
                            "requested": raw_setting.requested(),
                            "active": raw_inactive_reason.is_none(),
                            "reason": raw_inactive_reason,
                        },
                        "kernel_receive_losses": socket.lost_packets(),
                        "conntrack_netlink_up": ct_up,
                        "nfqueue": {
                            "packets": stats.packets, "bytes": stats.bytes,
                            "accepted": stats.accepted, "dropped": stats.dropped,
                            "drop_verdicts": stats.dropped,
                            "no_payload": stats.no_payload, "no_header": stats.no_header,
                            "truncated": stats.truncated, "receive_errors": stats.receive_errors,
                            "verdict_failures": stats.verdict_failures,
                            "timing": {
                                "handler_samples": processing.samples,
                                "handler_p95_us_upper_bound": processing.upper_micros(20),
                                "handler_p99_us_upper_bound": processing.upper_micros(100),
                                "handler_status": if processing.samples == 0 { "no_samples" } else { "ok" },
                                "handler_sample_stride": if next_stats.is_some() { 1 } else { 64 },
                                "queue_age_samples": nfq_health_age.samples,
                                "queue_age_p95_us_upper_bound": nfq_health_age.upper_micros(20),
                                "queue_age_status": if !nfq_health_enabled { "unsupported" } else if nfq_health_age.samples == 0 { "no_samples" } else { "ok" },
                            },
                        },
                        "control": control.as_ref().map(|control| serde_json::json!({
                            "connected": control.is_connected(),
                            "sent_frames": control.sent_events(),
                            "dropped_frames": control.dropped_events(),
                            "pending_output": control.r2o_has_pending_output(),
                            "discovery_events": control.discovery_events(),
                        })),
                        "rpdb_observe_only_packets": rpdb_observe_only_packets,
                        "rpdb_effective_routes": {
                            "equivalent_packets": rpdb_checked_packets[0],
                            "different_packets": rpdb_checked_packets[1],
                            "unavailable_packets": rpdb_checked_packets[2],
                            "pending_packets": rpdb_checked_packets[3],
                            "checks_started": route_checks_started,
                            "checks_in_flight": route_checks_in_flight,
                            "checks_deferred_packets": route_checks_deferred,
                            "cache_entries": effective_routes.len(),
                            "cache_capacity": effective_routes.capacity(),
                            "observe_only_flow_keys": rpdb_observe_only_flows.as_ref().map_or(0, R2oRoutedFlows::len),
                            "observe_only_capacity": rpdb_observe_only_flows.as_ref().map_or(0, R2oRoutedFlows::capacity),
                        },
                        "route_scope_packets_skipped": route_scope.total,
                        "process_packet_skip_reasons": r2o_datapath::reason_stats::reason_snapshot(),
                    });
                    if keenetic_runtime {
                        use r2o_datapath::flow_journal::R2oFlowJournalKind;

                        let (tracked, missing, table_missing, retried) = conntrack_gate.nat_stats();
                        let mut journal_counts = [0_u32; 5];
                        for entry in flow_journal.iter() {
                            let index = match entry.kind {
                                R2oFlowJournalKind::PlanApplied => 0,
                                R2oFlowJournalKind::PlanDone => 1,
                                R2oFlowJournalKind::PlanRefused => 2,
                                R2oFlowJournalKind::PlanUnsent => 3,
                                R2oFlowJournalKind::PlanDamaged => 4,
                                _ => continue,
                            };
                            journal_counts[index] += 1;
                        }
                        let [prepared, done, refused, unsent, damaged] = journal_counts;
                        health["keenetic"] = serde_json::json!({
                            "route_scope": route_scope.diagnostics(&route_gate, &default_egress, routed_flows.routed_flows()),
                            "socket_marks": {
                                "raw": raw_mark, "probe": options.probe_mark, "measure": measure_mark,
                            },
                            "conntrack_plan_checks": {
                                "tracked": tracked, "missing": missing,
                                "table_missing": table_missing, "retried": retried,
                            },
                            "recent_plan_journal": {
                                "prepared": prepared, "done": done, "refused": refused,
                                "unsent": unsent, "damaged": damaged,
                            },
                            "raw_send": raw.as_ref().map(|raw| {
                                let stats = raw.send_stats();
                                serde_json::json!({
                                    "sent": stats.sent, "errors": stats.errors, "busy": stats.busy,
                                })
                            }),
                        });
                    }
                    let result = r2o_datapath::platform::write_health(output, &health);
                    if let Err(error) = &result
                        && !diagnostic_write_failed
                    {
                        eprintln!("r2o-datapath: запись снимка диагностики: {error}");
                    }
                    diagnostic_write_failed = result.is_err();
                }
                nfq_diagnostic_processing = NfqLatency::new();
            }
            if let Some(control) = control.as_mut()
                && now >= next_ctl_stats
            {
                let mut body =
                    r2o_stats_event_body(control.dropped_events(), control.sent_events());
                if nfq_health_enabled && let Ok(wall) = SystemTime::now().duration_since(UNIX_EPOCH)
                {
                    r2o_core::control::NfqueueStats {
                        queue,
                        owner: nfq_owner,
                        capacity: options.queue_len,
                        p95_packet_age_us: nfq_health_age.upper_micros(20).unwrap_or(0) as u32,
                        timed_packets: nfq_health_age.samples.min(u64::from(u32::MAX)) as u32,
                        sampled_at_ms: wall.as_millis() as u64,
                    }
                    .append(&mut body);
                }
                nfq_health_age = NfqLatency::new();
                let _ = control.send_event(EVENT_STATS, &body);
                next_ctl_stats = now + Duration::from_secs(1);
            }
            if next_stats.is_some_and(|deadline| now >= deadline) {
                r2o_log_process_stats(&journal_origin, Instant::now());
                eprintln!("r2o-datapath: потеряно ядром {}", socket.lost_packets());
                r2o_log_queue_stats(&socket);
                let processed = nfq_processing.samples;
                nfq_age.log_and_reset("rx_age", queue, processed);
                nfq_processing.log_and_reset("handler", queue, processed);
                r2o_log_flow_table_stats(&tcp_sessions, &udp_sessions);
                r2o_log_scheduler_stats(&scheduled);
                r2o_log_session_stats(&tcp_sessions, &udp_sessions);
                r2o_log_capture_stats(&tcp_sessions);
                r2o_log_payload_stats(&tcp_sessions);
                r2o_log_hold_stats(&holding);
                r2o_log_early_tcp_stats(&early_tcp);
                r2o_log_http80_stats(&holding);
                r2o_log_plan_stats(&tcp_sessions, raw.as_ref());
                r2o_log_hold_ownership();
                r2o_log_nat_stats(&conntrack_gate);
                r2o_log_routed_stats(routed_flows.routed_flows(), &route_scope, keenetic_runtime);
                r2o_log_plan_table_stats(&name_plans);
                r2o_log_raw_stats(raw.as_ref());
                if raw.is_some() {
                    r2o_log_udp_follow_stats(&udp_follow, route_watch_notifications);
                }
                if let Some(line) = icmp_guard.r2o_stats_line() {
                    eprintln!("r2o-datapath: {line}");
                }
                next_stats = options.stats_interval.map(|interval| now + interval);
            }
            let session_sweep_due = now >= next_session_sweep;
            if session_sweep_due {
                if let Some(opaque) = opaque_flows.as_mut() {
                    opaque.expire(now);
                }
                holding.expire_http_requests(now);
                let reverse_queue_visible = options.reverse_queue_visible
                    && control.as_ref().is_some_and(ControlServer::is_connected);
                tcp_sessions.expire_with_silent(now, options.r2o_idle_timeout, |event| {
                    if send_tcp_silent_event(
                        &mut control,
                        &mut flow_journal,
                        &journal_origin,
                        &event,
                    ) {
                        r2o_datapath::session_stats::r2o_note_session_suspect();
                    }
                });
                for event in tcp_sessions.sweep_silent(now, reverse_queue_visible) {
                    if send_tcp_silent_event(
                        &mut control,
                        &mut flow_journal,
                        &journal_origin,
                        &event,
                    ) {
                        tcp_sessions.mark_silent(&event.key);
                        tcp_sessions.r2o_note_suspect(&event.key);
                    }
                }
                let mut tcp_probes = Vec::new();
                if control.as_ref().is_some_and(ControlServer::is_connected) {
                    tcp_probes = tcp_sessions.tcp_stall_candidates();
                    tcp_probes.retain(|probe| !routed_flows.r2o_is_routed_key(&probe.wire_key()));
                }
                let quic_probes = if reverse_queue_visible {
                    quic_sessions.r2o_quic_stall_candidates()
                } else {
                    Vec::new()
                };
                let observations = r2o_conntrack_observations(
                    tcp_probes
                        .iter()
                        .map(|probe| probe.tuple)
                        .chain(quic_probes.iter().map(|probe| probe.tuple)),
                    |tuple| match conntrack.as_mut().filter(|_| ct_up) {
                        Some(client) => client.query_observation(tuple),
                        None => Err(io::ErrorKind::Unsupported.into()),
                    },
                    |unresolved| {
                        let snapshot = R2oProcSnapshot::read(
                            Path::new(PROC_CONNTRACK_PATH),
                            unresolved.iter().copied(),
                        );
                        unresolved.into_iter().map(move |tuple| {
                            let result = snapshot.get(&tuple);
                            (tuple, result)
                        })
                    },
                );
                for probe in tcp_probes {
                    let Some(event) = tcp_sessions.update_tcp_stall_observed(
                        now,
                        &probe,
                        observations.get(&probe.tuple).copied(),
                    ) else {
                        continue;
                    };
                    if send_tcp_stall_event(
                        &mut control,
                        &mut flow_journal,
                        &journal_origin,
                        &event,
                    ) {
                        tcp_sessions.mark_tcp_stall(&event.key);
                        tcp_sessions.r2o_note_suspect(&event.key);
                    }
                }
                for probe in quic_probes {
                    let Some(event) = quic_sessions.update_r2o_quic_stall_observed(
                        now,
                        &probe,
                        observations.get(&probe.tuple).copied(),
                    ) else {
                        continue;
                    };
                    if send_quic_stall_event(
                        &mut control,
                        &mut flow_journal,
                        &journal_origin,
                        &event,
                    ) {
                        quic_sessions.mark_suspected(&event.key);
                    }
                }
                for event in quic_sessions.sweep(now, reverse_queue_visible) {
                    if send_quic_suspect_event(
                        &mut control,
                        &mut flow_journal,
                        &journal_origin,
                        &event,
                    ) {
                        quic_sessions.mark_suspected(&event.key);
                    }
                }
                if reverse_queue_visible && let Some(control) = control.as_mut() {
                    udp_sessions.sweep_stun_suspects(now, |event| {
                        event.event_body().is_some_and(|body| {
                            matches!(
                                control.try_send_event(
                                    r2o_core::control::EVENT_R2O_STUN_SUSPECT,
                                    &body
                                ),
                                Ok(true)
                            )
                        })
                    });
                }
                udp_sessions.expire(now);
                next_session_sweep = now + Duration::from_secs(1);
            }
            if session_sweep_due
                || voice_sessions
                    .next_discovery_check()
                    .is_some_and(|deadline| now >= deadline)
            {
                let reverse_queue_visible = options.reverse_queue_visible
                    && control.as_ref().is_some_and(ControlServer::is_connected);
                for event in voice_sessions.sweep(now, reverse_queue_visible) {
                    if send_voice_suspect_event(
                        &mut control,
                        &mut voice_sessions,
                        &mut flow_journal,
                        &journal_origin,
                        &event,
                    ) {
                        voice_sessions.mark_suspected(&event.key);
                    }
                }
            }
            let stats_timeout = next_stats.map_or(200, |deadline| {
                deadline.saturating_duration_since(now).as_millis().min(200) as i32
            });
            let timeout = scheduled
                .timeout_ms(now, 200)
                .min(holding.timeout_ms(now, 200))
                .min(early_tcp.next_deadline().map_or(200, |deadline| {
                    deadline
                        .saturating_duration_since(now)
                        .as_millis()
                        .clamp(1, 200) as i32
                }))
                .min(udp_holds.timeout_ms(now, 200))
                .min(udp_deferred_verdicts.timeout_ms(now, 200))
                .min(udp_deferred_resends.timeout_ms(now, 200))
                .min(if route_refresh_pending {
                    200
                } else {
                    next_route_refresh
                        .saturating_duration_since(now)
                        .as_millis()
                        .min(200) as i32
                })
                .min(stats_timeout)
                .min(
                    voice_sessions
                        .next_discovery_check()
                        .map_or(200, |deadline| {
                            deadline
                                .saturating_duration_since(now)
                                .as_millis()
                                .clamp(1, 200) as i32
                        }),
                );
            // Один poll на NFQUEUE, route-watch и оба управляющих сокета.
            borrowed.clear();
            let mut register = |fd| {
                let index = borrowed.len();
                borrowed.push(unsafe { std::os::fd::BorrowedFd::borrow_raw(fd) });
                index
            };
            let route_poll_index = route_monitor.r2o_watch_fd().map(&mut register);
            let control_listen_index = control
                .as_ref()
                .map(|control| register(control.listen_fd()));
            let control_peer_index = control
                .as_ref()
                .map(ControlServer::peer_fd)
                .filter(|fd| *fd >= 0)
                .map(&mut register);
            let snapshot_listen_index = r2o_snapshot_control
                .as_ref()
                .map(|control| register(control.listen_fd()));
            let snapshot_peer_index = r2o_snapshot_control
                .as_ref()
                .map(ControlServer::peer_fd)
                .filter(|fd| *fd >= 0)
                .map(&mut register);
            let tls_record_index = tls_records.fd().map(register);
            let received = match socket.receive_timeout_with_fds(
                &mut batch,
                timeout,
                &borrowed,
                &mut extra_revents[..borrowed.len()],
            ) {
                Ok(ready) => ready,
                Err(ReceiveError::Wait(_)) => {
                    socket.record_receive_error();
                    None
                }
                Err(error) if !receive_error_requires_flush(&error) => None,
                Err(error) => {
                    socket.record_receive_error();
                    match error {
                        ReceiveError::LostPackets => {
                            r2o_datapath::reason_stats::record_reason("ядро не отдало пакет");
                            eprintln!("r2o-datapath: ядро сообщило о потере NFQUEUE пакетов");
                        }
                        ReceiveError::Io(error) => {
                            r2o_datapath::reason_stats::record_reason("ядро не отдало пакет");
                            eprintln!("r2o-datapath: ошибка чтения NFQUEUE: {error}");
                        }
                        ReceiveError::Wait(_) => unreachable!("poll errors do not flush packets"),
                    }
                    // На ошибке NFQUEUE TCP-удержания
                    // сбрасываются все, а UDP — только истёкшие
                    // (`d2k_udp_path_expire(..., 0)`).
                    let failure_now = Instant::now();
                    let released = holding.flush(failure_now, name_plans.revision(), true);
                    r2o_report_incomplete_captures(
                        &mut holding,
                        &tcp_sessions,
                        &mut control,
                        &mut flow_journal,
                        &journal_origin,
                    );
                    r2o_flush_owned_hold_releases(&mut holding, &mut tcp_sessions, raw.as_ref());
                    release_accepting(&mut socket, &released);
                    r2o_release_udp_batches(
                        &mut socket,
                        raw.as_ref(),
                        &route_gate,
                        options.probe_mark,
                        failure_now,
                        &mut udp_follow,
                        0,
                        udp_holds.r2o_flush(failure_now),
                    );
                    release_accepting(
                        &mut socket,
                        &udp_deferred_verdicts.r2o_take_due_accept(failure_now),
                    );
                    release_accepting(
                        &mut socket,
                        &udp_deferred_resends.r2o_take_due_accept(failure_now),
                    );
                    None
                }
            };
            let raw_received = (opaque_flows.is_some() && received.is_some()).then(Instant::now);
            // NFQA_TIMESTAMP относится к skb, поэтому возраст включает участок до NFQUEUE.
            let received_wall = if received.is_some()
                && (next_stats.is_some() || nfq_health_enabled || opaque_flows.is_some())
            {
                SystemTime::now().duration_since(UNIX_EPOCH).ok()
            } else {
                None
            };
            let route_ready = r2o_poll_extra_ready(&extra_revents, route_poll_index);
            let control_wake = r2o_poll_extra_ready(&extra_revents, control_listen_index)
                || r2o_poll_extra_ready(&extra_revents, control_peer_index);
            if received.is_some() {
                // Голый `rseq++`, включая переход
                // через 0; Rust повторяет это, а не подменяет 1.
                udp_receive_seq = r2o_next_udp_receive_seq(udp_receive_seq);
            }
            let follow_receive_seq = if received.is_some() {
                udp_receive_seq
            } else {
                0
            };
            udp_follow.r2o_age(now, follow_receive_seq);
            if route_ready {
                match route_monitor.r2o_drain_watch() {
                    Ok(changes) => {
                        if changes.pmtu || changes.policy {
                            effective_routes.clear();
                            route_generation = route_generation.wrapping_add(1);
                        }
                        if changes.pmtu
                            && let Some(raw) = &raw
                        {
                            raw.r2o_invalidate_route_mtu();
                        }
                        if changes.policy {
                            route_gate.r2o_invalidate_policy();
                            route_context_reported = false;
                            if let Some(worker) = &platform_worker {
                                worker.notify();
                            }
                            route_watch_notifications = route_watch_notifications.saturating_add(1);
                            let settled = (last_route_refresh + R2O_ROUTE_SETTLE_INTERVAL)
                                .max(Instant::now());
                            next_route_refresh = next_route_refresh.min(settled);
                        }
                    }
                    Err(error) => {
                        client_route_watch_healthy = false;
                        eprintln!("r2o-datapath: ошибка чтения уведомлений rtnetlink: {error}");
                    }
                }
            }
            let route_now = Instant::now();
            if !route_refresh_pending && route_now >= next_route_refresh {
                match route_requests.try_send(RouteRequest::Refresh(route_generation)) {
                    Ok(()) => {
                        route_refresh_pending = true;
                        last_route_refresh = route_now;
                        next_route_refresh = route_now + R2O_ROUTE_REFRESH_INTERVAL;
                    }
                    Err(std::sync::mpsc::TrySendError::Full(_)) => (),
                    Err(std::sync::mpsc::TrySendError::Disconnected(_)) => {
                        next_route_refresh = route_now + R2O_ROUTE_REFRESH_INTERVAL;
                        route_gate.r2o_invalidate_policy();
                        effective_routes.clear();
                        eprintln!("r2o-datapath: поток обновления маршрутов остановлен");
                    }
                }
            }
            if route_now >= next_proof_cleanup {
                effective_routes.retain(|_, (at, value)| {
                    value.is_none() || route_now.saturating_duration_since(*at) < ROUTE_PROOF_TTL
                });
                if effective_routes.is_empty() {
                    effective_routes.shrink_to_fit();
                }
                if let Some(flows) = rpdb_observe_only_flows.as_mut() {
                    flows.r2o_expire(route_now);
                    if flows.len() == 0 {
                        rpdb_observe_only_flows = None;
                    }
                }
                next_proof_cleanup = route_now + ROUTE_PROOF_TTL;
            }
            for (generation, query, result) in route_checks.try_iter() {
                route_checks_in_flight -= 1;
                if generation == route_generation
                    && let Some(entry) = effective_routes.get_mut(&query)
                {
                    *entry = (route_now, Some(result));
                }
            }
            let route_snapshot = match route_snapshots.try_recv() {
                Ok((generation, snapshot, status)) => {
                    route_refresh_pending = false;
                    // A dump begun before invalidation cannot authorize a packet.
                    if generation == route_generation {
                        Some((snapshot, status))
                    } else {
                        next_route_refresh = route_now;
                        None
                    }
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => None,
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    route_refresh_pending = false;
                    None
                }
            };
            if let Some((snapshot, route_status)) = route_snapshot {
                if route_status.changed {
                    effective_routes.clear();
                    route_generation = route_generation.wrapping_add(1);
                }
                route_gate = snapshot;
                if route_status.changed
                    && let Some(raw) = &raw
                {
                    raw.r2o_invalidate_route_mtu();
                }
                r2o_log_routes_refresh(&mut routes_log, &route_gate, &route_status, Instant::now());
                if let (Some(raw), Some(ifindices)) =
                    (raw.as_ref(), route_gate.r2o_egress_ifindices())
                    && let Some(maxlen) = raw.r2o_adopt_egress(&ifindices)
                {
                    let applied = r2o_apply_route_maxlen(
                        maxlen,
                        |value| scheduled.grow_slot_size(value),
                        |value| name_plans.r2o_set_send_maxlen(value),
                        |value| match control.as_mut() {
                            Some(control) => control.r2o_set_send_maxlen(value as u32),
                            None => Ok(()),
                        },
                    )?;
                    if applied {
                        eprintln!(
                            "r2o-datapath: предел посылки обновлён до {} байт по MTU выходного маршрута",
                            maxlen
                        );
                    } else {
                        eprintln!(
                            "r2o-datapath: не удалось увеличить очередь до {} байт — контроллеру оставлен прежний предел",
                            maxlen
                        );
                    }
                }
                r2o_ct_probe(&mut conntrack, &mut ct_up, &mut ct_told_off, false);
            }
            if control_wake && let Some(control) = control.as_mut() {
                for command in control.poll()? {
                    let ack = if command.kind == r2o_core::control::COMMAND_EARLY_TCP_RELEASE {
                        match decode_early_tcp_release(&command) {
                            Ok((key, _installed)) => {
                                let released = early_tcp.release(&key);
                                release_accepting(&mut socket, &released);
                                Ack {
                                    command: command.kind,
                                    ok: true,
                                    reason: ACK_OK,
                                    trial_id: None,
                                    area_id: None,
                                    binding_context: None,
                                }
                            }
                            Err(_) => Ack {
                                command: command.kind,
                                ok: false,
                                reason: ACK_BAD_ARGS,
                                trial_id: None,
                                area_id: None,
                                binding_context: None,
                            },
                        }
                    } else if command.kind == r2o_core::control::COMMAND_EARLY_TCP_DROP {
                        let ack = match decode_early_tcp_drop(&command) {
                            Ok(key) => {
                                let dropped = early_tcp.cancel(&key);
                                release_dropping(&mut socket, &dropped);
                                Ack {
                                    command: command.kind,
                                    ok: true,
                                    reason: ACK_OK,
                                    trial_id: None,
                                    area_id: None,
                                    binding_context: None,
                                }
                            }
                            Err(_) => Ack {
                                command: command.kind,
                                ok: false,
                                reason: ACK_BAD_ARGS,
                                trial_id: None,
                                area_id: None,
                                binding_context: None,
                            },
                        };
                        ack
                    } else if command.kind == r2o_core::control::COMMAND_ARM_SHAPE {
                        let (ack, captured) = control.arm_client_shape(&command);
                        if let Some((kind, body)) = captured
                            && let Err(error) = control.send_event(kind, &body)
                        {
                            eprintln!(
                                "r2o-datapath: сохранённый ClientHello не отправлен: {error}"
                            );
                        }
                        ack
                    } else if command.kind == r2o_core::raw_flow::COMMAND_RAW_TRIAL {
                        let trial = r2o_core::raw_flow::Trial::from_frame(&command);
                        let ok = trial
                            .zip(opaque_flows.as_mut())
                            .is_some_and(|(trial, opaque)| {
                                opaque.arm(
                                    trial,
                                    Instant::now(),
                                    udp_receive_seq,
                                    r2o_raw_wall_ns(),
                                )
                            });
                        Ack {
                            command: command.kind,
                            ok,
                            reason: if ok { ACK_OK } else { ACK_BAD_ARGS },
                            trial_id: trial.map(|trial| trial.token),
                            area_id: None,
                            binding_context: None,
                        }
                    } else {
                        handle_control_command(&mut name_plans, &mut tcp_sessions, &command)
                    };
                    control.send_ack(ack)?;
                }
                if control.is_connected() && !journal_peer_connected {
                    send_journal_snapshot(control, &flow_journal)?;
                    journal_seen = flow_journal.added();
                    journal_peer_connected = true;
                } else if !control.is_connected() {
                    if journal_peer_connected {
                        voice_sessions.rearm_pending_suspicions();
                    }
                    journal_seen = 0;
                    journal_peer_connected = false;
                    let early_released = early_tcp.flush();
                    release_accepting(&mut socket, &early_released);
                    name_plans.clear_probes();
                    if let Some(opaque) = opaque_flows.as_mut() {
                        opaque.disconnect();
                    }
                    // Keep voice proofs for the bounded retry window after a short IPC reconnect.
                }
            }
            if control.as_ref().is_some_and(ControlServer::is_connected) {
                for proof in voice_trial_proofs.pending_proof_events(Instant::now()) {
                    if send_voice_proof_event(
                        &mut control,
                        &mut flow_journal,
                        &journal_origin,
                        &proof,
                    ) {
                        voice_trial_proofs.acknowledge_proof_event(&proof);
                    }
                }
                if let Some(control) = control.as_mut() {
                    let exchanges: Vec<_> = voice_trial_proofs
                        .pending_stun_exchanges()
                        .cloned()
                        .collect();
                    for exchange in exchanges {
                        let Some(body) = exchange.event_body() else {
                            continue;
                        };
                        if !matches!(
                            control
                                .try_send_event(r2o_core::control::EVENT_R2O_STUN_EXCHANGE, &body),
                            Ok(true)
                        ) {
                            break;
                        }
                        voice_trial_proofs.acknowledge_stun_exchange(&exchange);
                    }
                }
            }
            send_pending_tcp_fin_retry(
                &mut tcp_sessions,
                &mut control,
                &mut flow_journal,
                &journal_origin,
            );
            send_pending_tcp_rst_after_app(
                &mut tcp_sessions,
                &mut control,
                &mut flow_journal,
                &journal_origin,
            );
            if let Some(r2o_snapshot_control) = r2o_snapshot_control.as_mut()
                && (r2o_poll_extra_ready(&extra_revents, snapshot_listen_index)
                    || r2o_poll_extra_ready(&extra_revents, snapshot_peer_index)
                    || r2o_snapshot_control.r2o_has_pending_output())
            {
                let _ = r2o_snapshot_control.poll()?;
            }
            let release_now = Instant::now();
            if let Some(owner) = tls_records.active() {
                if r2o_poll_extra_ready(&extra_revents, tls_record_index) {
                    for event in owner.receive(release_now) {
                        send_applied_event(
                            &mut tcp_sessions,
                            &mut control,
                            &mut flow_journal,
                            journal_timestamp(&journal_origin),
                            &event,
                        );
                    }
                }
                owner.sweep(release_now);
            }
            let early_released = early_tcp.sweep(release_now);
            release_accepting(&mut socket, &early_released);
            let released = holding.flush(release_now, name_plans.revision(), false);
            r2o_report_incomplete_captures(
                &mut holding,
                &tcp_sessions,
                &mut control,
                &mut flow_journal,
                &journal_origin,
            );
            r2o_flush_owned_hold_releases(&mut holding, &mut tcp_sessions, raw.as_ref());
            release_accepting(&mut socket, &released);
            // Если нового пакета не было, созревшие
            // отложенные UDP-вердикты и хвосты всё равно надо снять. Иначе
            // `timeout_ms == 0` заставляет `poll` крутиться вхолостую и
            // вытесняет TCP/control. При наличии пакета их снимает обычный
            // путь после обработки, чтобы поздний хвост мог быть отменён.
            if received.is_none() {
                r2o_flush_deferred_udp(
                    &mut socket,
                    raw.as_ref(),
                    &mut udp_follow,
                    &mut udp_deferred_verdicts,
                    &mut udp_deferred_resends,
                    release_now,
                );
            }
            r2o_release_udp_batches(
                &mut socket,
                raw.as_ref(),
                &route_gate,
                options.probe_mark,
                release_now,
                &mut udp_follow,
                follow_receive_seq,
                udp_holds.r2o_flush(release_now),
            );
            for event in holding.sweep_http_responses(Instant::now()) {
                send_http_response_event(&mut control, &event);
            }
            if let Some(received_len) = received {
                for message in MessageIter::new(&batch[..received_len]) {
                    if message.kind != packet_type {
                        continue;
                    }
                    let Some(packet) = QueuePacket::parse(&message) else {
                        socket.record_missing_header();
                        continue;
                    };
                    let Some(mut packet_id) = packet.id else {
                        socket.record_missing_header();
                        continue;
                    };
                    if let Some(age) = packet.timestamp_ns.and_then(|timestamp| {
                        received_wall?.checked_sub(Duration::from_nanos(timestamp))
                    }) {
                        if nfq_health_enabled {
                            nfq_health_age.observe(age);
                        }
                        if next_stats.is_some() {
                            nfq_age.observe(age);
                        }
                    }
                    // По выходу из обработчика пакет может быть передан в отложенную очередь.
                    let _timer = if next_stats.is_some() {
                        Some(NfqPacketTimer {
                            started: Instant::now(),
                            latency: &mut nfq_processing,
                        })
                    } else if diagnostic_evidence.enabled() && packet_id % 64 == 0 {
                        Some(NfqPacketTimer {
                            started: Instant::now(),
                            latency: &mut nfq_diagnostic_processing,
                        })
                    } else {
                        None
                    };
                    socket.record_received_packet(
                        packet.payload.map(|bytes| bytes.len()),
                        packet.truncated,
                    );
                    if packet.truncated {
                        r2o_datapath::reason_stats::record_reason("пакет обрезан copy_range");
                    }
                    let queue_hook = packet.hook;
                    let queue_mark = packet.mark;
                    let queue_outdev = packet.output_device;
                    if let Some(owner) = tls_records.active()
                        && let Some(bytes) = packet.payload.filter(|_| !packet.truncated)
                        && owner.contains_original(bytes)
                    {
                        tcp_sessions.r2o_observe_tcp_packet(bytes);
                        socket.send_verdict(packet_id, NF_ACCEPT)?;
                        continue;
                    }
                    if let Some(bytes) = packet.payload
                        && let Some(drop) = icmp_guard.r2o_handle_at_hook(
                            bytes,
                            queue_hook,
                            journal_timestamp(&journal_origin),
                        )
                    {
                        if drop && icmp_guard.r2o_dropped() == 1 {
                            eprintln!(
                                "r2o-datapath: снят ICMP «время жизни истекло» на собственный пакет с пониженным TTL"
                            );
                        }
                        send_verdicts(
                            &mut socket,
                            std::slice::from_ref(&packet_id),
                            if drop { NF_DROP } else { NF_ACCEPT },
                            drop,
                        )?;
                        continue;
                    }
                    let now = Instant::now();
                    let controller_probe = r2o_is_controller_probe(packet.mark, options.probe_mark);
                    let original_from_queue = r2o_datapath_payload(&packet, options.mark);
                    // DNS-ответ локального прокси может быть помечен raw-меткой
                    // или отсечён route-skip до основного разбора. Для
                    // preflight он всё равно нужен: имя+IP должны быть
                    // известны до первого SYN.
                    if early_tcp_enabled
                        && !packet.truncated
                        && let Some(bytes) = packet.payload
                    {
                        early_tcp.observe_dns(bytes, now);
                    }
                    let outbound = matches!(
                        queue_hook,
                        Some(
                            r2o_datapath::netlink::R2O_NF_INET_LOCAL_OUT
                                | r2o_datapath::netlink::R2O_NF_INET_POST_ROUTING
                        )
                    );
                    // Сначала границы D2K: чужие потоки не занимают очередь RPDB.
                    if let Some(reason) = r2o_packet_route_skip(
                        &route_gate,
                        &mut routed_flows,
                        &packet,
                        queue_hook,
                        options.protocol_family,
                        options.probe_mark,
                        options.mark,
                        now,
                    ) {
                        route_scope.total = route_scope.total.saturating_add(1);
                        if diagnostic_evidence.wants_route() {
                            let decision = match reason {
                                RouteScopeSkip::Policy => "outside-policy",
                                RouteScopeSkip::Egress => "other-egress",
                                RouteScopeSkip::Mark(_) => "route-mark",
                                RouteScopeSkip::KnownFlow => "previously-excluded-flow",
                            };
                            diagnostic_evidence.route(
                                &packet,
                                decision,
                                controller_probe,
                                r2o_now_ns(),
                            );
                        }
                        if keenetic_runtime {
                            route_scope.record(reason, packet.output_device);
                        }
                        send_verdicts(
                            &mut socket,
                            std::slice::from_ref(&packet_id),
                            NF_ACCEPT,
                            false,
                        )?;
                        continue;
                    }
                    let mut verified_path = false;
                    let mut rpdb_blocks_apply = false;
                    let mut rpdb_diagnostic_decision = "rpdb-observe-only";
                    if check_effective_routes
                        && options.mode == RuntimeMode::Apply
                        && outbound
                        && original_from_queue.is_some()
                        && (route_gate.r2o_policy_needs_check(route_family)
                            || rpdb_observe_only_flows.is_some())
                    {
                        let context = R2oRoutePacket {
                            family: route_family,
                            outbound,
                            mark: queue_mark,
                            probe_mark: options.probe_mark,
                            datapath_mark: options.mark,
                            output_ifindex: queue_outdev,
                        };
                        let policy = route_gate.r2o_policy_check(context, measure_mark);
                        if policy == R2oPolicyCheck::MatchingSelectors {
                            verified_path = true;
                        } else {
                            let mut result = Some(R2oEffectiveRoute::Unavailable);
                            if policy == R2oPolicyCheck::LookupRequired
                                && let Some(query) = original_from_queue.and_then(|bytes| {
                                    R2oRouteCheck::new(bytes, context, measure_mark)
                                })
                            {
                                if let Some((_, value)) =
                                    effective_routes.get(&query).filter(|(at, value)| {
                                        value.is_none()
                                            || now.saturating_duration_since(*at) < ROUTE_PROOF_TTL
                                    })
                                {
                                    result = *value;
                                } else if route_checks_in_flight < ROUTE_CHECK_LIMIT
                                    && route_requests
                                        .try_send(RouteRequest::Check(route_generation, query))
                                        .is_ok()
                                {
                                    // Состояние ограничено даже при потоке новых адресов.
                                    if effective_routes.len() == 256
                                        && !effective_routes.contains_key(&query)
                                        && let Some(oldest) = effective_routes
                                            .iter()
                                            .filter(|(_, (_, result))| result.is_some())
                                            .min_by_key(|(_, (at, _))| *at)
                                            .map(|(key, _)| *key)
                                    {
                                        effective_routes.remove(&oldest);
                                    }
                                    effective_routes.insert(query, (now, None));
                                    route_checks_in_flight += 1;
                                    route_checks_started = route_checks_started.saturating_add(1);
                                    result = None;
                                } else {
                                    route_checks_deferred = route_checks_deferred.saturating_add(1);
                                    result = None;
                                }
                            }
                            let index = match result {
                                Some(R2oEffectiveRoute::Equivalent) => 0,
                                Some(R2oEffectiveRoute::Different) => 1,
                                Some(R2oEffectiveRoute::Unavailable) => 2,
                                None => 3,
                            };
                            rpdb_checked_packets[index] =
                                rpdb_checked_packets[index].saturating_add(1);
                            if index != 0 && diagnostic_evidence.wants_route() {
                                rpdb_diagnostic_decision = match result {
                                    Some(R2oEffectiveRoute::Different) => "rpdb-different",
                                    Some(R2oEffectiveRoute::Unavailable) => "rpdb-unavailable",
                                    _ => "rpdb-pending",
                                };
                            }
                            if result == Some(R2oEffectiveRoute::Different)
                                && controller_probe
                                && let Some(bytes) = original_from_queue
                                && tcp_hello_from_packet(bytes).is_some()
                                && let Some(probe_plan) = name_plans
                                    .select_with_quic_host_at_hook_probe(
                                        bytes, None, queue_hook, true,
                                    )
                                && let Some(trial) = name_plans.applied_event_for_plan(
                                    bytes,
                                    next_execution_id,
                                    probe_plan,
                                )
                                && trial.binding.temporary
                            {
                                // Известное расхождение маршрута завершает именно эту пробу.
                                // Пока lookup не готов, доказательства отказа нет.
                                let refused = RefusedEvent {
                                    key: trial.key,
                                    code: r2o_datapath::flow_journal::R2O_JOURNAL_REFUSE_ROUTE,
                                    plan_id: trial.plan_id,
                                    trial_id: trial.trial_id,
                                    client_shape: Some(trial.binding.shape),
                                    execution_id: None,
                                    binding: None,
                                };
                                r2o_refuse_coded(
                                    &mut control,
                                    &mut flow_journal,
                                    journal_timestamp(&journal_origin),
                                    &refused,
                                    None,
                                    true,
                                );
                            }
                            verified_path = index == 0;
                            rpdb_blocks_apply = !verified_path;
                        }
                    }
                    let rpdb_observe_only = if rpdb_blocks_apply {
                        if let Some(bytes) = original_from_queue {
                            rpdb_observe_only_flows
                                .get_or_insert_with(R2oRoutedFlows::new_passive)
                                .r2o_skip_packet(
                                    bytes,
                                    r2o_datapath::r2o_route::R2O_ROUTE_OUTSIDE,
                                    now,
                                );
                        }
                        true
                    } else if verified_path {
                        if let (Some(bytes), Some(flows)) =
                            (original_from_queue, rpdb_observe_only_flows.as_mut())
                        {
                            flows.r2o_forget_packet(bytes);
                        }
                        false
                    } else {
                        original_from_queue.is_some_and(|bytes| {
                            rpdb_observe_only_flows
                                .as_mut()
                                .is_some_and(|flows| flows.r2o_skip_packet(bytes, 0, now))
                        })
                    };
                    let packet_mode = if rpdb_observe_only {
                        rpdb_observe_only_packets = rpdb_observe_only_packets.saturating_add(1);
                        if diagnostic_evidence.wants_route() {
                            diagnostic_evidence.route(
                                &packet,
                                rpdb_diagnostic_decision,
                                controller_probe,
                                r2o_now_ns(),
                            );
                        }
                        if !route_context_reported {
                            eprintln!(
                                "r2o-datapath: {family_name} RPDB не подтвердил общий маршрут LAN, зонда и raw; продолжаю наблюдение без применения плана"
                            );
                            route_context_reported = true;
                        }
                        RuntimeMode::Observe
                    } else {
                        options.mode
                    };
                    if packet_mode == RuntimeMode::Apply
                        && let Some(bytes) = original_from_queue
                        && r2o_udp_handle_late_tail(
                            &mut socket,
                            raw.as_ref(),
                            &route_gate,
                            options.probe_mark,
                            &mut udp_follow,
                            &mut udp_deferred_verdicts,
                            &mut udp_deferred_resends,
                            packet_id,
                            packet.mark.unwrap_or(0),
                            bytes,
                            now,
                            follow_receive_seq,
                            true,
                        ) != R2oUdpLateTail::Unhandled
                    {
                        continue;
                    }
                    let udp_admitted_from_queue = original_from_queue
                        .map(|bytes| {
                            r2o_udp_packet_admitted_for_mode(
                                packet_mode,
                                &mut udp_sessions,
                                bytes,
                                now,
                                queue_hook,
                                controller_probe,
                            )
                        })
                        .unwrap_or(true);
                    let mut replay_packet = None;
                    let mut udp_replay = None;
                    let mut prefetched_quic_hello = None;
                    if packet_mode == RuntimeMode::Apply
                        && udp_admitted_from_queue
                        && let Some(bytes) = original_from_queue
                    {
                        r2o_release_udp_batches(
                            &mut socket,
                            raw.as_ref(),
                            &route_gate,
                            options.probe_mark,
                            now,
                            &mut udp_follow,
                            follow_receive_seq,
                            udp_holds.r2o_flush(now),
                        );
                        if r2o_udp_hold_candidate(bytes, queue_hook)
                            && udp_sessions.r2o_begin_hold_at_mark(bytes, packet.mark.unwrap_or(0))
                        {
                            match udp_holds.r2o_feed_owned(
                                packet_id,
                                packet.mark.unwrap_or(0),
                                packet.socket_uid.filter(|_| {
                                    !controller_probe
                                        && queue_hook
                                            == Some(r2o_datapath::netlink::R2O_NF_INET_LOCAL_OUT)
                                }),
                                bytes,
                                now,
                            ) {
                                r2o_datapath::r2o_udp_hold::R2oUdpHoldFeed::Held => {
                                    // Только имя для решения «удерживать или
                                    // replay»: C до replay головы снимок не
                                    // снимает и кольцо не чистит.
                                    prefetched_quic_hello = quic_sessions
                                        .r2o_capture_hello_prefetch_at_hook(bytes, queue_hook);
                                    // Для адресного QUIC достаточно полного ClientHello без SNI.
                                    if !r2o_udp_hold_ready(prefetched_quic_hello.as_ref()) {
                                        continue;
                                    }
                                    let named = prefetched_quic_hello
                                        .as_ref()
                                        .is_some_and(|hello| !hello.host.is_empty());
                                    udp_sessions.r2o_mark_hello_seen(bytes, named);
                                    let Some(batch) = udp_holds.r2o_take(bytes) else {
                                        continue;
                                    };
                                    let Some(head) = batch.packets.first() else {
                                        continue;
                                    };
                                    // C replay головы проходит обычный
                                    // `handle_udp`: именно здесь ставится
                                    // `qsnap_done`, собирается пачка всего
                                    // полёта и очищается кольцо.
                                    prefetched_quic_hello = quic_sessions
                                        .capture_hello_at_hook(&head.packet, queue_hook)
                                        .or(prefetched_quic_hello);
                                    packet_id = head.id;
                                    replay_packet = Some(head.packet.clone());
                                    udp_replay = Some(batch);
                                }
                                R2oUdpHoldFeed::Overflow(batch) => {
                                    r2o_release_udp_batch(
                                        &mut socket,
                                        raw.as_ref(),
                                        &route_gate,
                                        options.probe_mark,
                                        now,
                                        &batch,
                                        NF_ACCEPT,
                                        false,
                                        &mut udp_follow,
                                        udp_receive_seq,
                                    );
                                }
                                R2oUdpHoldFeed::Refused => {}
                            }
                        }
                    }
                    if let Some(replay) = replay_packet.as_deref() {
                        udp_sessions.r2o_mark_hold_replay_first(replay);
                    }
                    let original = replay_packet.as_deref().or(original_from_queue);
                    let udp_admitted = original
                        .map(|bytes| {
                            if replay_packet.is_some() {
                                r2o_udp_packet_admitted_at_hook(
                                    &mut udp_sessions,
                                    bytes,
                                    now,
                                    queue_hook,
                                    controller_probe,
                                )
                            } else {
                                udp_admitted_from_queue
                            }
                        })
                        .unwrap_or(true);
                    if packet_mode == RuntimeMode::Observe
                        && udp_admitted
                        && let Some(bytes) = original
                    {
                        if rpdb_observe_only {
                            let _ = decide_with_tcp_session_mode(
                                &mut tcp_sessions,
                                &observe_plan,
                                bytes,
                                &mut control,
                                &mut flow_journal,
                                &journal_origin,
                                controller_probe,
                                0,
                            );
                        } else if controller_probe {
                            let _ =
                                decide_with_session_probe(&mut tcp_sessions, &observe_plan, bytes);
                        } else {
                            let _ = decide_with_session(&mut tcp_sessions, &observe_plan, bytes);
                        }
                    }
                    let quic_hook = original
                        .filter(|_| udp_admitted)
                        .map(|bytes| {
                            quic_sessions.quic_direction_hook_for_packet(bytes, queue_hook)
                        })
                        .unwrap_or(queue_hook);
                    let mut batch_ids = Vec::new();
                    let mut batch_owned_originals: Option<Vec<Vec<u8>>> = None;
                    let mut synthetic = None;
                    let mut response_candidate = None;
                    let mut portal_candidate = None;
                    let mut redirect_candidate = None;
                    let mut http80_log_candidate = None;
                    let mut udp_quic_deny = false;
                    // Для UDP сохраняем именно выбор по собранному Initial, в том числе отсутствие плана.
                    let mut udp_selected_plan = None;
                    let mut voice_discovery_packet = None;
                    let mut address_stun_replan = false;
                    let mut owned_dns_probe = false;
                    let mut decision = if let Some(bytes) = original.filter(|_| udp_admitted) {
                        if packet_mode == RuntimeMode::Apply {
                            if !controller_probe {
                                scheduled.observe(bytes, now);
                            }
                            pending_applied.retain(|ticket, _| scheduled.has_pending(*ticket));
                            if !controller_probe {
                                voice_discovery_packet =
                                    voice_sessions.observe_packet_for_discovery(bytes, now);
                                observe_stun_packet(
                                    &mut udp_sessions,
                                    bytes,
                                    now,
                                    queue_hook,
                                    &mut flow_journal,
                                    &journal_origin,
                                );
                                if let Some(r2o_proof) = voice_trial_proofs
                                    .observe_response_with_stun_evidence(bytes, now, || {
                                        udp_sessions.address_stun_provable(bytes)
                                    })
                                {
                                    if send_voice_proof_event(
                                        &mut control,
                                        &mut flow_journal,
                                        &journal_origin,
                                        &r2o_proof,
                                    ) {
                                        voice_trial_proofs.acknowledge_proof_event(&r2o_proof);
                                    }
                                }
                            }
                        }
                        // C удаляет истёкшие flow-опыты лениво при поиске;
                        // делаем это на входе пакета до выбора плана.
                        name_plans.prune_expired_probes(now);
                        let packet_view = r2o_core::packet::PacketView::parse(bytes);
                        if std::env::var_os("R2O_EARLY_TCP_DEBUG").is_some()
                            && let Some(view) = packet_view.as_ref()
                            && let Some(tcp) = view.tcp_segment(bytes)
                            && (tcp.source_port == 443 || tcp.destination_port == 443)
                        {
                            eprintln!(
                                "r2o-datapath: tcp443 mark={:?} hook={:?} controller_probe={} {}:{} -> {}:{} flags={:#04x} payload={}",
                                packet.mark,
                                queue_hook,
                                controller_probe,
                                tcp.source_port,
                                tcp.destination_port,
                                view.src.as_ip_addr(),
                                view.dst.as_ip_addr(),
                                tcp.flags,
                                tcp.payload.len()
                            );
                        }
                        if early_tcp_enabled
                            && !controller_probe
                            && !rpdb_observe_only
                            && !tcp_sessions.r2o_is_damaged_packet(bytes)
                        {
                            let feed = early_tcp.feed(packet_id, bytes, now, true, |event| {
                                let Some(view) = r2o_core::packet::PacketView::parse(bytes) else {
                                    return false;
                                };
                                let Some(tcp) = view.tcp_segment(bytes) else {
                                    return false;
                                };
                                let name =
                                    (!event.host.is_empty()).then_some(event.host.as_slice());
                                name_plans.has_early_tcp_candidate(
                                    name,
                                    view.dst,
                                    view.family,
                                    tcp.source_port,
                                    tcp.destination_port,
                                ) || (ipv4_preference && event.has_ipv4_answer && view.family == 6)
                            });
                            release_accepting(&mut socket, &feed.released);
                            let verdict = feed.verdict.unwrap_or(EarlyVerdict::Pass);
                            if let Some(event) = feed.event {
                                let sent = event.event_body().is_some_and(|body| {
                                    control.as_mut().is_some_and(|control| {
                                        matches!(
                                            control.try_send_event(EVENT_R2O_TCP_EARLY, &body),
                                            Ok(true)
                                        )
                                    })
                                });
                                if !sent {
                                    // The controller cannot decide: return the
                                    // original SYN exactly once and do not let
                                    // the ordinary path issue a second verdict.
                                    let released = early_tcp.release(&event.key);
                                    release_accepting(&mut socket, &released);
                                    continue;
                                }
                            }
                            if verdict == EarlyVerdict::Drop {
                                send_verdicts(&mut socket, &[packet_id], NF_DROP, false)?;
                                continue;
                            }
                            if verdict == EarlyVerdict::Hold {
                                // The id intentionally has no verdict yet. The
                                // controller release or the deadline sweep will
                                // return this exact original with NF_ACCEPT.
                                continue;
                            }
                        }
                        if !controller_probe
                            && let Some(state) = meta_state_dir.as_deref()
                            && meta_observed_dns_at.is_none_or(|last| {
                                now.saturating_duration_since(last)
                                    >= std::time::Duration::from_millis(200)
                            })
                            && let Some(view) = packet_view.as_ref()
                            && let Some(ctrl) = control.as_mut().filter(|ctrl| ctrl.is_connected())
                            && let Some(host) = meta_dns_name(view, bytes)
                            && r2o_core::meta::protection_enabled(state)
                        {
                            meta_observed_dns_at = Some(now);
                            let _ = ctrl.try_send_event(
                                r2o_core::control::EVENT_META_DNS_NAME,
                                host.as_bytes(),
                            );
                        }
                        let family = packet_view.as_ref().map(|view| view.family);
                        let (tls_source_port, tls_destination_port) = packet_view
                            .as_ref()
                            .and_then(|view| view.tcp_segment(bytes))
                            .map(|tcp| (tcp.source_port, tcp.destination_port))
                            .unwrap_or((0, 0));
                        if !controller_probe
                            && packet_mode == RuntimeMode::Apply
                            && r2o_core::tls::is_discord_rtc_websocket_port(tls_destination_port)
                            && options.control_wire == r2o_core::control::WireProfile::V48
                            && let Some(view) = packet_view.as_ref()
                            && let Some(tcp) = view.tcp_segment(bytes)
                            && tcp.flags & 0x02 != 0
                            && tcp.flags & 0x10 == 0
                            && let Some(control) =
                                control.as_mut().filter(|control| control.is_connected())
                            && let Some(key) =
                                r2o_datapath::control::flow_journal_key_for_packet(bytes)
                        {
                            r2o_remember_syn_notification(
                                &mut syn_events,
                                (key, tcp.sequence),
                                now,
                                || {
                                    let low_port = u16::from_be_bytes([key[33], key[34]]);
                                    let event = R2oTcpSynEvent {
                                        key,
                                        client_is_low: tcp.source_port == low_port,
                                    };
                                    event.event_body().is_some_and(|body| {
                                        matches!(
                                            control.try_send_event(EVENT_R2O_TCP_SYN, &body),
                                            Ok(true)
                                        )
                                    })
                                },
                            );
                        }
                        let tls_host = tcp_hello_from_packet(bytes).and_then(|hello| hello.host);
                        let tls_address = packet_view.as_ref().map(|view| view.dst);
                        let tls_record_candidate = tls_destination_port != 0
                            && tls_records.available()
                            && tls_address.is_some_and(|address| {
                                name_plans.has_tls_record_candidate(
                                    std::net::SocketAddr::new(
                                        address.as_ip_addr(),
                                        tls_destination_port,
                                    ),
                                    tls_source_port,
                                    controller_probe,
                                )
                            });
                        let scoped_dns = queue_hook
                            == Some(r2o_datapath::netlink::R2O_NF_INET_LOCAL_OUT)
                            && tls_destination_port != 0
                            && tls_address.is_some_and(|address| {
                                name_plans.has_dns_tcp_candidate(address, tls_destination_port)
                            });
                        // Собираем ClientHello зонда только для уже принятой
                        // временной привязки этого порта, даже до появления SNI.
                        let installed_tls_probe = controller_probe
                            && family.zip(tls_address).is_some_and(|(family, address)| {
                                name_plans.has_tls_probe_at_endpoint(
                                    family,
                                    tls_source_port,
                                    address,
                                    tls_destination_port,
                                )
                            });
                        // По неполному ClientHello ранний план ещё нельзя
                        // выбрать. Точная проба по SYN разрешает штатную сборку.
                        let rtc_syn_probe = !controller_probe
                            && tls_destination_port != 443
                            && r2o_core::tls::is_discord_rtc_websocket_port(tls_destination_port)
                            && tls_host.as_deref().is_none_or(|host| {
                                r2o_core::tls::is_discord_rtc_websocket(host, tls_destination_port)
                            })
                            && tls_address.is_some_and(|address| {
                                name_plans.has_syn_endpoint_probe(
                                    std::net::SocketAddr::new(
                                        address.as_ip_addr(),
                                        tls_destination_port,
                                    ),
                                    tls_source_port,
                                )
                            });
                        let allow_tls = r2o_inline_hold_allowed(
                            packet_mode,
                            controller_probe,
                            installed_tls_probe || tls_record_candidate,
                        ) && (controller_probe
                            || rtc_syn_probe
                            || tls_record_candidate
                            || scoped_dns
                            || is_tls_plan(&plan)
                            || family.is_some_and(|family| match tls_host.as_deref() {
                                Some(host) => name_plans.has_tls_candidate_target_endpoint(
                                    Some(host),
                                    tls_address,
                                    family,
                                    tls_source_port,
                                    tls_destination_port,
                                ),
                                None => name_plans.has_tls_candidate(family),
                            }));
                        let http_source_port = if controller_probe {
                            packet_view
                                .as_ref()
                                .and_then(|view| view.tcp_segment(bytes))
                                .map(|tcp| tcp.source_port)
                                .unwrap_or(0)
                        } else {
                            0
                        };
                        let allow_http =
                            r2o_inline_hold_allowed(packet_mode, controller_probe, false)
                                && family.is_some_and(|family| {
                                    name_plans.has_http_candidate(family, http_source_port)
                                });
                        let observe_tls = !controller_probe
                            && (control.as_ref().is_some_and(ControlServer::is_connected)
                                || r2o_snapshot_control
                                    .as_ref()
                                    .is_some_and(ControlServer::is_connected));
                        let observe_http = !controller_probe
                            && control.as_ref().is_some_and(ControlServer::is_connected);
                        let tcp_flow_damaged = tcp_sessions.r2o_is_damaged_packet(bytes);
                        if tcp_flow_damaged || rpdb_observe_only {
                            let released = holding.r2o_release_damaged_flow(bytes);
                            r2o_flush_owned_hold_releases(
                                &mut holding,
                                &mut tcp_sessions,
                                raw.as_ref(),
                            );
                            release_accepting(&mut socket, &released);
                        }
                        // C `handle_udp`: при `saw_hello && plan_done` поток
                        // выходит ДО разбора содержимого, поэтому ни кольцо,
                        // ни снимок этой датаграммой не трогаются.
                        let quic_second_hello_skip = udp_sessions.r2o_second_hello_skip_note(bytes);
                        // C `fl->quic_deny` проверяется ДО кольца, сборки
                        // имени и выбора плана: повторный Initial снятого
                        // потока не должен попадать в снимок.
                        let quic_deny_skip =
                            !controller_probe && udp_sessions.r2o_quic_deny_for_packet(bytes);
                        quic_sessions.r2o_clear_quic_audit();
                        let quic_hello = if quic_second_hello_skip.is_some() || quic_deny_skip {
                            None
                        } else {
                            prefetched_quic_hello.take().or_else(|| {
                                // C пишет кольцо и собирает имя на любом
                                // клиентском Initial, а не только когда уже
                                // есть кандидат/канал контроллера. Проба
                                // контроллера имя получает, но своё кольцо и
                                // без `qsnap_done` не трогает.
                                if controller_probe {
                                    quic_sessions.r2o_capture_hello_probe_at_hook(bytes, queue_hook)
                                } else {
                                    quic_sessions.capture_hello_at_hook(bytes, queue_hook)
                                }
                            })
                        };
                        let shape_misses_before = name_plans.r2o_shape_misses();
                        // C на раннем выходе `saw_hello && plan_done` и в
                        // ветке `quic_deny` не доходит ни до выбора плана,
                        // ни до `shape_misses`.
                        use r2o_datapath::control::DnsProbeSelection;
                        let dns_probe = if rpdb_observe_only {
                            DnsProbeSelection::Unreserved
                        } else {
                            name_plans.select_dns_probe(bytes, queue_hook, controller_probe)
                        };
                        let selected = match dns_probe {
                            DnsProbeSelection::Matched(plan) => {
                                owned_dns_probe = true;
                                Some(plan)
                            }
                            DnsProbeSelection::DifferentQuestion => None,
                            DnsProbeSelection::Unreserved
                                if rpdb_observe_only
                                    || quic_second_hello_skip.is_some()
                                    || quic_deny_skip =>
                            {
                                None
                            }
                            DnsProbeSelection::Unreserved => name_plans
                                .select_with_quic_snapshot_at_hook_probe(
                                    bytes,
                                    quic_hello.as_ref().map(|hello| hello.host.as_slice()),
                                    quic_hook,
                                    controller_probe,
                                    queue_hook
                                        == Some(r2o_datapath::netlink::R2O_NF_INET_LOCAL_OUT),
                                    quic_hello
                                        .as_ref()
                                        .and_then(|hello| hello.snapshot.as_deref()),
                                    udp_replay.as_ref().map_or_else(
                                        || {
                                            packet
                                                .socket_uid
                                                .map(r2o_datapath::control::QuicSocketOwner::Packet)
                                        },
                                        |batch| {
                                            Some(r2o_datapath::control::QuicSocketOwner::Batch(
                                                batch,
                                            ))
                                        },
                                    ),
                                ),
                        };
                        if packet_view.as_ref().is_some_and(|view| view.protocol == 17) {
                            udp_selected_plan = Some(selected);
                        }
                        let selected_plan = selected.unwrap_or(
                            if rpdb_observe_only
                                || matches!(dns_probe, DnsProbeSelection::DifferentQuestion)
                            {
                                &observe_plan
                            } else {
                                &plan
                            },
                        );
                        address_stun_replan = selected_plan.transport == 17
                            && selected_plan.proto == r2o_core::plan::PROTO_VOICE
                            && selected_plan.ipfrag == 1
                            && udp_sessions.address_stun_can_fragment(bytes);
                        // Текст C `plan_done` считается по состоянию ДО
                        // отметки текущего приветствия: именованный Initial,
                        // впервые названный этим пакетом, в C ещё не взвёл
                        // `saw_hello` в момент проверки.
                        let voice_discovery_replan = selected_plan.transport == 17
                            && selected_plan.proto == r2o_core::plan::PROTO_VOICE
                            && selected_plan.r2o_is_discord_discovery_only();
                        let quic_plan_skip_note = if quic_deny_skip
                            || address_stun_replan
                            || owned_dns_probe
                            || voice_discovery_replan
                        {
                            None
                        } else {
                            quic_second_hello_skip.or_else(|| {
                                udp_sessions.r2o_plan_applied_skip_note(
                                    bytes,
                                    selected.is_some() || global_plan_present,
                                )
                            })
                        };
                        let mut first_named_hello = false;
                        if let Some(hello) = quic_hello.as_ref() {
                            let named = !hello.host.is_empty();
                            first_named_hello =
                                udp_sessions.r2o_mark_hello_seen(bytes, named) && named;
                        }
                        // C `out->quic_shape_miss`: только рост
                        // `d2k_plantab_shape_misses`, а не любой no-plan.
                        if quic_hello
                            .as_ref()
                            .is_some_and(|hello| !hello.host.is_empty())
                            && name_plans.r2o_shape_misses() != shape_misses_before
                        {
                            quic_sessions.r2o_note_quic_shape_miss();
                        }
                        // C `handle_udp`: плана нет ни по цели, ни общего — первый
                        // именованный hello даёт журнальный отказ NONE.
                        if quic_second_hello_skip.is_none()
                            && !quic_deny_skip
                            && !controller_probe
                            && let Some(note) = r2o_datapath::engine::r2o_udp_no_plan_note(
                                selected,
                                global_plan_present,
                                first_named_hello,
                            )
                            && let Some(key) =
                                r2o_datapath::control::flow_journal_key_for_packet(bytes)
                        {
                            let refused = RefusedEvent {
                                key,
                                code: r2o_datapath::flow_journal::R2O_JOURNAL_REFUSE_NONE,
                                plan_id: [0; 16],
                                trial_id: [0; 16],
                                client_shape: Some(r2o_udp_client_shape(bytes)),
                                execution_id: None,
                                binding: None,
                            };
                            r2o_refuse_coded(
                                &mut control,
                                &mut flow_journal,
                                journal_timestamp(&journal_origin),
                                &refused,
                                Some(note),
                                controller_probe,
                            );
                        }
                        udp_quic_deny = quic_second_hello_skip.is_none()
                            && !quic_deny_skip
                            && selected_plan.qdeny != 0
                            && !controller_probe;
                        if (packet_mode == RuntimeMode::Apply || rpdb_observe_only)
                            && quic_second_hello_skip.is_none()
                            && !quic_deny_skip
                        {
                            if !rpdb_observe_only && selected_plan.qdeny != 0 && !controller_probe {
                                quic_sessions.suppress_packet(bytes);
                            } else if !controller_probe {
                                observe_quic_packet(
                                    &mut quic_sessions,
                                    bytes,
                                    now,
                                    queue_hook,
                                    &mut flow_journal,
                                    &journal_origin,
                                );
                            }
                        }
                        if !controller_probe
                            && observe_tls
                            && let Some(hello) = quic_hello.as_ref()
                        {
                            // ARM_SHAPE transport 17: C отдаёт QSN-пачку как
                            // EV_SHAPE, R2O кэширует её для того же запроса.
                            // Снимок мог появиться позже имени (SNI-first
                            // неполный ClientHello) — кэш обновляется всегда.
                            if let Some(control) = control.as_mut()
                                && let Some((kind, response)) = control.observe_quic_hello(hello)
                            {
                                let _ = control.send_event(kind, &response);
                            }
                            // C `first_hello = named && !saw_hello`: HELLO
                            // уходит ровно один раз, даже если снимок полёта
                            // снят следующим Initial.
                            if hello.r2o_first_hello
                                && let Some(body) = hello.event_body()
                            {
                                send_hello_event(
                                    &mut control,
                                    &mut r2o_snapshot_control,
                                    &mut flow_journal,
                                    r2o_now_ns(),
                                    &body,
                                    None,
                                );
                            }
                        }
                        let hold_options = HoldOptions {
                            revision: name_plans.revision(),
                            allow_tls: allow_tls && !tcp_flow_damaged,
                            allow_http: allow_http && !tcp_flow_damaged,
                            observe_tls,
                            observe_http,
                            own_packets: raw.is_some()
                                && !rpdb_observe_only
                                && !tls_record_candidate,
                        };
                        holding.keep_tls_record_originals(tls_record_candidate);
                        let fed = if controller_probe {
                            holding.feed_controller_probe(packet_id, bytes, now, hold_options)
                        } else {
                            holding.feed_observing(packet_id, bytes, now, hold_options)
                        };
                        r2o_report_incomplete_captures(
                            &mut holding,
                            &tcp_sessions,
                            &mut control,
                            &mut flow_journal,
                            &journal_origin,
                        );
                        r2o_flush_owned_hold_releases(
                            &mut holding,
                            &mut tcp_sessions,
                            raw.as_ref(),
                        );
                        release_accepting(&mut socket, &fed.released);
                        match fed.outcome {
                            HoldOutcome::Pass => {
                                if packet_mode == RuntimeMode::Observe {
                                    PacketDecision::Accept
                                } else if selected_plan.tls_record_split.is_some() {
                                    start_tls_record_flow(
                                        &mut tls_records,
                                        bytes,
                                        std::iter::once(bytes),
                                        selected_plan,
                                        &name_plans,
                                        &mut tcp_sessions,
                                        raw.as_ref(),
                                        &mut next_execution_id,
                                        now,
                                    );
                                    PacketDecision::Accept
                                } else {
                                    let first_udp_packet =
                                        udp_sessions.r2o_is_first_client_packet(bytes);
                                    let tcp_syn_ack_seen =
                                        tcp_sessions.r2o_syn_ack_seen_for_packet(bytes);
                                    let mut conntrack_packet = R2oConntrackPacket::new(bytes);
                                    if !conntrack_gate.r2o_preflight_packet(
                                        &mut conntrack_packet,
                                        (selected.is_some() || global_plan_present)
                                            && quic_plan_skip_note.is_none()
                                            && !quic_deny_skip,
                                        first_udp_packet,
                                        tcp_syn_ack_seen,
                                    ) {
                                        r2o_note_conntrack_refusal(
                                            &mut tcp_sessions,
                                            &name_plans,
                                            &mut control,
                                            &mut flow_journal,
                                            &journal_origin,
                                            bytes,
                                            first_udp_packet,
                                            controller_probe,
                                        );
                                        PacketDecision::Accept
                                    } else {
                                        r2o_udp_decide_once_mode(
                                            &mut udp_sessions,
                                            &mut quic_sessions,
                                            selected_plan,
                                            bytes,
                                            controller_probe,
                                            quic_plan_skip_note,
                                            address_stun_replan
                                                || owned_dns_probe
                                                || voice_discovery_replan,
                                            || {
                                                let decision = if owned_dns_probe {
                                                    if selected_plan.transport == 6 {
                                                        r2o_datapath::engine::decide_with_dns_tcp_probe(
                                                            &mut tcp_sessions,
                                                            selected_plan,
                                                            bytes,
                                                            raw.as_ref().map_or(0, |raw| raw.tls_route_segment_cap(bytes)),
                                                        )
                                                    } else {
                                                        r2o_datapath::engine::decide_owned_dns_udp_probe(
                                                            selected_plan, bytes,
                                                        )
                                                    }
                                                } else {
                                                    decide_with_tcp_session_mode(
                                                        &mut tcp_sessions,
                                                        selected_plan,
                                                        bytes,
                                                        &mut control,
                                                        &mut flow_journal,
                                                        &journal_origin,
                                                        controller_probe,
                                                        raw.as_ref().map_or(0, |raw| {
                                                            raw.tls_route_segment_cap(bytes)
                                                        }),
                                                    )
                                                };
                                                let tcp_syn_ack_seen =
                                                    tcp_sessions.r2o_syn_ack_seen_for_packet(bytes);
                                                guard_packet_decision(
                                                    &mut conntrack_gate,
                                                    &mut conntrack_packet,
                                                    decision,
                                                    selected_plan.id,
                                                    first_udp_packet,
                                                    tcp_syn_ack_seen,
                                                )
                                            },
                                        )
                                    }
                                }
                            }
                            HoldOutcome::Waiting => continue,
                            HoldOutcome::OwnedWaiting => {
                                socket.send_verdict(packet_id, NF_DROP)?;
                                r2o_note_counter(&R2O_HOLD_OWNED, 1);
                                continue;
                            }
                            HoldOutcome::Drop if rpdb_observe_only => PacketDecision::Accept,
                            HoldOutcome::Drop => PacketDecision::Drop,
                            HoldOutcome::Ready { ids, packet } => {
                                let record_originals = holding.take_tls_record_originals();
                                if !controller_probe
                                    && let Some(mut hello) = tcp_hello_from_packet(&packet)
                                        .or_else(|| tcp_http_hello_from_packet(&packet))
                                {
                                    if let Some(has_timestamp) = tcp_sessions
                                        .r2o_client_offers_tcp_timestamps_for_packet(&packet)
                                    {
                                        hello.tcp_has_timestamp = Some(has_timestamp);
                                    }
                                    if let Some(options) =
                                        tcp_sessions.r2o_client_tcp_options_for_packet(&packet)
                                    {
                                        hello.tcp_options = Some(options.to_vec());
                                    }
                                    record_shape_tcp_options(&mut control, &hello);
                                    send_hello_event(
                                        &mut control,
                                        &mut r2o_snapshot_control,
                                        &mut flow_journal,
                                        r2o_now_ns(),
                                        &hello.event_body(),
                                        hello.shape_event_body(),
                                    );
                                }
                                r2o_note_tcp_no_plan_refusal(
                                    &mut tcp_sessions,
                                    &name_plans,
                                    &mut control,
                                    &mut flow_journal,
                                    &journal_origin,
                                    &packet,
                                    global_plan_present,
                                    controller_probe,
                                );
                                let decision = if packet_mode == RuntimeMode::Observe {
                                    PacketDecision::Accept
                                } else {
                                    let selected = name_plans.select_with_quic_host_at_hook_probe(
                                        &packet,
                                        None,
                                        queue_hook,
                                        controller_probe,
                                    );
                                    let selected_plan = selected.unwrap_or(&plan);
                                    let tcp_syn_ack_seen =
                                        tcp_sessions.r2o_syn_ack_seen_for_packet(&packet);
                                    let mut conntrack_packet = R2oConntrackPacket::new(&packet);
                                    if selected_plan.tls_record_split.is_some() {
                                        if record_originals.len() == ids.len() && !ids.is_empty() {
                                            start_tls_record_flow(
                                                &mut tls_records,
                                                &packet,
                                                record_originals.iter().map(Vec::as_slice),
                                                selected_plan,
                                                &name_plans,
                                                &mut tcp_sessions,
                                                raw.as_ref(),
                                                &mut next_execution_id,
                                                now,
                                            );
                                        }
                                        PacketDecision::Accept
                                    } else if selected_plan.input_tcp_flags.is_some() {
                                        PacketDecision::Accept
                                    } else if !conntrack_gate.r2o_preflight_packet(
                                        &mut conntrack_packet,
                                        selected.is_some() || global_plan_present,
                                        false,
                                        tcp_syn_ack_seen,
                                    ) {
                                        r2o_note_conntrack_refusal(
                                            &mut tcp_sessions,
                                            &name_plans,
                                            &mut control,
                                            &mut flow_journal,
                                            &journal_origin,
                                            &packet,
                                            false,
                                            controller_probe,
                                        );
                                        PacketDecision::Accept
                                    } else {
                                        let decision = decide_with_tcp_session_mode(
                                            &mut tcp_sessions,
                                            selected_plan,
                                            &packet,
                                            &mut control,
                                            &mut flow_journal,
                                            &journal_origin,
                                            controller_probe,
                                            raw.as_ref().map_or(0, |raw| {
                                                raw.tls_route_segment_cap(&packet)
                                            }),
                                        );
                                        guard_packet_decision(
                                            &mut conntrack_gate,
                                            &mut conntrack_packet,
                                            decision,
                                            selected_plan.id,
                                            false,
                                            tcp_syn_ack_seen,
                                        )
                                    }
                                };
                                r2o_log_http_trace(
                                    &name_plans,
                                    &plan,
                                    &packet,
                                    &decision,
                                    packet_mode,
                                    queue_hook,
                                    queue_mark,
                                    queue_outdev,
                                );
                                batch_ids = ids;
                                synthetic = Some(packet);
                                decision
                            }
                            HoldOutcome::OwnedReady {
                                ids,
                                packet,
                                originals,
                            } => {
                                socket.send_verdict(packet_id, NF_DROP)?;
                                r2o_note_counter(&R2O_HOLD_OWNED, 1);
                                if !controller_probe
                                    && let Some(mut hello) = tcp_hello_from_packet(&packet)
                                        .or_else(|| tcp_http_hello_from_packet(&packet))
                                {
                                    if let Some(has_timestamp) = tcp_sessions
                                        .r2o_client_offers_tcp_timestamps_for_packet(&packet)
                                    {
                                        hello.tcp_has_timestamp = Some(has_timestamp);
                                    }
                                    if let Some(options) =
                                        tcp_sessions.r2o_client_tcp_options_for_packet(&packet)
                                    {
                                        hello.tcp_options = Some(options.to_vec());
                                    }
                                    record_shape_tcp_options(&mut control, &hello);
                                    send_hello_event(
                                        &mut control,
                                        &mut r2o_snapshot_control,
                                        &mut flow_journal,
                                        r2o_now_ns(),
                                        &hello.event_body(),
                                        hello.shape_event_body(),
                                    );
                                }
                                r2o_note_tcp_no_plan_refusal(
                                    &mut tcp_sessions,
                                    &name_plans,
                                    &mut control,
                                    &mut flow_journal,
                                    &journal_origin,
                                    &packet,
                                    global_plan_present,
                                    controller_probe,
                                );
                                let decision = if packet_mode == RuntimeMode::Observe {
                                    PacketDecision::Accept
                                } else {
                                    let selected = name_plans.select_with_quic_host_at_hook_probe(
                                        &packet,
                                        None,
                                        queue_hook,
                                        controller_probe,
                                    );
                                    let selected_plan = selected.unwrap_or(&plan);
                                    let tcp_syn_ack_seen =
                                        tcp_sessions.r2o_syn_ack_seen_for_packet(&packet);
                                    let mut conntrack_packet = R2oConntrackPacket::new(&packet);
                                    if selected_plan.input_tcp_flags.is_some() {
                                        PacketDecision::Accept
                                    } else if !conntrack_gate.r2o_preflight_packet(
                                        &mut conntrack_packet,
                                        selected.is_some() || global_plan_present,
                                        false,
                                        tcp_syn_ack_seen,
                                    ) {
                                        r2o_note_conntrack_refusal(
                                            &mut tcp_sessions,
                                            &name_plans,
                                            &mut control,
                                            &mut flow_journal,
                                            &journal_origin,
                                            &packet,
                                            false,
                                            controller_probe,
                                        );
                                        PacketDecision::Accept
                                    } else {
                                        let decision = decide_with_tcp_session_mode(
                                            &mut tcp_sessions,
                                            selected_plan,
                                            &packet,
                                            &mut control,
                                            &mut flow_journal,
                                            &journal_origin,
                                            controller_probe,
                                            raw.as_ref().map_or(0, |raw| {
                                                raw.tls_route_segment_cap(&packet)
                                            }),
                                        );
                                        guard_packet_decision(
                                            &mut conntrack_gate,
                                            &mut conntrack_packet,
                                            decision,
                                            selected_plan.id,
                                            false,
                                            tcp_syn_ack_seen,
                                        )
                                    }
                                };
                                r2o_log_http_trace(
                                    &name_plans,
                                    &plan,
                                    &packet,
                                    &decision,
                                    packet_mode,
                                    queue_hook,
                                    queue_mark,
                                    queue_outdev,
                                );
                                batch_ids = ids;
                                batch_owned_originals = Some(originals);
                                synthetic = Some(packet);
                                decision
                            }
                            HoldOutcome::Observed { mut hello } => {
                                tcp_sessions.r2o_note_captured_client_shape(bytes, hello.shape);
                                if !controller_probe {
                                    if let Some(has_timestamp) = tcp_sessions
                                        .r2o_client_offers_tcp_timestamps_for_packet(bytes)
                                    {
                                        hello.tcp_has_timestamp = Some(has_timestamp);
                                    }
                                    if let Some(options) =
                                        tcp_sessions.r2o_client_tcp_options_for_packet(bytes)
                                    {
                                        hello.tcp_options = Some(options.to_vec());
                                    }
                                    record_shape_tcp_options(&mut control, &hello);
                                    send_hello_event(
                                        &mut control,
                                        &mut r2o_snapshot_control,
                                        &mut flow_journal,
                                        r2o_now_ns(),
                                        &hello.event_body(),
                                        hello.shape_event_body(),
                                    );
                                }
                                if packet_mode == RuntimeMode::Observe {
                                    PacketDecision::Accept
                                } else if selected_plan.tls_record_split.is_some() {
                                    start_tls_record_flow(
                                        &mut tls_records,
                                        bytes,
                                        std::iter::once(bytes),
                                        selected_plan,
                                        &name_plans,
                                        &mut tcp_sessions,
                                        raw.as_ref(),
                                        &mut next_execution_id,
                                        now,
                                    );
                                    PacketDecision::Accept
                                } else {
                                    let tcp_syn_ack_seen =
                                        tcp_sessions.r2o_syn_ack_seen_for_packet(bytes);
                                    let mut conntrack_packet = R2oConntrackPacket::new(bytes);
                                    if !conntrack_gate.r2o_preflight_packet(
                                        &mut conntrack_packet,
                                        selected.is_some() || global_plan_present,
                                        false,
                                        tcp_syn_ack_seen,
                                    ) {
                                        r2o_note_conntrack_refusal(
                                            &mut tcp_sessions,
                                            &name_plans,
                                            &mut control,
                                            &mut flow_journal,
                                            &journal_origin,
                                            bytes,
                                            false,
                                            controller_probe,
                                        );
                                        PacketDecision::Accept
                                    } else {
                                        let decision = decide_with_tcp_session_mode(
                                            &mut tcp_sessions,
                                            selected_plan,
                                            bytes,
                                            &mut control,
                                            &mut flow_journal,
                                            &journal_origin,
                                            controller_probe,
                                            raw.as_ref()
                                                .map_or(0, |raw| raw.tls_route_segment_cap(bytes)),
                                        );
                                        guard_packet_decision(
                                            &mut conntrack_gate,
                                            &mut conntrack_packet,
                                            decision,
                                            selected_plan.id,
                                            false,
                                            tcp_syn_ack_seen,
                                        )
                                    }
                                }
                            }
                            HoldOutcome::HttpResponse {
                                event,
                                portal,
                                redirect,
                                log,
                            } => {
                                if !controller_probe {
                                    response_candidate = Some(event);
                                    portal_candidate = portal;
                                    redirect_candidate = redirect;
                                    http80_log_candidate = log;
                                }
                                PacketDecision::Accept
                            }
                        }
                    } else {
                        PacketDecision::Accept
                    };
                    let ids = if batch_ids.is_empty() {
                        std::slice::from_ref(&packet_id)
                    } else {
                        batch_ids.as_slice()
                    };
                    let delivery_ids: &[u32] = if batch_owned_originals.is_some() {
                        &[]
                    } else {
                        ids
                    };
                    let redirect_packets = if packet_mode == RuntimeMode::Apply
                        && raw.is_some()
                        && let (Some(redirect), Some(event), Some(packet)) = (
                            redirect_candidate.as_deref(),
                            response_candidate.as_ref(),
                            original,
                        )
                        && name_plans.has_verified_https(&event.host, Instant::now())
                    {
                        build_http_redirect_packets(packet, redirect)
                    } else {
                        None
                    };
                    let tx_original = synthetic.as_deref().or(original);
                    let mut opaque_trial = None;
                    if !controller_probe
                        && !global_plan_present
                        && packet_mode == RuntimeMode::Apply
                        && matches!(decision, PacketDecision::Accept)
                        && synthetic.is_none()
                        && let (Some(opaque), Some(peer), Some(bytes), Some(received), Some(id)) = (
                            opaque_flows.as_mut(),
                            control.as_mut(),
                            original_from_queue,
                            raw_received,
                            packet.id,
                        )
                        && peer.is_connected()
                    {
                        use r2o_datapath::raw_discovery::{Observation, QueueReception};
                        let context = tcp_sessions.raw_context(bytes);
                        if let Some(udp_context) = udp_sessions.raw_context(bytes)
                            && let Some((sample, prior_reply)) = opaque.udp(bytes, udp_context, now)
                        {
                            let mut body = [0; r2o_core::raw_flow::Sample::WIDTH + 1];
                            body[..r2o_core::raw_flow::Sample::WIDTH]
                                .copy_from_slice(&sample.encode());
                            body[r2o_core::raw_flow::Sample::WIDTH] = u8::from(prior_reply);
                            peer.send_event(r2o_core::raw_flow::EVENT_RAW_UDP_REPEAT, &body)?;
                        }
                        let captured_ns = packet.timestamp_ns.filter(|&timestamp| {
                            received_wall
                                .and_then(|received| {
                                    received.checked_sub(Duration::from_nanos(timestamp))
                                })
                                .is_some_and(|age| age < Duration::from_secs(2))
                        });
                        let reception = QueueReception {
                            id,
                            batch: udp_receive_seq,
                            received,
                            kernel_ns: captured_ns,
                        };
                        match opaque.tcp(bytes, context, reception) {
                            Some(Observation::Measured(sample)) => peer.send_event(
                                r2o_core::raw_flow::EVENT_RAW_MEASURED,
                                &sample.encode(),
                            )?,
                            Some(Observation::Confirmed(report)) => peer.send_event(
                                r2o_core::raw_flow::EVENT_RAW_RESULT,
                                &report.encode(),
                            )?,
                            Some(Observation::UnprovenAck(endpoint)) => {
                                eprintln!(
                                    "RAW TCP {endpoint}: inconclusive (свежесть обратного ACK после отправки не подтверждена)"
                                );
                            }
                            Some(Observation::Attempt(trial)) => {
                                opaque_trial = Some(trial);
                                let route_maxlen =
                                    raw.as_ref().map_or(0, |raw| raw.packet_route_maxlen(bytes));
                                let mut packet = R2oConntrackPacket::new(bytes);
                                if conntrack_gate.r2o_preflight_packet(
                                    &mut packet,
                                    true,
                                    false,
                                    true,
                                ) {
                                    let candidate = r2o_datapath::engine::decide_raw_tcp_packet(
                                        trial.plan,
                                        trial.sample.profile,
                                        bytes,
                                        route_maxlen,
                                    );
                                    decision = guard_packet_decision(
                                        &mut conntrack_gate,
                                        &mut packet,
                                        candidate,
                                        trial.plan,
                                        false,
                                        true,
                                    );
                                }
                            }
                            None => {}
                        }
                    }
                    let tx_sequence = tx_original.and_then(|packet| {
                        r2o_core::packet::PacketView::parse(packet)?
                            .tcp_segment(packet)
                            .map(|segment| segment.sequence)
                    });
                    // C `handle_udp` `refuse`: отказы, у которых нет плана и
                    // нет кода, всё равно обязаны попасть в журнал с текстом
                    // причины. Иначе «план не применился» неотличим от
                    // «пакета не было».
                    if !controller_probe
                        && let PacketDecision::RefusedUdp { note } = &decision
                        && let Some(packet) = tx_original
                        && let Some(key) =
                            r2o_datapath::control::flow_journal_key_for_packet(packet)
                        && (key[37] == 17
                            || key[37] == 6 && tcp_hello_from_packet(packet).is_some())
                    {
                        let client_shape = if key[37] == 6 {
                            // C `session.c:2382`: журнал только для
                            // разобранного ClientHello.
                            name_plans.r2o_observed_tcp_shape(packet, false)
                        } else if key[37] == 17 {
                            Some(r2o_udp_client_shape(packet))
                        } else {
                            None
                        };
                        let refused = RefusedEvent {
                            key,
                            code: r2o_datapath::flow_journal::R2O_JOURNAL_REFUSE_NONE,
                            plan_id: [0; 16],
                            trial_id: [0; 16],
                            client_shape,
                            execution_id: None,
                            binding: None,
                        };
                        r2o_refuse_coded(
                            &mut control,
                            &mut flow_journal,
                            journal_timestamp(&journal_origin),
                            &refused,
                            Some(note),
                            controller_probe,
                        );
                    }
                    let refused_plan = match &decision {
                        PacketDecision::Refused { plan_id } => Some((
                            *plan_id,
                            r2o_datapath::flow_journal::R2O_JOURNAL_REFUSE_NOT_APPLIED,
                        )),
                        PacketDecision::FlowUnfit { plan_id } => Some((
                            *plan_id,
                            r2o_datapath::flow_journal::R2O_JOURNAL_REFUSE_FLOW_UNFIT,
                        )),
                        _ => None,
                    };
                    if !controller_probe
                        && let (Some((plan_id, code)), Some(packet)) = (refused_plan, tx_original)
                        && let Some(key) =
                            r2o_datapath::control::flow_journal_key_for_packet(packet)
                        && key[37] == 6
                    {
                        let trial_id = name_plans
                            .applied_event_for_packet_at_hook(packet, next_execution_id, quic_hook)
                            .filter(|event| event.plan_id == plan_id)
                            .map_or([0; 16], |event| event.trial_id);
                        let refused = RefusedEvent {
                            key,
                            code,
                            plan_id,
                            trial_id,
                            client_shape: tcp_hello_from_packet(packet).map(|hello| hello.shape),
                            execution_id: None,
                            binding: None,
                        };
                        r2o_refuse_coded(
                            &mut control,
                            &mut flow_journal,
                            journal_timestamp(&journal_origin),
                            &refused,
                            None,
                            controller_probe,
                        );
                    }
                    let decision_execution_id = if matches!(
                        &decision,
                        PacketDecision::Replace(_) | PacketDecision::Transmit { .. }
                    ) && tx_original.is_some()
                    {
                        let execution_id = next_execution_id;
                        next_execution_id = next_execution_id.wrapping_add(1).max(1);
                        Some(execution_id)
                    } else {
                        None
                    };
                    let (r2o_n_out, r2o_original_taken) = match &decision {
                        PacketDecision::Replace(_) => (1_usize, true),
                        PacketDecision::Transmit { packets, fate } => {
                            (packets.len(), *fate == OriginalFate::Drop)
                        }
                        _ => (0, false),
                    };
                    let tcp_execution = if opaque_trial.is_none() {
                        tx_original
                            .zip(decision_execution_id)
                            .and_then(|(packet, id)| {
                                tcp_sessions
                                    .r2o_begin_execution(packet, id, r2o_n_out, r2o_original_taken)
                                    .map(|key| R2oTcpExecution { key, id })
                            })
                    } else {
                        None
                    };
                    let mut applied_candidate = decision_execution_id.and_then(|execution_id| {
                        tx_original.and_then(|bytes| {
                            if let Some(selected) = udp_selected_plan {
                                return name_plans.applied_event_for_plan(
                                    bytes,
                                    execution_id,
                                    selected?,
                                );
                            }
                            name_plans.applied_event_for_packet_at_hook_probe(
                                bytes,
                                execution_id,
                                if owned_dns_probe {
                                    queue_hook
                                } else {
                                    quic_hook
                                },
                                controller_probe,
                            )
                        })
                    });
                    if !controller_probe && let Some(event) = applied_candidate.as_ref() {
                        flow_journal
                            .record_plan_prepared(journal_timestamp(&journal_origin), event);
                        if event.key[37] == 6
                            && matches!(
                                queue_hook,
                                Some(
                                    r2o_datapath::netlink::R2O_NF_INET_FORWARD
                                        | r2o_datapath::netlink::R2O_NF_INET_POST_ROUTING
                                )
                            )
                            && let Some(packet_bytes) = tx_original
                        {
                            let route = client_route_watch_healthy
                                .then(|| {
                                    r2o_datapath::r2o_route::R2oClientRoute::new(
                                        packet_bytes,
                                        R2oRoutePacket {
                                            family: route_family,
                                            outbound: true,
                                            mark: queue_mark,
                                            probe_mark: options.probe_mark,
                                            datapath_mark: options.mark,
                                            output_ifindex: queue_outdev,
                                        },
                                        packet.input_device,
                                        &route_gate,
                                    )
                                })
                                .flatten();
                            tcp_sessions.capture_client_tls(
                                packet_bytes,
                                event,
                                route,
                                route_generation,
                                now,
                            );
                        }
                    }
                    let mut execution_succeeded = false;
                    let mut response_delivered = false;
                    let mut http80_swap_outcome: Option<bool> = None;
                    let mut udp_batch_handled = false;
                    let mut udp_batch_deferred = false;
                    let mut udp_head_verdict = NF_ACCEPT;
                    if let Some((replacement, reset)) = redirect_packets {
                        if ids.len() == 1 {
                            let id = ids[0];
                            if let Err(error) = socket.send_replacement(id, &replacement) {
                                eprintln!("r2o-datapath: не отправлен HTTPS verdict: {error}");
                                holding.r2o_apply_http_swap_result(None, None, false);
                                http80_swap_outcome = Some(false);
                                socket.send_verdict(id, NF_ACCEPT)?;
                                if let Some(event) = applied_candidate.as_ref() {
                                    flow_journal.record_execution_failure(
                                        journal_timestamp(&journal_origin),
                                        event,
                                        r2o_datapath::flow_journal::R2O_JOURNAL_REFUSE_SEND,
                                        false,
                                    );
                                }
                            } else {
                                if let Some(raw) = raw.as_ref()
                                    && let Err(error) = raw.send_packet(&reset)
                                {
                                    eprintln!(
                                        "r2o-datapath: не отправлен сброс исходного HTTP-потока: {error}"
                                    );
                                }
                                holding.r2o_apply_http_swap_result(
                                    response_candidate.as_deref(),
                                    portal_candidate.as_mut(),
                                    true,
                                );
                                http80_swap_outcome = Some(true);
                            }
                            response_delivered = true;
                        } else {
                            send_verdicts(&mut socket, delivery_ids, NF_ACCEPT, false)?;
                            response_delivered = true;
                        }
                    } else {
                        match decision {
                            PacketDecision::Accept
                            | PacketDecision::SkippedUdp { .. }
                            | PacketDecision::Refused { .. }
                            | PacketDecision::RefusedUdp { .. }
                            | PacketDecision::FlowUnfit { .. } => {
                                let late_tail = original
                                    .filter(|_| !rpdb_observe_only && udp_replay.is_none())
                                    .map_or(R2oUdpLateTail::Unhandled, |bytes| {
                                        r2o_udp_handle_late_tail(
                                            &mut socket,
                                            raw.as_ref(),
                                            &route_gate,
                                            options.probe_mark,
                                            &mut udp_follow,
                                            &mut udp_deferred_verdicts,
                                            &mut udp_deferred_resends,
                                            packet_id,
                                            packet.mark.unwrap_or(0),
                                            bytes,
                                            Instant::now(),
                                            follow_receive_seq,
                                            false,
                                        )
                                    });
                                let needs_verdict = late_tail == R2oUdpLateTail::Unhandled;
                                if needs_verdict {
                                    send_verdicts(&mut socket, delivery_ids, NF_ACCEPT, false)?;
                                    if let Some(originals) = batch_owned_originals.as_ref() {
                                        r2o_resend_owned_originals(raw.as_ref(), originals);
                                    }
                                }
                                if (needs_verdict || late_tail == R2oUdpLateTail::Forwarded)
                                    && packet_mode == RuntimeMode::Apply
                                    && !controller_probe
                                    && let Some(bytes) = original
                                {
                                    if needs_verdict
                                        && !rpdb_observe_only
                                        && udp_replay.is_none()
                                        && batch_owned_originals.is_none()
                                        && delivery_ids == [packet_id]
                                        && let Some(packet) = voice_discovery_packet
                                        && let Some(control) = control.as_mut()
                                        && let Some(connection) =
                                            control.voice_observation_connection()
                                        && let Some(observation) = voice_sessions
                                            .observe_accepted_discovery(packet, connection)
                                        && let Some(body) = observation.event_body()
                                    {
                                        // Потеря уведомления оставляет обычное ожидание контроллера.
                                        let _ = control.try_send_event(
                                            r2o_core::control::EVENT_R2O_VOICE_DISCOVERY_OBSERVATION,
                                            &body,
                                        );
                                    }
                                    observe_voice_trial_rtp_packet(
                                        &mut voice_trial_proofs,
                                        bytes,
                                        now,
                                        &mut control,
                                        &mut flow_journal,
                                        &journal_origin,
                                    );
                                    if needs_verdict && udp_replay.is_none() {
                                        r2o_udp_mark_plain_pass(
                                            &udp_sessions,
                                            &mut udp_follow,
                                            &route_gate,
                                            options.probe_mark,
                                            packet.mark.unwrap_or(0),
                                            bytes,
                                            queue_hook,
                                            now,
                                            udp_receive_seq,
                                            raw.is_some(),
                                        );
                                    }
                                }
                                response_delivered = true;
                            }
                            PacketDecision::Drop => {
                                if udp_quic_deny && let Some(batch) = udp_replay.as_ref() {
                                    let all_ids = batch
                                        .packets
                                        .iter()
                                        .map(|packet| packet.id)
                                        .collect::<Vec<_>>();
                                    send_verdicts(&mut socket, &all_ids, NF_DROP, true)?;
                                    udp_batch_handled = true;
                                } else {
                                    send_verdicts(&mut socket, delivery_ids, NF_DROP, true)?;
                                    udp_head_verdict = NF_DROP;
                                }
                            }
                            PacketDecision::Replace(replacement) => {
                                if let Some(originals) = batch_owned_originals.as_ref() {
                                    if let Some(raw) = raw.as_ref() {
                                        if let Err(error) = raw.send_packet(&replacement) {
                                            eprintln!(
                                                "r2o-datapath: не отправлен raw replacement удержанного TLS: {error}"
                                            );
                                            r2o_resend_owned_originals(Some(raw), originals);
                                        } else {
                                            execution_succeeded = true;
                                        }
                                    }
                                } else if ids.len() == 1 {
                                    let id = ids[0];
                                    if let Err(error) = socket.send_replacement(id, &replacement) {
                                        eprintln!(
                                            "r2o-datapath: не отправлен replacement verdict: {error}"
                                        );
                                        socket.send_verdict(id, NF_ACCEPT)?;
                                        if let Some(event) = applied_candidate.as_ref() {
                                            flow_journal.record_execution_failure(
                                                journal_timestamp(&journal_origin),
                                                event,
                                                r2o_datapath::flow_journal::R2O_JOURNAL_REFUSE_SEND,
                                                false,
                                            );
                                        }
                                        let damaged = r2o_finish_tcp_execution(
                                            &mut tcp_sessions,
                                            tcp_execution,
                                            false,
                                            false,
                                            false,
                                            false,
                                        );
                                        if damaged {
                                            r2o_release_damaged_tcp_hold(
                                                &mut socket,
                                                raw.as_ref(),
                                                &mut holding,
                                                &mut tcp_sessions,
                                                tx_original,
                                            );
                                        }
                                        response_delivered = true;
                                    } else {
                                        execution_succeeded = true;
                                    }
                                } else {
                                    send_verdicts(&mut socket, delivery_ids, NF_ACCEPT, false)?;
                                    r2o_finish_tcp_execution(
                                        &mut tcp_sessions,
                                        tcp_execution,
                                        false,
                                        false,
                                        false,
                                        false,
                                    );
                                    response_delivered = true;
                                }
                            }
                            PacketDecision::Transmit { packets, fate } => {
                                let deferred_due = r2o_udp_deferred_due(&packets, now);
                                let Some(tx_original) = tx_original else {
                                    if let Some(batch) = udp_replay.as_ref() {
                                        let all_ids = batch
                                            .packets
                                            .iter()
                                            .map(|packet| packet.id)
                                            .collect::<Vec<_>>();
                                        release_accepting(&mut socket, &all_ids);
                                    } else {
                                        send_verdicts(&mut socket, delivery_ids, NF_ACCEPT, false)?;
                                    }
                                    if let Some(originals) = batch_owned_originals.as_ref() {
                                        r2o_resend_owned_originals(raw.as_ref(), originals);
                                    }
                                    if let Some(event) = applied_candidate.as_ref() {
                                        flow_journal.record_execution_failure(
                                            journal_timestamp(&journal_origin),
                                            event,
                                            r2o_datapath::flow_journal::R2O_JOURNAL_REFUSE_SEND,
                                            false,
                                        );
                                    }
                                    continue;
                                };
                                match transmit_many(
                                    &mut socket,
                                    raw.as_ref(),
                                    &mut scheduled,
                                    &mut icmp_guard,
                                    if udp_replay.is_some() {
                                        &[]
                                    } else {
                                        delivery_ids
                                    },
                                    tx_original,
                                    packets,
                                    fate,
                                    &journal_origin,
                                )? {
                                    TransmissionOutcome::Complete => {
                                        let originals_failed = fate == OriginalFate::Pass
                                            && batch_owned_originals.as_ref().is_some_and(
                                                |originals| {
                                                    r2o_resend_owned_originals(
                                                        raw.as_ref(),
                                                        originals,
                                                    ) != 0
                                                },
                                            );
                                        if originals_failed {
                                            // C `original_failed`: несостоявшийся
                                            // возврат оригинала — отказ попытки
                                            // REFUSE_SEND, а не «план доисполнен».
                                            let damaged = r2o_finish_tcp_execution(
                                                &mut tcp_sessions,
                                                tcp_execution,
                                                false,
                                                false,
                                                true,
                                                true,
                                            );
                                            if let Some(event) = applied_candidate.as_ref() {
                                                flow_journal.record_execution_failure(
                                                    journal_timestamp(&journal_origin),
                                                    event,
                                                    r2o_datapath::flow_journal::R2O_JOURNAL_REFUSE_SEND,
                                                    damaged,
                                                );
                                            }
                                        } else {
                                            execution_succeeded = true;
                                        }
                                        if udp_replay.is_some() {
                                            let verdict = if fate == OriginalFate::Pass {
                                                NF_ACCEPT
                                            } else {
                                                NF_DROP
                                            };
                                            send_verdicts(
                                                &mut socket,
                                                std::slice::from_ref(&packet_id),
                                                verdict,
                                                verdict == NF_DROP,
                                            )?;
                                            udp_head_verdict = verdict;
                                        }
                                        response_delivered = fate == OriginalFate::Pass;
                                        if udp_replay.is_none()
                                            && fate == OriginalFate::Drop
                                            && raw.is_some()
                                            && r2o_core::packet::PacketView::parse(tx_original)
                                                .is_some_and(|view| view.protocol == 17)
                                        {
                                            r2o_udp_mark_planned(
                                                &mut udp_follow,
                                                &route_gate,
                                                options.probe_mark,
                                                packet.mark.unwrap_or(0),
                                                tx_original,
                                                now,
                                                None,
                                                udp_receive_seq,
                                                true,
                                            );
                                        }
                                    }
                                    TransmissionOutcome::Pending {
                                        ticket,
                                        r2o_sends_done,
                                        payload_on_wire,
                                    } => {
                                        if fate == OriginalFate::Pass
                                            && let Some(originals) = batch_owned_originals.as_ref()
                                        {
                                            r2o_resend_owned_originals(raw.as_ref(), originals);
                                        }
                                        response_delivered = fate == OriginalFate::Pass;
                                        let due = deferred_due.unwrap_or_else(Instant::now);
                                        if let Some(batch) = udp_replay.as_ref() {
                                            let head_already_released = fate == OriginalFate::Drop
                                                || batch.packets.len() == 1;
                                            if head_already_released
                                                && let Some(head) = batch.packets.first()
                                            {
                                                socket.send_verdict(
                                                    head.id,
                                                    if fate == OriginalFate::Drop {
                                                        NF_DROP
                                                    } else {
                                                        NF_ACCEPT
                                                    },
                                                )?;
                                            }
                                            let head_packet = batch
                                                .packets
                                                .first()
                                                .map(|head| head.packet.clone())
                                                .unwrap_or_default();
                                            if batch.packets.len() > 1 {
                                                pending_udp_releases.insert(
                                                    ticket,
                                                    PendingUdpRelease {
                                                        packets: batch.packets.clone(),
                                                        fate,
                                                        payload_on_wire,
                                                        head_already_released,
                                                        r2o_execution: tcp_execution.or_else(
                                                            || {
                                                                applied_candidate.as_ref().map(
                                                                    |event| R2oTcpExecution {
                                                                        key: event.key,
                                                                        id: event.execution_id,
                                                                    },
                                                                )
                                                            },
                                                        ),
                                                    },
                                                );
                                            }
                                            udp_batch_deferred = true;
                                            if (fate == OriginalFate::Drop
                                                || batch.packets.len() == 1)
                                                && !head_packet.is_empty()
                                                && raw.is_some()
                                                && batch.packets.first().is_some_and(|head| {
                                                    r2o_udp_packet_is_neutral(
                                                        &route_gate,
                                                        options.probe_mark,
                                                        head.mark,
                                                        &head.packet,
                                                    )
                                                })
                                            {
                                                udp_follow.r2o_mark(
                                                    &head_packet,
                                                    now,
                                                    Some(due),
                                                    udp_receive_seq,
                                                );
                                            }
                                        }
                                        if udp_replay.is_none()
                                            && fate == OriginalFate::Drop
                                            && raw.is_some()
                                        {
                                            r2o_udp_mark_planned(
                                                &mut udp_follow,
                                                &route_gate,
                                                options.probe_mark,
                                                packet.mark.unwrap_or(0),
                                                tx_original,
                                                now,
                                                Some(due),
                                                udp_receive_seq,
                                                true,
                                            );
                                        }
                                        if !udp_batch_handled {
                                            let event = applied_candidate.take();
                                            let r2o_is_udp =
                                                r2o_core::packet::PacketView::parse(tx_original)
                                                    .is_some_and(|view| view.protocol == 17);
                                            if event.is_some()
                                                || r2o_is_udp
                                                || tcp_execution.is_some()
                                            {
                                                let voice_request = event
                                                    .as_ref()
                                                    .is_some_and(|event| {
                                                        event.binding.kind == 2
                                                            && event.binding.temporary
                                                    })
                                                    .then(|| tx_original.to_vec());
                                                let r2o_udp_packet =
                                                    r2o_is_udp.then(|| tx_original.to_vec());
                                                pending_applied.insert(
                                                    ticket,
                                                    PendingApplied {
                                                        event,
                                                        tcp_execution,
                                                        sequence: tx_sequence,
                                                        voice_request,
                                                        r2o_udp_packet,
                                                        r2o_tcp_packet: tcp_execution
                                                            .map(|_| tx_original.to_vec()),
                                                        r2o_sends_done,
                                                        payload_on_wire,
                                                        original_spent: !udp_batch_deferred,
                                                        original_taken: fate == OriginalFate::Drop,
                                                    },
                                                );
                                            }
                                        }
                                    }
                                    TransmissionOutcome::Failed {
                                        code,
                                        r2o_sends_done,
                                        payload_on_wire,
                                        original_spent,
                                        original_taken,
                                    } => {
                                        if (fate == OriginalFate::Pass || !original_taken)
                                            && let Some(originals) = batch_owned_originals.as_ref()
                                        {
                                            r2o_resend_owned_originals(raw.as_ref(), originals);
                                        }
                                        if let Some(batch) = udp_replay.as_ref() {
                                            let pending = PendingUdpRelease {
                                                packets: batch.packets.clone(),
                                                fate,
                                                payload_on_wire,
                                                head_already_released: false,
                                                r2o_execution: tcp_execution.or_else(|| {
                                                    applied_candidate.as_ref().map(|event| {
                                                        R2oTcpExecution {
                                                            key: event.key,
                                                            id: event.execution_id,
                                                        }
                                                    })
                                                }),
                                            };
                                            udp_head_verdict =
                                                if fate == OriginalFate::Drop && payload_on_wire {
                                                    NF_DROP
                                                } else {
                                                    NF_ACCEPT
                                                };
                                            r2o_release_delayed_udp_batch(
                                                &mut socket,
                                                pending,
                                                false,
                                            );
                                            udp_batch_handled = true;
                                        }
                                        if let Some(event) = applied_candidate.as_ref() {
                                            flow_journal.record_execution_failure(
                                                journal_timestamp(&journal_origin),
                                                event,
                                                code,
                                                r2o_execution_is_damaged(
                                                    event.key[37],
                                                    payload_on_wire,
                                                    original_spent,
                                                    original_taken,
                                                ),
                                            );
                                        }
                                        let damaged = r2o_finish_tcp_execution(
                                            &mut tcp_sessions,
                                            tcp_execution,
                                            false,
                                            payload_on_wire,
                                            original_spent,
                                            original_taken,
                                        );
                                        if damaged {
                                            r2o_release_damaged_tcp_hold(
                                                &mut socket,
                                                raw.as_ref(),
                                                &mut holding,
                                                &mut tcp_sessions,
                                                Some(tx_original),
                                            );
                                        }
                                        udp_sessions.r2o_note_execution_failure(
                                            tx_original,
                                            r2o_sends_done,
                                            payload_on_wire,
                                            false,
                                            fate == OriginalFate::Drop,
                                        );
                                    }
                                }
                            }
                        }
                    }
                    if let Some(batch) = udp_replay.as_ref()
                        && !udp_batch_deferred
                        && !udp_batch_handled
                    {
                        r2o_release_udp_batch(
                            &mut socket,
                            raw.as_ref(),
                            &route_gate,
                            options.probe_mark,
                            now,
                            batch,
                            udp_head_verdict,
                            true,
                            &mut udp_follow,
                            udp_receive_seq,
                        );
                    }
                    if !controller_probe && let Some(mut event) = response_candidate {
                        if !response_delivered {
                            holding.r2o_http_delivery_rejected(&mut event);
                            portal_candidate = None;
                        }
                        send_http_response_event(&mut control, &event);
                        if let Some(portal) = portal_candidate {
                            let outcome = match http80_swap_outcome {
                                Some(true) => "замена: клиенту 307 на https, серверу RST",
                                Some(false) => {
                                    "замена НЕ ушла (вердикт с заменой отвергнут) — вставка пропущена как есть, поток не тронут"
                                }
                                None if raw.is_some() => {
                                    "HTTPS имени не подтверждён и не срезан — пропущена клиенту как есть"
                                }
                                None => "наблюдение — пропущена как есть",
                            };
                            if let Some(log) = http80_log_candidate.as_ref() {
                                r2o_log_http80_portal(log, outcome);
                            }
                            send_http_portal_event(&mut control, &portal);
                        }
                    }
                    if execution_succeeded {
                        r2o_finish_tcp_execution(
                            &mut tcp_sessions,
                            tcp_execution,
                            true,
                            false,
                            false,
                            false,
                        );
                    }
                    if let Some((trial, opaque)) = opaque_trial.zip(opaque_flows.as_mut())
                        && let Some(report) = opaque.finish(
                            trial,
                            decision_execution_id.filter(|_| execution_succeeded),
                            Instant::now(),
                            r2o_raw_wall_ns(),
                        )
                        && let Some(peer) = control.as_mut()
                    {
                        peer.send_event(r2o_core::raw_flow::EVENT_RAW_RESULT, &report.encode())?;
                    }
                    if execution_succeeded && let Some(event) = applied_candidate {
                        if !controller_probe && let Some(packet) = tx_original {
                            if address_stun_replan {
                                udp_sessions.note_address_stun_fragmented(packet);
                            }
                            if !address_stun_replan || udp_sessions.address_stun_provable(packet) {
                                voice_trial_proofs.note_applied(packet, &event, Instant::now());
                            }
                        }
                        if !controller_probe && let Some(sequence) = tx_sequence {
                            holding.note_http_execution(sequence, &event);
                        }
                        send_applied_event(
                            &mut tcp_sessions,
                            &mut control,
                            &mut flow_journal,
                            r2o_now_ns(),
                            &event,
                        );
                    }
                }
            }
            flush_scheduled(
                &mut socket,
                raw.as_ref(),
                &route_gate,
                options.probe_mark,
                &mut scheduled,
                &mut pending_applied,
                &mut pending_udp_releases,
                &mut udp_follow,
                &mut udp_deferred_verdicts,
                &mut udp_deferred_resends,
                &mut tcp_sessions,
                &mut udp_sessions,
                &mut control,
                &mut holding,
                &mut voice_trial_proofs,
                &mut flow_journal,
                &journal_origin,
            );
            r2o_flush_deferred_udp(
                &mut socket,
                raw.as_ref(),
                &mut udp_follow,
                &mut udp_deferred_verdicts,
                &mut udp_deferred_resends,
                Instant::now(),
            );
            use r2o_core::control::{
                ClientTlsEvent, ClientTlsLevel, ClientTlsPath, EVENT_R2O_CLIENT_TLS,
            };
            while let Ok(mut signal) = client_paths.try_recv() {
                client_path_pending = false;
                if !tcp_sessions.client_tls_signal_current(&signal.event) {
                    continue;
                }
                if !client_route_watch_healthy || signal.route_generation != route_generation {
                    signal.event.path = ClientTlsPath::Unknown;
                }
                if let Some(peer) = control.as_mut() {
                    let _ = peer.try_send_event(
                        EVENT_R2O_CLIENT_TLS,
                        signal.event.event_body(&mut [0; ClientTlsEvent::MAX_LEN]),
                    );
                }
            }
            while let Some(signal) = tcp_sessions.pop_client_tls() {
                let Some(peer) = control.as_mut().filter(|peer| peer.is_connected()) else {
                    continue;
                };
                let now = Instant::now();
                if signal.event.level == ClientTlsLevel::FatalAlert
                    && client_route_watch_healthy
                    && signal.route.is_some()
                    && signal.route_generation == route_generation
                    && !client_path_pending
                    && now >= next_client_lookup
                    && route_requests
                        .try_send(RouteRequest::ClientTls(signal))
                        .is_ok()
                {
                    client_path_pending = true;
                    next_client_lookup = now + Duration::from_secs(2);
                    continue;
                }
                let _ = peer.try_send_event(
                    EVENT_R2O_CLIENT_TLS,
                    signal.event.event_body(&mut [0; ClientTlsEvent::MAX_LEN]),
                );
            }
            if let Some(control) = control.as_mut() {
                if control.is_connected() {
                    send_journal_updates(control, &flow_journal, &mut journal_seen)?;
                } else {
                    journal_seen = 0;
                    journal_peer_connected = false;
                }
            }
        }
    }

    fn send_journal_snapshot(
        control: &mut ControlServer,
        journal: &R2oFlowJournal,
    ) -> io::Result<()> {
        for entry in journal.iter() {
            let frame = entry
                .to_event_frame()
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
            control.send_event(frame.kind, &frame.body)?;
        }
        let summary = R2oFlowJournalSummary {
            added: journal.added(),
            dropped: journal.dropped(),
            count: journal.count() as u32,
        }
        .to_event_frame();
        control.send_event(summary.kind, &summary.body)
    }

    fn send_journal_updates(
        control: &mut ControlServer,
        journal: &R2oFlowJournal,
        seen: &mut u64,
    ) -> io::Result<()> {
        let added = journal.added();
        if added <= *seen {
            return Ok(());
        }
        let count = journal.count();
        let fresh = added - *seen;
        let from = if fresh >= count as u64 {
            0
        } else {
            count - fresh as usize
        };
        for entry in journal.iter().skip(from) {
            let frame = entry
                .to_event_frame()
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
            control.send_event(frame.kind, &frame.body)?;
        }
        *seen = added;
        Ok(())
    }

    /// C `--log` (`d2kd.c:1236-1245`): `freopen(path, "a", stdout/stderr)`
    /// до первой печати. В Rust перенаправляем fd 1/2 на один append-файл;
    /// stderr в Rust небуферизован, stdout — построчный, как `_IOLBF`.
    fn r2o_install_log(path: &std::path::Path) -> io::Result<()> {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::OpenOptionsExt;
        let file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o644)
            .open(path)?;
        let fd = file.as_raw_fd();
        for target in [libc::STDOUT_FILENO, libc::STDERR_FILENO] {
            if unsafe { libc::dup2(fd, target) } < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }

    static R2O_HEALTH_LAST_MS: R2oAtomicU64 = R2oAtomicU64::new(0);

    /// Поле 22
    /// `/proc/self/stat` после закрывающей скобки comm.
    fn r2o_proc_start_ticks() -> u64 {
        let Ok(stat) = std::fs::read_to_string("/proc/self/stat") else {
            return 0;
        };
        let Some((_, fields)) = stat.rsplit_once(") ") else {
            return 0;
        };
        fields
            .split_ascii_whitespace()
            .nth(19)
            .and_then(|field| field.parse::<u64>().ok())
            .unwrap_or(0)
    }

    fn r2o_boot_id() -> String {
        match std::fs::read_to_string("/proc/sys/kernel/random/boot_id") {
            Ok(text) => {
                let trimmed = text.trim();
                if trimmed.is_empty() {
                    "unknown".to_owned()
                } else {
                    trimmed.to_owned()
                }
            }
            Err(_) => "local".to_owned(),
        }
    }

    /// `D2KH1 pid start_ticks mono_ms boot_id
    /// release_id wire peer connected ready external`.
    fn r2o_heartbeat_body(
        pid: u32,
        start_ticks: u64,
        now_ms: u64,
        boot_id: &str,
        release_id: &str,
        wire: u16,
        peer: &str,
        connected: bool,
        ready: bool,
        external: bool,
    ) -> String {
        format!(
            "D2KH1 {pid} {start_ticks} {now_ms} {boot_id} {release_id} {wire} {peer} {} {} {}\n",
            u8::from(connected),
            u8::from(ready),
            u8::from(external)
        )
    }

    fn r2o_write_heartbeat(path: &std::path::Path, connected: bool) {
        let now_ms = r2o_now_ns() / 1_000_000;
        let last = R2O_HEALTH_LAST_MS.load(Ordering::Relaxed);
        if last != 0 && now_ms >= last && now_ms - last < 1000 {
            return;
        }
        let release_id = r2o_core::control::RELEASE_ID;
        let body = r2o_heartbeat_body(
            std::process::id(),
            r2o_proc_start_ticks(),
            now_ms,
            &r2o_boot_id(),
            release_id,
            r2o_core::control::PROTOCOL_VERSION,
            "-",
            connected,
            true,
            true,
        );
        let mut temporary = path.as_os_str().to_owned();
        temporary.push(format!(".tmp.{}", std::process::id()));
        let temporary = std::path::PathBuf::from(temporary);
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let written = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)
            .and_then(|mut file| {
                file.write_all(body.as_bytes())?;
                file.flush()
            });
        if written.is_err() {
            let _ = std::fs::remove_file(&temporary);
            return;
        }
        if std::fs::rename(&temporary, path).is_err() {
            let _ = std::fs::remove_file(&temporary);
            return;
        }
        R2O_HEALTH_LAST_MS.store(now_ms, Ordering::Relaxed);
    }

    fn r2o_conntrack_observations<I>(
        tuples: impl IntoIterator<Item = R2oConntrackTuple>,
        mut netlink: impl FnMut(&R2oConntrackTuple) -> io::Result<R2oConntrackWatchResult>,
        proc: impl FnOnce(Vec<R2oConntrackTuple>) -> I,
    ) -> HashMap<R2oConntrackTuple, R2oConntrackObservation>
    where
        I: IntoIterator<Item = (R2oConntrackTuple, R2oProcMatch)>,
    {
        let mut observations = HashMap::new();
        let mut unresolved = Vec::new();
        for tuple in tuples {
            match netlink(&tuple) {
                Ok(R2oConntrackWatchResult::Observed(observation)) => {
                    observations.insert(tuple, observation);
                }
                // Точный ответ ядра об отсутствии записи или учёта окончателен для этого GET.
                Ok(R2oConntrackWatchResult::Missing | R2oConntrackWatchResult::NoCounters) => {}
                Err(_) => unresolved.push(tuple),
            }
        }
        if !unresolved.is_empty() {
            for (tuple, result) in proc(unresolved) {
                if let R2oProcMatch::Found(entry) = result
                    && let Some(info) = entry.info
                {
                    observations.insert(
                        tuple,
                        R2oConntrackObservation {
                            info,
                            origin: R2oConntrackOrigin::Proc {
                                reply: entry.reply,
                                zones: entry.zones,
                            },
                        },
                    );
                }
            }
        }
        observations
    }

    // Проверка доступности ctnetlink и журналирование изменений состояния.
    fn r2o_ct_probe_state(
        up: &mut bool,
        told_off: &mut bool,
        startup: bool,
        mut probe: impl FnMut(i32) -> bool,
        mut log: impl FnMut(&'static str),
    ) {
        if *up {
            return;
        }
        if probe(if startup { 200 } else { 0 }) {
            *up = true;
            if *told_off {
                log("счётчики TCP и QUIC снова доступны через ctnetlink");
            }
            return;
        }
        *up = false;
        if !*told_off {
            *told_off = true;
            log("ctnetlink недоступен — проверяем счётчики TCP и QUIC по таблице /proc");
        }
    }

    fn r2o_ct_probe(
        client: &mut Option<R2oConntrackClient>,
        up: &mut bool,
        told_off: &mut bool,
        startup: bool,
    ) {
        if *up {
            return;
        }
        // C при `fd < 0` пробует `d2k_ct_open` на каждом обновлении правил.
        if client.is_none() {
            *client = R2oConntrackClient::open_unprobed();
        }
        let log = |text: &'static str| eprintln!("r2o-datapath: {text}");
        match client.as_mut() {
            Some(client) => {
                r2o_ct_probe_state(up, told_off, startup, |wait| client.r2o_probe(wait), log)
            }
            None => r2o_ct_probe_state(up, told_off, startup, |_| false, log),
        }
    }

    fn parse_options(arguments: &[String]) -> Result<Options, Box<dyn Error>> {
        let mut options = Options {
            plan_path: PathBuf::from("/etc/r2o/plans/current.r2op"),
            queue: None,
            protocol_family: libc::AF_INET as u16,
            mode: RuntimeMode::Observe, // D2O keeps traffic unchanged unless apply is requested.
            mark: 0,
            interface: None,
            probe_mark: 0,
            only_mark: None,
            copy_range: 1600,
            queue_len: 1024,
            journal_capacity: 256,
            sched_slots: MAX_SCHEDULED_PACKETS,
            flow_capacity: R2oFlowCapacity::default(),
            stats_interval: Some(Duration::from_secs(10)),
            duration: None,
            log_path: None,
            health_path: None,
            r2o_idle_timeout: Duration::from_secs(120),
            receive_buffer: 4 * 1024 * 1024,
            control_path: None,
            controller_only: false,
            control_wire: r2o_core::control::WireProfile::V48,
            control_release_id: r2o_core::control::RELEASE_ID.to_owned(),
            reverse_queue_visible: false,
            plan_explicit: false,
            fail_open: true,
            check_only: false,
        };
        let mut cursor = 0;
        while cursor < arguments.len() {
            let option = arguments[cursor].as_str();
            cursor += 1;
            match option {
                "--plan" => {
                    options.plan_path = PathBuf::from(next_value(arguments, &mut cursor, option)?);
                    options.plan_explicit = true;
                }
                "--controller-only" => options.controller_only = true,
                "--r2o-udp-reverse-visible" | "--udp-reverse-hook" => {
                    options.reverse_queue_visible = true
                }
                "--control" => {
                    options.control_path =
                        Some(PathBuf::from(next_value(arguments, &mut cursor, option)?))
                }
                "--control-wire" => {
                    options.control_wire = match next_value(arguments, &mut cursor, option)? {
                        "v22" => r2o_core::control::WireProfile::V22,
                        "v48" => r2o_core::control::WireProfile::V48,
                        _ => return Err(invalid("--control-wire принимает v22 или v48")),
                    }
                }
                "--control-release-id" => {
                    let value = next_value(arguments, &mut cursor, option)?;
                    if !r2o_core::control::valid_release_id(value) {
                        return Err(invalid("--control-release-id имеет недопустимый формат"));
                    }
                    options.control_release_id = value.to_owned();
                }
                "--queue" => {
                    let queue = parse_u32_option(arguments, &mut cursor, option)?;
                    options.queue = Some(
                        u16::try_from(queue)
                            .map_err(|_| invalid("--queue должен быть от 0 до 65535"))?,
                    );
                }
                "--journal" => {
                    options.journal_capacity = parse_u32_option(arguments, &mut cursor, option)?
                }
                "--sched-slots" => {
                    let slots = parse_u32_option(arguments, &mut cursor, option)?;
                    if slots == 0 {
                        return Err(invalid("--sched-slots должен быть больше нуля"));
                    }
                    options.sched_slots = slots as usize;
                }
                "--duration" => {
                    let seconds = parse_u32_option(arguments, &mut cursor, option)?;
                    options.duration =
                        (seconds != 0).then(|| Duration::from_secs(u64::from(seconds)));
                }
                "--log" => {
                    options.log_path =
                        Some(PathBuf::from(next_value(arguments, &mut cursor, option)?))
                }
                "--health-file" => {
                    options.health_path =
                        Some(PathBuf::from(next_value(arguments, &mut cursor, option)?))
                }
                "--r2o-flow-capacity" | "--flows" => {
                    let requested: u32 = parse_u32_option(arguments, &mut cursor, option)?;
                    options.flow_capacity = R2oFlowCapacity::from_requested(requested as usize)
                        .ok_or_else(|| {
                            invalid("--flows/--r2o-flow-capacity должен быть больше нуля")
                        })?;
                }
                "--stats" => {
                    let seconds: u32 = parse_u32_option(arguments, &mut cursor, option)?;
                    options.stats_interval =
                        (seconds != 0).then(|| Duration::from_secs(u64::from(seconds)));
                }
                "--idle" => {
                    let seconds: u32 = parse_u32_option(arguments, &mut cursor, option)?;
                    options.r2o_idle_timeout = Duration::from_secs(u64::from(seconds));
                }
                "--family" => {
                    options.protocol_family = match next_value(arguments, &mut cursor, option)? {
                        "ipv4" | "4" => libc::AF_INET as u16,
                        "ipv6" | "6" => libc::AF_INET6 as u16,
                        _ => return Err(invalid("--family принимает ipv4 или ipv6")),
                    }
                }
                "--mode" => {
                    options.mode = match next_value(arguments, &mut cursor, option)? {
                        "observe" => RuntimeMode::Observe,
                        "apply" => RuntimeMode::Apply,
                        _ => return Err(invalid("--mode принимает observe или apply")),
                    }
                }
                "--mark" => {
                    options.mark = parse_mark(next_value(arguments, &mut cursor, option)?)
                        .ok_or_else(|| invalid("неверное значение --mark"))?;
                }
                "--iface" => {
                    options.interface = Some(next_value(arguments, &mut cursor, option)?.into());
                }
                "--probe-mark" => {
                    let value = next_value(arguments, &mut cursor, option)?;
                    options.probe_mark = parse_mark(value)
                        .ok_or_else(|| invalid("неверное значение --probe-mark"))?;
                }
                "--only-mark" => {
                    options.only_mark = Some(parse_only_mark(next_value(
                        arguments,
                        &mut cursor,
                        option,
                    )?)?);
                }
                "--copy-range" => {
                    options.copy_range = parse_u32_option(arguments, &mut cursor, option)?
                }
                "--queue-len" => {
                    options.queue_len = parse_u32_option(arguments, &mut cursor, option)?
                }
                "--rcvbuf" => options.receive_buffer = parse_value(arguments, &mut cursor, option)?,
                "--no-fail-open" => options.fail_open = false,
                "--check" => options.check_only = true,
                _ => {
                    return Err(invalid(format!(
                        "неизвестный параметр {option}; используйте --help"
                    )));
                }
            }
        }
        // C `d2kd.c:1211` и `MAX_PKT`: копия не длиннее 1600 байт.
        if !(64..=1600).contains(&options.copy_range) {
            return Err(invalid("--copy-range должен быть от 64 до 1600"));
        }
        if options.mode == RuntimeMode::Apply
            && !options.plan_explicit
            && options.control_path.is_none()
        {
            return Err(invalid(
                "режим apply без --plan и без --control ничего не сделал бы",
            ));
        }
        if options.mode == RuntimeMode::Apply && options.mark == 0 {
            return Err(invalid(
                "режим apply без --mark запрещён: собственные пакеты нечем исключить из своей же очереди",
            ));
        }
        if options.queue_len == 0 || options.receive_buffer < 0 {
            return Err(invalid(
                "--queue-len должен быть больше нуля, --rcvbuf неотрицательным",
            ));
        }
        if options.probe_mark != 0 && options.probe_mark == options.mark {
            return Err(invalid("--probe-mark и --mark должны различаться"));
        }
        if options.controller_only && options.plan_explicit {
            return Err(invalid("--controller-only нельзя сочетать с --plan"));
        }
        if options.controller_only && options.control_path.is_none() {
            return Err(invalid("--controller-only требует --control PATH"));
        }
        if options.controller_only && options.check_only {
            return Err(invalid("--check требует --plan FILE"));
        }
        Ok(options)
    }

    fn next_value<'a>(
        arguments: &'a [String],
        cursor: &mut usize,
        option: &str,
    ) -> Result<&'a str, Box<dyn Error>> {
        let value = arguments
            .get(*cursor)
            .ok_or_else(|| invalid(format!("{option} требует значение")))?;
        *cursor += 1;
        Ok(value)
    }

    fn parse_value<T: std::str::FromStr>(
        arguments: &[String],
        cursor: &mut usize,
        option: &str,
    ) -> Result<T, Box<dyn Error>>
    where
        T::Err: std::fmt::Display,
    {
        let value = next_value(arguments, cursor, option)?;
        value
            .parse()
            .map_err(|error| invalid(format!("неверное значение {option}: {error}")))
    }

    /// C `arg_u32` (`d2kd.c:863-871`): `strtoul(v, &end, 0)`, затем
    /// `*end == '\0'` и `n <= 0xffffffff`. База 0 — десятичное, `0x` hex,
    /// ведущий `0` — восьмеричное; ведущие пробелы и знак допускаются.
    /// Пустая строка даёт 0 (`end == v`, `*end == '\0'`).
    fn parse_c_u32(value: &str) -> Option<u32> {
        let bytes = value.as_bytes();
        if bytes.is_empty() {
            return Some(0);
        }
        let mut index = 0;
        while index < bytes.len()
            && matches!(bytes[index], b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
        {
            index += 1;
        }
        let mut negative = false;
        if index < bytes.len() && matches!(bytes[index], b'+' | b'-') {
            negative = bytes[index] == b'-';
            index += 1;
        }
        let (radix, mut cursor, leading_zero) = if index + 1 < bytes.len()
            && bytes[index] == b'0'
            && matches!(bytes[index + 1], b'x' | b'X')
        {
            (16_u64, index + 2, false)
        } else if index < bytes.len() && bytes[index] == b'0' {
            // C `strtoul` уже потребил ведущий ноль: база 8, значение 0.
            (8_u64, index, true)
        } else {
            (10_u64, index, false)
        };
        let mut number = 0_u64;
        let mut parsed = false;
        if leading_zero {
            parsed = true;
            cursor = index + 1;
        }
        while cursor < bytes.len() {
            let digit = match bytes[cursor] {
                b'0'..=b'9' => u64::from(bytes[cursor] - b'0'),
                b'a'..=b'f' => u64::from(bytes[cursor] - b'a') + 10,
                b'A'..=b'F' => u64::from(bytes[cursor] - b'A') + 10,
                _ => break,
            };
            if digit >= radix {
                break;
            }
            parsed = true;
            number = number.saturating_mul(radix).saturating_add(digit);
            cursor += 1;
        }
        if !parsed || cursor != bytes.len() {
            return None;
        }
        if negative {
            // На 64-битной хостовой платформе `strtoul` возвращает дополнение
            // до 2^64 — любое ненулевое значение больше u32::MAX.
            return (number == 0).then_some(0);
        }
        if number > u64::from(u32::MAX) {
            return None;
        }
        Some(number as u32)
    }

    fn parse_u32_option(
        arguments: &[String],
        cursor: &mut usize,
        option: &str,
    ) -> Result<u32, Box<dyn Error>> {
        let value = next_value(arguments, cursor, option)?;
        parse_c_u32(value).ok_or_else(|| invalid(format!("неверное значение {option}")))
    }

    fn invalid(message: impl Into<String>) -> Box<dyn Error> {
        Box::new(io::Error::new(io::ErrorKind::InvalidInput, message.into()))
    }

    fn parse_mark(value: &str) -> Option<u32> {
        parse_c_u32(value)
    }

    fn parse_only_mark(value: &str) -> Result<R2oRoutePolicy, Box<dyn Error>> {
        if value == "none" {
            return Ok(R2oRoutePolicy::new(false, 0, 0));
        }
        let (mark, mask) = value.split_once('/').unwrap_or((value, "0xffffffff"));
        let mark = parse_mark(mark).ok_or_else(|| invalid("неверная метка --only-mark"))?;
        let mask = parse_mark(mask).ok_or_else(|| invalid("неверная маска --only-mark"))?;
        if mask == 0 {
            return Err(invalid("маска --only-mark не может быть нулевой"));
        }
        Ok(R2oRoutePolicy::new(true, mark, mask))
    }

    fn print_help() {
        // Общие с C флаги и их умолчания печатаются дословно как в
        // `usage()` (`datapath/d2kd.c:834-861`): C/Rust differential
        // `test-datapath-usage-differential.sh` сверяет этот блок.
        // Дополнительные флаги R2O идут отдельной секцией.
        println!(
            r#"r2o-datapath — служба датапата d2k

  --queue N          номер очереди NFQUEUE (обязательно)
  --plan FILE        план в канонической форме TLV
  --mode observe|apply   умолчание observe: ничего не менять
  --mark M           SO_MARK на собственных пакетах (умолчание 0)
  --probe-mark M     SO_MARK контроллера; его зонды не становятся новыми целями
  --only-mark M[/K]|none  только клиенты политики Keenetic с этой меткой;
                     none — политика не найдена, клиентов не обслуживать
  --udp-reverse-hook обратное UDP-направление гарантированно стоит в NFQUEUE
  --iface NAME       чей MTU берётся пределом длины посылки
  --flows N          предел числа потоков — отдельно на TCP и на
                     UDP/QUIC, не общий бюджет датапата (2048)
  --queue-len N      глубина очереди ядра в пакетах (1024)
  --copy-range N     сколько байт пакета брать у ядра (1600)
  --sched-slots N    сколько отложенных пакетов держать (128)
  --journal N        глубина диагностического журнала, 0 — без него (256)
  --control PATH     управляющий сокет для контроллера
  --idle SEC         молчащий поток забывается через (120)
  --log FILE         писать вывод сюда вместо stdout
  --stats SEC        период печати сводки, 0 — не печатать (10)
  --duration SEC     остановиться через N секунд, 0 — бесконечно
  --no-fail-open     НЕ пропускать при переполнении очереди

Без --mode apply служба ничего не меняет в трафике.

Дополнительные параметры R2O:
  --controller-only  запуск без статического плана; планы поступают через control socket
  --r2o-flow-capacity N  синоним --flows
  --r2o-udp-reverse-visible  синоним --udp-reverse-hook
  --family ipv4|ipv6 протокол очереди (по умолчанию ipv4)
  --health-file FILE heartbeat D2KH1 раз в секунду
  --rcvbuf N         размер приёмного буфера сокета
  --control-wire v22|v48  профиль управляющего провода (по умолчанию v48)
  --control-release-id ID release ID в приветствии v22 (по умолчанию сборочный)
  --check            проверить формат и поддерживаемый режим плана
  --runtime-preflight apply|observe 0|1  проверка ядра без изменения правил
  --version          версия
  --help             эта справка

Использование: r2o-datapath --queue N [--plan FILE | --controller-only --control PATH] [параметры]"#
        );
    }

    /// C `proto_name` (`datapath/d2kd.c:1039-1045`): имя транспорта ключа.
    fn proto_name(proto: u8) -> &'static str {
        match proto {
            6 => "tcp",
            17 => "udp",
            _ => "?",
        }
    }

    /// C `refuse_of_errno` (`datapath/d2kd.c:1114-1116`): EMSGSIZE — «длиннее
    /// того, что унесёт способ отправки», иначе общий отказ посылки.
    fn refuse_of_errno(error: &std::io::Error) -> u8 {
        if error.raw_os_error() == Some(libc::EMSGSIZE) {
            r2o_datapath::flow_journal::R2O_JOURNAL_REFUSE_TOO_LONG
        } else {
            r2o_datapath::flow_journal::R2O_JOURNAL_REFUSE_SEND
        }
    }

    /// C `print_journal` (`d2kd.c:1070-1104`): ключ печатается канонической
    /// парой low-high. Для IPv6 донор печатает первые четыре байта адреса
    /// тем же `%u.%u.%u.%u`, поэтому формат совпадает байт в байт.
    fn format_journal_key_c(key: &[u8; r2o_core::control::KEY_LEN]) -> String {
        let low_port = u16::from_be_bytes([key[33], key[34]]);
        let high_port = u16::from_be_bytes([key[35], key[36]]);
        // C `print_journal` (`d2kd.c:1088-1093`) печатает `key.low_ip` и
        // `key.high_ip` — первые четыре байта IPv4-полей. У IPv6-ключа эти
        // поля нулевые: адреса лежат в `low_ip6/high_ip6` (`track.c:55-72`).
        // Порты общие для обоих семейств и печатаются как есть.
        let (low_ip, high_ip) = if key[0] == 6 {
            ([0_u8; 4], [0_u8; 4])
        } else {
            (
                [key[1], key[2], key[3], key[4]],
                [key[17], key[18], key[19], key[20]],
            )
        };
        format!(
            "{}.{}.{}.{}:{} - {}.{}.{}.{}:{}",
            low_ip[0],
            low_ip[1],
            low_ip[2],
            low_ip[3],
            low_port,
            high_ip[0],
            high_ip[1],
            high_ip[2],
            high_ip[3],
            high_port
        )
    }

    /// C `print_journal`: время в миллисекундах от старта, без пояснения у
    /// записи с пустым видом (PLAN_DONE) и с двоеточием перед непустым.
    fn format_journal_line_c(start_ns: u64, entry: &R2oFlowJournalEntry) -> String {
        let kind = entry.kind.c_name_with_name(entry.name_len != 0);
        let name = if entry.name_len == 0 {
            String::new()
        } else {
            String::from_utf8_lossy(&entry.name[..usize::from(entry.name_len)]).into_owned()
        };
        let note = entry.note.unwrap_or("");
        let separator = if !note.is_empty() && !kind.is_empty() {
            ": "
        } else {
            ""
        };
        format!(
            "  {:>6} мс  {} {}  {}{}{}{}{}",
            entry.at_ns.saturating_sub(start_ns) / 1_000_000,
            proto_name(entry.key[37]),
            format_journal_key_c(&entry.key),
            kind,
            if name.is_empty() { "" } else { " " },
            name,
            separator,
            note
        )
    }

    /// Полный текст C `print_journal` (пусто/шапка/строки) — отдельно от
    /// вывода, чтобы формат можно было сверить тестом.
    fn r2o_format_journal(journal: &R2oFlowJournal, start_ns: u64) -> String {
        if journal.count() == 0 {
            return "журнал пуст\n".to_owned();
        }
        let mut text = format!(
            "--- журнал: {} записей, затёрто {} ---\n",
            journal.count(),
            journal.dropped()
        );
        for entry in journal.iter() {
            text.push_str(&format_journal_line_c(start_ns, entry));
            text.push('\n');
        }
        text
    }

    /// C `print_journal` пишет через `printf`, то есть в stdout (в конце —
    /// `fflush(stdout)`). Отдельный writer нужен, чтобы поток можно было
    /// проверить тестом без перехвата реального stdout.
    fn r2o_write_journal(
        writer: &mut impl std::io::Write,
        journal: &R2oFlowJournal,
        start_ns: u64,
    ) -> std::io::Result<()> {
        writer.write_all(r2o_format_journal(journal, start_ns).as_bytes())?;
        writer.flush()
    }

    fn r2o_print_journal(journal: &R2oFlowJournal, start_ns: u64) {
        let _ = r2o_write_journal(&mut std::io::stdout().lock(), journal, start_ns);
    }

    #[cfg(test)]
    fn format_journal_key(key: &[u8; r2o_core::control::KEY_LEN]) -> String {
        use std::net::{Ipv4Addr, Ipv6Addr};

        let client_port = u16::from_be_bytes([key[33], key[34]]);
        let server_port = u16::from_be_bytes([key[35], key[36]]);
        if key[0] == 6 {
            let client = Ipv6Addr::from(<[u8; 16]>::try_from(&key[1..17]).unwrap());
            let server = Ipv6Addr::from(<[u8; 16]>::try_from(&key[17..33]).unwrap());
            format!("[{client}]:{client_port} → [{server}]:{server_port}")
        } else {
            let client = Ipv4Addr::from(<[u8; 4]>::try_from(&key[1..5]).unwrap());
            let server = Ipv4Addr::from(<[u8; 4]>::try_from(&key[17..21]).unwrap());
            format!("{client}:{client_port} → {server}:{server_port}")
        }
    }

    /// C `now_ns` (`datapath/d2kd.c:112-116`): CLOCK_MONOTONIC в целых
    /// наносекундах. Тем же временем помечаются записи журнала, поэтому база
    /// совпадает с C, а не отсчитывается от старта процесса.
    fn r2o_now_ns() -> u64 {
        let mut time = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut time) } != 0 {
            return 0;
        }
        u64::try_from(time.tv_sec)
            .unwrap_or_default()
            .saturating_mul(1_000_000_000)
            .saturating_add(u64::try_from(time.tv_nsec).unwrap_or_default())
    }

    fn journal_timestamp(_journal_origin: &Instant) -> u64 {
        r2o_now_ns()
    }

    fn r2o_raw_wall_ns() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|span| u64::try_from(span.as_nanos()).ok())
            .unwrap_or(0)
    }

    #[cfg(test)]
    fn format_journal_details(entry: &R2oFlowJournalEntry) -> String {
        use r2o_datapath::flow_journal::R2oFlowJournalKind;
        use std::net::Ipv4Addr;

        let direction = match entry.client_is_low {
            Some(true) => "клиент ниже сервера",
            Some(false) => "клиент выше сервера",
            None => "направление неизвестно",
        };
        match entry.kind {
            R2oFlowJournalKind::Hello if entry.client_shape != 0 => {
                format!(" форма={}, длина={} байт", entry.client_shape, entry.num)
            }
            R2oFlowJournalKind::PlanApplied | R2oFlowJournalKind::PlanDone => format!(
                " план={:02x?} попытка={:02x?} исполнение={}",
                entry.plan_id, entry.trial_id, entry.execution_id
            ),
            R2oFlowJournalKind::PlanRefused
            | R2oFlowJournalKind::PlanUnsent
            | R2oFlowJournalKind::PlanDamaged => format!(
                " причина={} план={:02x?} попытка={:02x?} исполнение={}",
                r2o_datapath::flow_journal::r2o_refuse_text(entry.code),
                entry.plan_id,
                entry.trial_id,
                entry.execution_id
            ),
            R2oFlowJournalKind::R2oVoiceProof if entry.code == 1 => format!(
                " Discovery попытка={:02x?} внешний_адрес={}:{}",
                entry.trial_id,
                Ipv4Addr::from(entry.mapped_ip),
                entry.mapped_port
            ),
            R2oFlowJournalKind::R2oVoiceProof if entry.code == 3 => format!(
                " двусторонний RTP попытка={:02x?}, принятых пакетов исход/вход={}/{}",
                entry.trial_id,
                (entry.num >> 8) & 0xff,
                entry.num & 0xff
            ),
            R2oFlowJournalKind::R2oVoiceProof => {
                format!(" STUN Binding попытка={:02x?}", entry.trial_id)
            }
            R2oFlowJournalKind::R2oTcpSilent => {
                format!(
                    " {direction}, план={}, прошло={} мс",
                    if entry.planned == 1 { "да" } else { "нет" },
                    entry.elapsed_ms
                )
            }
            R2oFlowJournalKind::R2oTcpStall => format!(
                " {direction}, прошло={} мс, пакетов={}",
                entry.elapsed_ms, entry.num
            ),
            R2oFlowJournalKind::R2oVoiceSuspect
            | R2oFlowJournalKind::R2oQuicSuspect
            | R2oFlowJournalKind::R2oQuicStall
            | R2oFlowJournalKind::R2oTcpFinRetry
            | R2oFlowJournalKind::R2oTcpRstAfterApp => format!(" {direction}, код={}", entry.code),
            R2oFlowJournalKind::R2oTcpRst => format!(
                " {direction}, TTL={}, опорный_TTL={}, класс={}, IP_ID={}, ServerHello={}, план={}, форма={}",
                entry.ttl,
                entry.reference_ttl,
                entry.tos,
                entry.ip_id,
                entry.server_hello,
                entry.planned,
                entry.client_shape
            ),
            _ => String::new(),
        }
    }

    fn is_tls_plan(plan: &Plan) -> bool {
        plan.transport == 6 && plan.proto == 1 && plan.stream_input()
    }

    fn needs_raw_socket(mode: RuntimeMode, plan: &Plan, has_control: bool) -> bool {
        mode == RuntimeMode::Apply
            && (plan.transport == 6
                || plan.proto == PROTO_VOICE
                || plan.r2o_is_quic_ipfrag_plan()
                || plan.r2o_is_quic_clearance_probe()
                || plan.r2o_is_quic_ttl_probe()
                || plan.r2o_is_quic_fallback_ttl_probe()
                || plan.r2o_is_quic_fake_probe()
                || has_control)
    }

    fn record_shape_tcp_options(
        control: &mut Option<ControlServer>,
        hello: &r2o_datapath::capture::TcpHello,
    ) {
        if let Some(options) = hello.tcp_options.as_deref()
            && let Some(control) = control.as_mut()
        {
            control.record_shape_tcp_options(hello.key.low_address.family(), options);
        }
    }

    fn meta_dns_name(view: &r2o_core::packet::PacketView, packet: &[u8]) -> Option<String> {
        let port = packet.get(view.l4_offset + 2..view.l4_offset + 4)?;
        if port != 53_u16.to_be_bytes() {
            return None;
        }
        let wire = match view.protocol {
            17 => packet.get(view.udp_payload_range(packet)?)?,
            6 => {
                let payload = packet.get(view.tcp_segment(packet)?.payload)?;
                let length = usize::from(u16::from_be_bytes(payload.get(..2)?.try_into().ok()?));
                payload.get(2..2 + length)?
            }
            _ => return None,
        };
        r2o_core::dns::observed_meta_question(wire)
    }

    fn send_hello_event(
        control: &mut Option<ControlServer>,
        r2o_snapshot_control: &mut Option<ControlServer>,
        flow_journal: &mut R2oFlowJournal,
        at_ns: u64,
        body: &[u8],
        client_shape: Option<Vec<u8>>,
    ) {
        flow_journal.record_control_event(at_ns, EVENT_HELLO, body);
        if client_shape.is_some()
            && let Some(key) = body
                .get(..r2o_core::control::KEY_LEN)
                .and_then(|bytes| bytes.try_into().ok())
        {
            flow_journal.record_shape(at_ns, key);
        }
        if let Some(client_shape) = client_shape
            && let Some(control) = control.as_mut()
        {
            match control.observe_client_shape(&client_shape) {
                Ok(Some(body)) if control.is_connected() => {
                    if let Err(error) =
                        control.send_event(r2o_core::control::EVENT_CLIENT_SHAPE, &body)
                    {
                        eprintln!("r2o-datapath: снимок ClientHello не отправлен: {error}");
                    }
                }
                Ok(_) => {}
                Err(error) => {
                    eprintln!("r2o-datapath: неверный снимок ClientHello: {error}");
                }
            }
        }
        for r2o_channel in [control.as_mut(), r2o_snapshot_control.as_mut()]
            .into_iter()
            .flatten()
        {
            if let Err(error) = r2o_channel.send_event(EVENT_HELLO, body) {
                eprintln!("r2o-datapath: событие ClientHello не отправлено: {error}");
            }
        }
    }

    /// C `http80_log` (`d2kd.c:717-728`): строка на каждую узнанную вставку
    /// провайдера. Печатается рядом с событием портала.
    fn r2o_http80_portal_line(log: &r2o_datapath::hold::Http80PortalLog, outcome: &str) -> String {
        let server = match log.family {
            6 => std::net::IpAddr::V6(std::net::Ipv6Addr::from(log.server)).to_string(),
            _ => {
                let bytes = [log.server[0], log.server[1], log.server[2], log.server[3]];
                std::net::IpAddr::V4(std::net::Ipv4Addr::from(bytes)).to_string()
            }
        };
        format!(
            "r2o-datapath: HTTP {} (IPv{} {}:{}): вставка провайдера — 30x на {} через {} мкс после запроса при RTT потока {} мкс; {outcome}",
            String::from_utf8_lossy(&log.host),
            log.family,
            server,
            log.server_port,
            String::from_utf8_lossy(&log.portal),
            log.reply_ns / 1000,
            log.rtt_ns / 1000
        )
    }

    fn r2o_log_http80_portal(log: &r2o_datapath::hold::Http80PortalLog, outcome: &str) {
        eprintln!("{}", r2o_http80_portal_line(log, outcome));
    }

    fn send_http_portal_event(control: &mut Option<ControlServer>, event: &HttpPortalEvent) {
        let Some(body) = event.event_body() else {
            return;
        };
        let Some(control) = control.as_mut() else {
            return;
        };
        if let Err(error) = control.send_event(EVENT_HTTP_PORTAL, &body) {
            eprintln!("r2o-datapath: событие HTTP portal не отправлено: {error}");
        }
    }

    fn send_http_response_event(control: &mut Option<ControlServer>, event: &HttpResponseEvent) {
        let Some(body) = event.event_body() else {
            return;
        };
        let Some(control) = control.as_mut() else {
            return;
        };
        let kind = if event.code >= r2o_core::control::HTTP_RESET_BEFORE_RESPONSE {
            r2o_core::control::EVENT_HTTP_EARLY_END
        } else {
            EVENT_HTTP_RESPONSE
        };
        if let Err(error) = control.send_event(kind, &body) {
            eprintln!("r2o-datapath: событие HTTP_RESPONSE не отправлено: {error}");
        }
    }

    fn send_observed_control_event(
        control: &mut Option<ControlServer>,
        flow_journal: &mut R2oFlowJournal,
        journal_origin: &Instant,
        event_type: u16,
        body: &[u8],
        description: &str,
    ) -> bool {
        flow_journal.record_control_event(journal_timestamp(journal_origin), event_type, body);
        let Some(control) = control.as_mut() else {
            return false;
        };
        match control.send_event(event_type, body) {
            Ok(()) => true,
            Err(error) => {
                eprintln!("r2o-datapath: событие {description} не отправлено: {error}");
                false
            }
        }
    }

    fn send_voice_suspect_event(
        control: &mut Option<ControlServer>,
        sessions: &mut R2oVoiceSessions,
        flow_journal: &mut R2oFlowJournal,
        journal_origin: &Instant,
        event: &r2o_core::control::R2oVoiceSuspectEvent,
    ) -> bool {
        let Some(body) = event.event_body() else {
            return false;
        };
        if let Some(control) = control.as_mut()
            && let Some(connection) = control.voice_observation_connection()
            && sessions.tag_discovery_suspect(event, connection, |tag| {
                matches!(control.try_send_voice_discovery_suspect(tag), Ok(true))
            })
        {
            flow_journal.record_control_event(
                journal_timestamp(journal_origin),
                EVENT_R2O_VOICE_SUSPECT,
                &body,
            );
            return true;
        }
        send_observed_control_event(
            control,
            flow_journal,
            journal_origin,
            EVENT_R2O_VOICE_SUSPECT,
            &body,
            "голосового потока",
        )
    }

    fn send_quic_suspect_event(
        control: &mut Option<ControlServer>,
        flow_journal: &mut R2oFlowJournal,
        journal_origin: &Instant,
        event: &r2o_core::control::R2oQuicSuspectEvent,
    ) -> bool {
        let Some(body) = event.event_body() else {
            return false;
        };
        send_observed_control_event(
            control,
            flow_journal,
            journal_origin,
            EVENT_R2O_QUIC_SUSPECT,
            &body,
            "молчания QUIC",
        )
    }

    fn send_quic_stall_event(
        control: &mut Option<ControlServer>,
        flow_journal: &mut R2oFlowJournal,
        journal_origin: &Instant,
        event: &r2o_core::control::R2oQuicSuspectEvent,
    ) -> bool {
        let Some(body) = event.event_body() else {
            return false;
        };
        send_observed_control_event(
            control,
            flow_journal,
            journal_origin,
            EVENT_R2O_QUIC_STALL,
            &body,
            "зависания QUIC после ответа",
        )
    }

    fn send_tcp_silent_event(
        control: &mut Option<ControlServer>,
        flow_journal: &mut R2oFlowJournal,
        journal_origin: &Instant,
        event: &r2o_core::control::R2oTcpSilenceEvent,
    ) -> bool {
        let Some(body) = event.event_body() else {
            return false;
        };
        send_observed_control_event(
            control,
            flow_journal,
            journal_origin,
            EVENT_R2O_TCP_SILENT,
            &body,
            "молчания TCP",
        )
    }

    fn send_tcp_stall_event(
        control: &mut Option<ControlServer>,
        flow_journal: &mut R2oFlowJournal,
        journal_origin: &Instant,
        event: &r2o_core::control::R2oTcpStallEvent,
    ) -> bool {
        let Some(body) = event.event_body() else {
            return false;
        };
        send_observed_control_event(
            control,
            flow_journal,
            journal_origin,
            EVENT_R2O_TCP_STALL,
            &body,
            "зависания TCP",
        )
    }

    fn send_pending_tcp_fin_retry(
        sessions: &mut TcpSessions,
        control: &mut Option<ControlServer>,
        flow_journal: &mut R2oFlowJournal,
        journal_origin: &Instant,
    ) {
        if !control.as_ref().is_some_and(ControlServer::is_connected) {
            return;
        }
        for event in sessions.fin_retry_candidates() {
            if send_tcp_fin_retry_event(control, flow_journal, journal_origin, &event) {
                sessions.mark_fin_retry(&event.key);
                sessions.r2o_note_suspect(&event.key);
            } else if !control.as_ref().is_some_and(ControlServer::is_connected) {
                break;
            }
        }
    }

    fn send_tcp_fin_retry_event(
        control: &mut Option<ControlServer>,
        flow_journal: &mut R2oFlowJournal,
        journal_origin: &Instant,
        event: &R2oTcpFinRetryEvent,
    ) -> bool {
        let Some(body) = event.event_body() else {
            return false;
        };
        send_observed_control_event(
            control,
            flow_journal,
            journal_origin,
            EVENT_R2O_TCP_FIN_RETRY,
            &body,
            "повтора FIN TCP",
        )
    }

    fn send_pending_tcp_rst_after_app(
        sessions: &mut TcpSessions,
        control: &mut Option<ControlServer>,
        flow_journal: &mut R2oFlowJournal,
        journal_origin: &Instant,
    ) {
        if !control.as_ref().is_some_and(ControlServer::is_connected) {
            return;
        }
        for event in sessions.rst_after_app_candidates() {
            let Some(body) = event.event_body() else {
                continue;
            };
            if send_observed_control_event(
                control,
                flow_journal,
                journal_origin,
                EVENT_R2O_TCP_RST_AFTER_APP,
                &body,
                "позднего TCP RST после TLS-данных",
            ) {
                sessions.mark_rst_after_app(&event.key);
            } else if !control.as_ref().is_some_and(ControlServer::is_connected) {
                break;
            }
        }
    }

    #[cfg(test)]
    fn decide_with_tcp_session(
        sessions: &mut TcpSessions,
        plan: &Plan,
        packet: &[u8],
        control: &mut Option<ControlServer>,
        flow_journal: &mut R2oFlowJournal,
        journal_origin: &Instant,
    ) -> PacketDecision {
        decide_with_tcp_session_mode(
            sessions,
            plan,
            packet,
            control,
            flow_journal,
            journal_origin,
            false,
            0,
        )
    }

    fn decide_with_tcp_session_mode(
        sessions: &mut TcpSessions,
        plan: &Plan,
        packet: &[u8],
        control: &mut Option<ControlServer>,
        flow_journal: &mut R2oFlowJournal,
        journal_origin: &Instant,
        controller_probe: bool,
        tcp_segment_cap: usize,
    ) -> PacketDecision {
        if controller_probe && plan.qdeny != 0 {
            return PacketDecision::Accept;
        }
        let decision = if controller_probe {
            decide_with_session_probe_mtu(sessions, plan, packet, tcp_segment_cap)
        } else {
            decide_with_session_mtu(sessions, plan, packet, tcp_segment_cap)
        };
        let at_ns = journal_timestamp(journal_origin);
        for event in sessions.take_tcp_exchange_events() {
            if !controller_probe {
                flow_journal.record_tcp_exchange(at_ns, &event);
                if let Some(body) = (R2oTcpExchangeControlEvent {
                    key: event.key,
                    first_record_type: event.code,
                    bytes_after_client_hello: event.num,
                    record_types: event.tos,
                    server_hello: event.server_hello,
                    planned: event.planned == R2oTcpExchangeEvent::PLANNED_YES,
                })
                .event_body()
                    && let Some(control) = control.as_mut()
                    && let Err(error) = control.send_event(EVENT_R2O_TCP_EXCHANGE, &body)
                {
                    eprintln!("r2o-datapath: событие TCP-обмена не отправлено: {error}");
                }
            }
            if !controller_probe
                && let Some(clean) = r2o_clean_handshake_event(&event)
                && let Some(body) = clean.event_body()
            {
                send_observed_control_event(
                    control,
                    flow_journal,
                    journal_origin,
                    EVENT_R2O_TCP_CLEAN_HANDSHAKE,
                    &body,
                    "чистого TCP-рукопожатия",
                );
            }
        }
        for event in sessions.take_tcp_rst_events() {
            if !controller_probe {
                flow_journal.record_tcp_rst(at_ns, &event);
            }
            if !controller_probe
                && let Some(early_rst) = r2o_tcp_early_rst_event(&event)
                && let Some(body) = early_rst.event_body()
            {
                send_observed_control_event(
                    control,
                    flow_journal,
                    journal_origin,
                    EVENT_R2O_TCP_EARLY_RST,
                    &body,
                    "раннего TCP RST",
                );
            }
        }
        for event in sessions.take_tcp_repeat_events() {
            if !controller_probe
                && let Some(body) = (R2oTcpRepeatEvent {
                    key: event.key,
                    client_is_low: event.client_is_low,
                    planned: event.planned,
                })
                .event_body()
            {
                send_observed_control_event(
                    control,
                    flow_journal,
                    journal_origin,
                    EVENT_R2O_TCP_REPEAT,
                    &body,
                    "повтора ClientHello TCP",
                );
            }
        }
        for event in sessions.take_tcp_rst_cut_events() {
            if !controller_probe {
                flow_journal.record_tcp_rst_cut(at_ns, &event);
            }
            let signal = r2o_tcp_rst_cut_signal_event(&event);
            if !controller_probe && let Some(body) = signal.event_body() {
                send_observed_control_event(
                    control,
                    flow_journal,
                    journal_origin,
                    EVENT_R2O_TCP_RST_CUT,
                    &body,
                    "защитно снятого TCP RST",
                );
            }
        }
        for event in sessions.take_tcp_silence_events() {
            if !controller_probe
                && send_tcp_silent_event(control, flow_journal, journal_origin, &event)
            {
                sessions.r2o_note_suspect(&event.key);
            }
        }
        send_pending_tcp_fin_retry(sessions, control, flow_journal, journal_origin);
        decision
    }

    fn r2o_clean_handshake_event(
        exchange: &R2oTcpExchangeEvent,
    ) -> Option<R2oTcpCleanHandshakeEvent> {
        (exchange.server_hello && exchange.planned == R2oTcpExchangeEvent::PLANNED_NO)
            .then_some(R2oTcpCleanHandshakeEvent { key: exchange.key })
    }

    fn r2o_tcp_early_rst_event(event: &R2oTcpRstEvent) -> Option<R2oTcpEarlyRstEvent> {
        (event.planned == R2oTcpExchangeEvent::PLANNED_YES
            || event.planned == R2oTcpExchangeEvent::PLANNED_NO)
            .then_some(R2oTcpEarlyRstEvent {
                key: event.key,
                client_is_low: event.client_is_low,
                planned: event.planned == R2oTcpExchangeEvent::PLANNED_YES,
                ttl: event.ttl,
                reference_ttl: event.reference_ttl,
                traffic_class: event.traffic_class,
                ip_id: event.ip_id,
            })
    }

    fn r2o_tcp_rst_cut_signal_event(event: &R2oTcpRstCutEvent) -> R2oTcpRstCutSignalEvent {
        R2oTcpRstCutSignalEvent {
            key: event.key,
            client_is_low: event.client_is_low,
            ttl: event.ttl,
            reference_ttl: event.reference_ttl,
            traffic_class: event.traffic_class,
            ip_id: event.ip_id,
        }
    }

    fn observe_quic_packet(
        sessions: &mut R2oQuicSessions,
        packet: &[u8],
        now: Instant,
        hook: Option<u8>,
        flow_journal: &mut R2oFlowJournal,
        journal_origin: &Instant,
    ) {
        sessions.observe_packet_at_hook(packet, now, hook);
        let events = sessions.take_udp_exchange_events();
        if events.is_empty() {
            return;
        }
        let at_ns = journal_timestamp(journal_origin);
        for event in events {
            flow_journal.record_udp_exchange(at_ns, &event);
        }
    }

    fn observe_stun_packet(
        sessions: &mut R2oUdpSessions,
        packet: &[u8],
        now: Instant,
        hook: Option<u8>,
        flow_journal: &mut R2oFlowJournal,
        journal_origin: &Instant,
    ) {
        sessions.r2o_observe_stun_packet_at_hook(packet, now, hook);
        let events = sessions.r2o_take_udp_exchange_events();
        if events.is_empty() {
            return;
        }
        let at_ns = journal_timestamp(journal_origin);
        for event in events {
            flow_journal.record_udp_exchange(at_ns, &event);
        }
    }

    #[cfg(test)]
    fn udp_packet_admitted(sessions: &mut R2oUdpSessions, packet: &[u8], now: Instant) -> bool {
        r2o_udp_packet_admitted_at_hook(sessions, packet, now, None, false)
    }

    fn r2o_udp_packet_admitted_at_hook(
        sessions: &mut R2oUdpSessions,
        packet: &[u8],
        now: Instant,
        hook: Option<u8>,
        controller_probe: bool,
    ) -> bool {
        !r2o_core::packet::PacketView::parse(packet).is_some_and(|view| view.protocol == 17)
            || if controller_probe {
                sessions.r2o_observe_probe_packet_at_hook(packet, now, hook)
            } else {
                sessions.r2o_observe_packet_at_hook(packet, now, hook)
            }
    }

    fn r2o_udp_packet_admitted_for_mode(
        mode: RuntimeMode,
        sessions: &mut R2oUdpSessions,
        packet: &[u8],
        now: Instant,
        hook: Option<u8>,
        controller_probe: bool,
    ) -> bool {
        let admitted =
            r2o_udp_packet_admitted_at_hook(sessions, packet, now, hook, controller_probe);
        mode == RuntimeMode::Observe || admitted
    }

    /// C `handle_udp`: `seen_shape = voice ? D2K_PLAN_SHAPE_VOICE :
    /// D2K_PLAN_SHAPE_QUIC`. Журнальный отказ несёт эту форму потока.
    fn r2o_udp_client_shape(packet: &[u8]) -> u8 {
        let Some(view) = r2o_core::packet::PacketView::parse(packet) else {
            return r2o_core::control::SHAPE_QUIC;
        };
        let Some(payload) = view
            .udp_payload_range(packet)
            .and_then(|range| packet.get(range))
        else {
            return r2o_core::control::SHAPE_QUIC;
        };
        let destination_port = view
            .l4_offset
            .checked_add(2)
            .and_then(|offset| packet.get(offset..offset + 2))
            .and_then(|bytes| bytes.try_into().ok())
            .map(u16::from_be_bytes)
            .unwrap_or(0);
        if r2o_core::stun::is_binding_request(payload)
            || r2o_core::stun::is_discord_ip_discovery_request(payload)
            || r2o_core::stun::is_discord_voice_request(payload, destination_port)
        {
            r2o_core::control::SHAPE_VOICE
        } else {
            r2o_core::control::SHAPE_QUIC
        }
    }

    fn r2o_udp_hold_ready(hello: Option<&r2o_datapath::capture::QuicHello>) -> bool {
        hello.is_some_and(|hello| !hello.host.is_empty() || hello.snapshot.is_some())
    }

    #[cfg(test)]
    fn r2o_udp_decide_once(
        sessions: &mut R2oUdpSessions,
        quic_sessions: &mut R2oQuicSessions,
        plan: &Plan,
        packet: &[u8],
        decide: impl FnOnce() -> PacketDecision,
    ) -> PacketDecision {
        let plan_skip = sessions.r2o_plan_applied_skip_note(packet, true);
        r2o_udp_decide_once_mode(
            sessions,
            quic_sessions,
            plan,
            packet,
            false,
            plan_skip,
            false,
            decide,
        )
    }

    fn r2o_udp_decide_once_mode(
        sessions: &mut R2oUdpSessions,
        quic_sessions: &mut R2oQuicSessions,
        plan: &Plan,
        packet: &[u8],
        controller_probe: bool,
        plan_skip: Option<&'static str>,
        allow_replan: bool,
        decide: impl FnOnce() -> PacketDecision,
    ) -> PacketDecision {
        // C `handle_udp`: `fl->quic_deny` проверяется до разбора содержимого,
        // поэтому повтор Initial и 0-RTT клиента тоже снимаются.
        if !controller_probe && sessions.r2o_quic_deny_for_packet(packet) {
            return PacketDecision::Drop;
        }
        if let Some(note) = plan_skip {
            // C `out->skipped`: поток уже получал план (или уже показывал
            // приветствие) — план не применяется повторно, оригинал проходит.
            r2o_datapath::reason_stats::record_reason(note);
            return PacketDecision::SkippedUdp { note };
        }
        if !allow_replan && sessions.r2o_plan_applied(packet) {
            // План уже на потоке, но датаграмма не клиентская: C уходит в
            // ветку обратного направления до выбора/исполнения плана.
            return PacketDecision::SkippedUdp {
                note: "датаграмма едет от сервера — не клиентский Initial",
            };
        }
        let decision = decide();
        let applied = matches!(
            &decision,
            PacketDecision::Replace(_) | PacketDecision::Transmit { .. }
        ) || (plan.qdeny == 0 && decision == PacketDecision::Drop);
        if applied {
            let n_out = match &decision {
                PacketDecision::Replace(_) => 1,
                PacketDecision::Transmit { packets, .. } => packets.len(),
                _ => 0,
            };
            sessions.r2o_mark_plan_applied_with_sends(packet, n_out);
            quic_sessions.mark_plan_applied(packet);
        }
        if !controller_probe && plan.qdeny != 0 && decision == PacketDecision::Drop {
            sessions.r2o_mark_quic_deny(packet);
            quic_sessions.suppress_packet(packet);
        }
        decision
    }

    fn r2o_udp_deferred_due(packets: &[WirePacket], now: Instant) -> Option<Instant> {
        let mut due = now;
        let mut deferred = false;
        for packet in packets {
            due = due.checked_add(Duration::from_micros(u64::from(packet.delay_us)))?;
            deferred |= due > now;
        }
        deferred.then_some(due)
    }

    fn r2o_datapath_payload<'a>(packet: &QueuePacket<'a>, mark: u32) -> Option<&'a [u8]> {
        packet
            .payload
            .filter(|_| !packet.truncated && !(mark != 0 && packet.mark == Some(mark)))
    }

    fn r2o_is_controller_probe(mark: Option<u32>, probe_mark: u32) -> bool {
        probe_mark != 0 && mark == Some(probe_mark)
    }

    fn r2o_inline_hold_allowed(
        mode: RuntimeMode,
        controller_probe: bool,
        installed_probe: bool,
    ) -> bool {
        mode == RuntimeMode::Apply && (!controller_probe || installed_probe)
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum RouteScopeSkip {
        Policy,
        Egress,
        Mark(u32),
        KnownFlow,
    }

    #[derive(Default)]
    struct RouteScopeStats {
        total: u64,
        policy: u64,
        egress: u64,
        marked: u64,
        known_flow: u64,
        by_mark: HashMap<u32, u64>,
        by_ifindex: HashMap<u32, u64>,
    }

    impl RouteScopeStats {
        fn record(&mut self, reason: RouteScopeSkip, output_device: Option<u32>) {
            let counter = match reason {
                RouteScopeSkip::Policy => &mut self.policy,
                RouteScopeSkip::Egress => {
                    if let Some(ifindex) = output_device {
                        Self::record_key(&mut self.by_ifindex, ifindex);
                    }
                    &mut self.egress
                }
                RouteScopeSkip::Mark(mark) => {
                    Self::record_key(&mut self.by_mark, mark);
                    &mut self.marked
                }
                RouteScopeSkip::KnownFlow => &mut self.known_flow,
            };
            *counter = counter.saturating_add(1);
        }

        fn record_key(counts: &mut HashMap<u32, u64>, key: u32) {
            const LIMIT: usize = 16;
            if counts.len() < LIMIT || counts.contains_key(&key) {
                let count = counts.entry(key).or_default();
                *count = count.saturating_add(1);
            }
        }

        fn diagnostics(
            &self,
            gate: &R2oRouteGate,
            default_egress: &str,
            routed_flows: u64,
        ) -> serde_json::Value {
            serde_json::json!({
                "allowed_policy": gate.r2o_describe_policy(),
                "skipped_flows_total": routed_flows,
                "skipped_packets_total": self.total,
                "outside_policy_packets": self.policy,
                "other_egress_packets": self.egress,
                "routing_mark_packets": self.marked,
                "known_flow_packets": self.known_flow,
                "by_mark": self.by_mark,
                "by_egress_ifindex": self.by_ifindex,
                "default_egress": default_egress,
                "rule_selectors": gate.r2o_describe_rules(512),
            })
        }
    }

    fn r2o_packet_route_skip(
        gate: &R2oRouteGate,
        flows: &mut R2oRoutedFlows,
        packet: &QueuePacket<'_>,
        hook: Option<u8>,
        protocol_family: u16,
        probe_mark: u32,
        datapath_mark: u32,
        now: Instant,
    ) -> Option<RouteScopeSkip> {
        let family = packet
            .payload
            .and_then(|bytes| bytes.first())
            .map(|first| first >> 4)
            .map(|family| match family {
                6 => R2oRouteFamily::Ipv6,
                _ => R2oRouteFamily::Ipv4,
            })
            .unwrap_or(if protocol_family == libc::AF_INET6 as u16 {
                R2oRouteFamily::Ipv6
            } else {
                R2oRouteFamily::Ipv4
            });
        let route_mark = gate.r2o_route_mark(R2oRoutePacket {
            family,
            outbound: matches!(
                hook,
                Some(
                    r2o_datapath::netlink::R2O_NF_INET_LOCAL_OUT
                        | r2o_datapath::netlink::R2O_NF_INET_POST_ROUTING
                )
            ),
            mark: packet.mark,
            probe_mark,
            datapath_mark,
            output_ifindex: packet.output_device,
        });
        let skipped = packet.payload.map_or(route_mark != 0, |bytes| {
            flows.r2o_skip_packet(bytes, route_mark, now)
        });
        (skipped || route_mark == R2O_ROUTE_OUTSIDE).then_some(match route_mark {
            R2O_ROUTE_OUTSIDE => RouteScopeSkip::Policy,
            R2O_ROUTE_OTHER_DEV => RouteScopeSkip::Egress,
            0 => RouteScopeSkip::KnownFlow,
            mark => RouteScopeSkip::Mark(mark),
        })
    }

    fn send_voice_proof_event(
        control: &mut Option<ControlServer>,
        flow_journal: &mut R2oFlowJournal,
        journal_origin: &Instant,
        event: &r2o_core::control::R2oVoiceProofEvent,
    ) -> bool {
        let Some(body) = event.event_body() else {
            return false;
        };
        let description = match event.proof {
            r2o_core::control::R2oVoiceProofKind::DiscordDiscovery { .. } => {
                "подтверждение Discord Discovery"
            }
            r2o_core::control::R2oVoiceProofKind::StunBinding => "подтверждение STUN Binding",
            r2o_core::control::R2oVoiceProofKind::RtpMedia { .. } => {
                "подтверждение двустороннего RTP"
            }
        };
        let Some(control) = control.as_mut() else {
            return false;
        };
        match control.try_send_event(event.event_type(), &body) {
            Ok(true) => {
                flow_journal.record_control_event(
                    journal_timestamp(journal_origin),
                    event.event_type(),
                    &body,
                );
                true
            }
            Ok(false) => false,
            Err(error) => {
                eprintln!("r2o-datapath: событие {description} не отправлено: {error}");
                false
            }
        }
    }

    fn observe_voice_trial_rtp_packet(
        proofs: &mut R2oVoiceTrialProofs,
        packet: &[u8],
        now: Instant,
        control: &mut Option<ControlServer>,
        flow_journal: &mut R2oFlowJournal,
        journal_origin: &Instant,
    ) {
        if let Some(event) = proofs.observe_forwarded_rtp_packet(packet, now) {
            if send_voice_proof_event(control, flow_journal, journal_origin, &event) {
                proofs.acknowledge_rtp_proof(&event);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn start_tls_record_flow<'a>(
        backend: &mut r2o_datapath::tls_record_runtime::RecordBackend,
        packet: &[u8],
        originals: impl IntoIterator<Item = &'a [u8]>,
        plan: &Plan,
        plans: &NamePlans,
        sessions: &mut TcpSessions,
        raw: Option<&RawSocket>,
        next_execution_id: &mut u64,
        now: Instant,
    ) {
        let (Some(split), Some(raw)) = (&plan.tls_record_split, raw) else {
            return;
        };
        let Some(start) = sessions.record_first_sequence(packet) else {
            r2o_datapath::reason_stats::record_reason(
                "записи TLS: не подтверждён первый сегмент установленного TCP",
            );
            return;
        };
        let execution = *next_execution_id;
        let Some(event) = plans.applied_event_for_plan(packet, execution, plan) else {
            r2o_datapath::reason_stats::record_reason(
                "записи TLS: отсутствует точная привязка плана",
            );
            return;
        };
        let Some(owner) = backend.open() else {
            return;
        };
        if owner.start(
            split,
            packet,
            originals,
            start,
            raw.tls_record_packet_limit(packet),
            event,
            now,
        ) {
            *next_execution_id = execution.wrapping_add(1).max(1);
            sessions.r2o_begin_execution(packet, execution, 0, false);
        }
    }

    fn send_applied_event(
        sessions: &mut TcpSessions,
        control: &mut Option<ControlServer>,
        flow_journal: &mut R2oFlowJournal,
        at_ns: u64,
        event: &AppliedEvent,
    ) {
        let Some(body) = event.event_body() else {
            return;
        };
        flow_journal.record_applied(at_ns, event);
        if event.key[37] == 6 {
            sessions.r2o_mark_plan_done_for_execution(&event.key, event.execution_id);
            sessions.note_client_tls_applied(event);
        }
        let Some(control) = control.as_mut() else {
            return;
        };
        if let Err(error) = control.send_event(EVENT_APPLIED, &body) {
            eprintln!("r2o-datapath: событие APPLIED не отправлено: {error}");
        }
    }

    /// C `session.c:1402-1406`/`2501-2506`: `flow_tracked` не подтвердил
    /// поток — план не применяется, оригинал идёт как есть, причина уходит
    /// в журнал как REFUSED NONE.
    fn r2o_note_conntrack_refusal(
        sessions: &mut TcpSessions,
        plans: &NamePlans,
        control: &mut Option<ControlServer>,
        flow_journal: &mut R2oFlowJournal,
        journal_origin: &Instant,
        packet: &[u8],
        first_udp_packet: bool,
        controller_probe: bool,
    ) {
        if controller_probe {
            return;
        }
        let Some(key) = r2o_datapath::control::flow_journal_key_for_packet(packet) else {
            return;
        };
        let shape = if let Some(shape) = plans.r2o_observed_tcp_shape(packet, false) {
            if !sessions.r2o_mark_no_plan_refusal(packet) {
                return;
            }
            shape
        } else if first_udp_packet {
            r2o_udp_client_shape(packet)
        } else {
            return;
        };
        let refused = RefusedEvent {
            key,
            code: r2o_datapath::flow_journal::R2O_JOURNAL_REFUSE_NONE,
            plan_id: [0; 16],
            trial_id: [0; 16],
            client_shape: Some(shape),
            execution_id: None,
            binding: None,
        };
        r2o_refuse_coded(
            control,
            flow_journal,
            journal_timestamp(journal_origin),
            &refused,
            Some("поток не ведётся conntrack — посылки уйдут мимо NAT"),
            controller_probe,
        );
    }

    fn r2o_note_tcp_no_plan_refusal(
        sessions: &mut TcpSessions,
        plans: &NamePlans,
        control: &mut Option<ControlServer>,
        flow_journal: &mut R2oFlowJournal,
        journal_origin: &Instant,
        packet: &[u8],
        global_plan_present: bool,
        controller_probe: bool,
    ) {
        if controller_probe {
            return;
        }
        let selected = plans.select_with_quic_host_probe(packet, None, false);
        if selected.is_some() || global_plan_present {
            return;
        }
        // C `session_packet`: для неразобранного HTTP-запроса причина в
        // `out->skipped` называется точным текстом `http_skip`, а не общим
        // «плана для этой цели нет». Журнального REFUSED здесь нет: C зовёт
        // `refuse` только для разобранного `tls.is_client_hello`.
        if let Some(note) = r2o_datapath::engine::r2o_http_skip_note(sessions, packet) {
            r2o_datapath::reason_stats::record_reason(note);
            return;
        }
        // Форма — та же, что у выбора плана: C пишет её в `client_shape`
        // события REFUSED. Для оборванного ECH-hello это ANY (0).
        let Some(shape) = plans.r2o_observed_tcp_shape(packet, false) else {
            return;
        };
        if !sessions.r2o_mark_no_plan_refusal(packet) {
            return;
        }
        let Some(note) = r2o_datapath::engine::r2o_tcp_no_plan_note(None, false, true) else {
            return;
        };
        let Some(key) = r2o_datapath::control::flow_journal_key_for_packet(packet) else {
            return;
        };
        let refused = RefusedEvent {
            key,
            code: r2o_datapath::flow_journal::R2O_JOURNAL_REFUSE_NONE,
            plan_id: [0; 16],
            trial_id: [0; 16],
            client_shape: Some(shape),
            execution_id: None,
            binding: None,
        };
        r2o_refuse_coded(
            control,
            flow_journal,
            journal_timestamp(journal_origin),
            &refused,
            Some(note),
            controller_probe,
        );
    }

    /// C `refuse_coded` (`session.c:402-413`): зонд с кодом NONE в журнал не
    /// пишет; остальные коды и обычные потоки идут общим путём.
    fn r2o_refuse_coded(
        control: &mut Option<ControlServer>,
        flow_journal: &mut R2oFlowJournal,
        at_ns: u64,
        event: &RefusedEvent,
        note: Option<&'static str>,
        controller_probe: bool,
    ) {
        if controller_probe && event.code == r2o_datapath::flow_journal::R2O_JOURNAL_REFUSE_NONE {
            return;
        }
        send_refused_event(control, flow_journal, at_ns, event, note);
    }

    fn send_refused_event(
        control: &mut Option<ControlServer>,
        flow_journal: &mut R2oFlowJournal,
        at_ns: u64,
        event: &RefusedEvent,
        note: Option<&'static str>,
    ) {
        let Some(body) = event.event_body() else {
            return;
        };
        if let Some(note) = note {
            flow_journal.record_plan_refused_note(
                at_ns,
                event.key,
                event.code,
                event.plan_id,
                event.trial_id,
                event.client_shape.unwrap_or(0),
                event.execution_id.unwrap_or(0),
                event.binding,
                note,
            );
        } else {
            flow_journal.record_plan_refused(
                at_ns,
                event.key,
                event.code,
                event.plan_id,
                event.trial_id,
                event.client_shape.unwrap_or(0),
                event.execution_id.unwrap_or(0),
                event.binding,
            );
        }
        if let Some(control) = control.as_mut()
            && let Err(error) = control.send_event(EVENT_REFUSED, &body)
        {
            eprintln!("r2o-datapath: событие REFUSED не отправлено: {error}");
        }
    }

    fn install_signal_handlers() -> io::Result<()> {
        STOP.store(false, Ordering::Relaxed);
        for signal in [libc::SIGINT, libc::SIGTERM] {
            // Обработчик меняет только атомарный флаг; пакеты освобождает главный цикл.
            let previous =
                unsafe { libc::signal(signal, request_stop as *const () as libc::sighandler_t) };
            if previous == libc::SIG_ERR {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }

    fn load_plan(options: &Options) -> Result<Plan, Box<dyn Error>> {
        if options.controller_only
            || (options.mode == RuntimeMode::Observe
                && !options.plan_explicit
                && !options.check_only)
        {
            return Ok(Plan::default());
        }
        // План не длиннее 64 КиБ. Читаем на байт
        // больше предела, чтобы отличить ровно 64 КиБ от превышения.
        use std::io::Read as _;
        let mut file = std::fs::File::open(&options.plan_path)?;
        let mut bytes = Vec::new();
        file.by_ref().take(64 * 1024 + 1).read_to_end(&mut bytes)?;
        if bytes.len() > 64 * 1024 {
            return Err(invalid(format!(
                "план {} длиннее 64 КиБ",
                options.plan_path.display()
            )));
        }
        let plan = Plan::parse_wire(&bytes)
            .map_err(|error| invalid(format!("план {}: {}", options.plan_path.display(), error)))?;
        validate_runtime_plan(&plan).map_err(invalid)?;
        Ok(plan)
    }

    extern "C" fn request_stop(_signal: libc::c_int) {
        STOP.store(true, Ordering::Relaxed);
    }

    /// C `resend_originals` (`d2kd.c:510-516`): попытаться вернуть каждый
    /// оригинал, вернуть число ошибок. Вызывающий решает по `!= 0`, как C.
    fn r2o_resend_originals_with(
        originals: &[Vec<u8>],
        mut send: impl FnMut(&[u8]) -> io::Result<()>,
    ) -> usize {
        let mut failed = 0;
        for packet in originals {
            if send(packet).is_err() {
                failed += 1;
            }
        }
        failed
    }

    fn r2o_resend_owned_originals(raw: Option<&RawSocket>, originals: &[Vec<u8>]) -> usize {
        if originals.is_empty() {
            return 0;
        }
        let Some(raw) = raw else {
            eprintln!("r2o-datapath: owned TLS originals остались без raw socket");
            return originals.len();
        };
        let mut failed = 0;
        r2o_resend_originals_with(originals, |packet| match raw.send_packet(packet) {
            Ok(()) => {
                r2o_note_counter(&R2O_HOLD_RESENT, 1);
                Ok(())
            }
            Err(error) => {
                failed += 1;
                r2o_note_counter(&R2O_HOLD_RESEND_FAIL, 1);
                // C `resend_original`: строки только первые 16 отказов,
                // дальше счётчик в сводке.
                if failed <= 16 {
                    eprintln!("r2o-datapath: оригинал приветствия не возвращён на провод: {error}");
                }
                Err(error)
            }
        })
    }

    fn r2o_flush_owned_hold_releases(
        holding: &mut HoldTable,
        sessions: &mut TcpSessions,
        raw: Option<&RawSocket>,
    ) {
        // C `release_original`: сначала наблюдение (route mark 0, без плана),
        // затем возврат оригинала raw-ом либо ACCEPT вызывающего.
        for packet in holding.r2o_take_observe_releases() {
            sessions.r2o_observe_tcp_packet(&packet);
        }
        let originals = holding.r2o_take_owned_releases();
        r2o_resend_owned_originals(raw, &originals);
    }

    fn release_accepting(queue: &mut QueueSocket, ids: &[u32]) {
        for &id in ids {
            if let Err(error) = queue.send_verdict(id, NF_ACCEPT) {
                eprintln!(
                    "r2o-datapath: не отправлен fail-open ACCEPT для NFQUEUE id {id}: {error}"
                );
            }
        }
    }

    fn release_dropping(queue: &mut QueueSocket, ids: &[u32]) {
        if let Err(error) = send_verdicts(queue, ids, NF_DROP, true) {
            eprintln!("r2o-datapath: не отправлен DROP для раннего IPv6 SYN: {error}");
        }
    }

    fn drain_queued(queue: &mut QueueSocket, batch: &mut [u8], packet_type: u16) {
        loop {
            match queue.receive_timeout(batch, 0) {
                Ok(Some(received_len)) => {
                    for message in MessageIter::new(&batch[..received_len]) {
                        if message.kind != packet_type {
                            continue;
                        }
                        let Some(id) = QueuePacket::parse(&message).and_then(|packet| packet.id)
                        else {
                            continue;
                        };
                        if let Err(error) = queue.send_verdict(id, NF_ACCEPT) {
                            eprintln!(
                                "r2o-datapath: не отправлен ACCEPT при остановке для id {id}: {error}"
                            );
                        }
                    }
                }
                Ok(None) => break,
                Err(ReceiveError::LostPackets) => {
                    eprintln!("r2o-datapath: потеря пакетов при остановке очереди");
                    break;
                }
                Err(ReceiveError::Wait(error)) if error.kind() == io::ErrorKind::Interrupted => {
                    continue;
                }
                Err(ReceiveError::Wait(error)) => {
                    eprintln!("r2o-datapath: не удалось ожидать очередь при остановке: {error}");
                    break;
                }
                Err(ReceiveError::Io(error)) if error.kind() == io::ErrorKind::Interrupted => {
                    continue;
                }
                Err(ReceiveError::Io(error)) => {
                    eprintln!("r2o-datapath: не удалось дочитать очередь при остановке: {error}");
                    break;
                }
            }
        }
    }

    fn send_verdicts(
        queue: &mut QueueSocket,
        ids: &[u32],
        verdict: u32,
        fallback_accept: bool,
    ) -> io::Result<()> {
        let mut first_error = None;
        for &id in ids {
            if let Err(error) = queue.send_verdict(id, verdict) {
                if verdict == NF_DROP && fallback_accept {
                    eprintln!("r2o-datapath: не отправлен DROP verdict: {error}");
                    if let Err(fallback_error) = queue.send_verdict(id, NF_ACCEPT) {
                        first_error.get_or_insert(fallback_error);
                    }
                } else {
                    first_error.get_or_insert(error);
                }
            }
        }
        first_error.map_or(Ok(()), Err)
    }

    enum TransmissionOutcome {
        Complete,
        Pending {
            ticket: FlowTicket,
            r2o_sends_done: bool,
            payload_on_wire: bool,
        },
        Failed {
            code: u8,
            r2o_sends_done: bool,
            payload_on_wire: bool,
            original_spent: bool,
            original_taken: bool,
        },
    }

    fn r2o_first_oversized_emit(
        packets: &[WirePacket],
        mut route_maxlen: impl FnMut(&[u8]) -> usize,
    ) -> Option<(usize, usize)> {
        packets.iter().find_map(|packet| {
            let limit = route_maxlen(&packet.packet);
            (packet.packet.len() > limit).then_some((packet.packet.len(), limit))
        })
    }

    fn transmit_many(
        queue: &mut QueueSocket,
        raw: Option<&RawSocket>,
        scheduled: &mut ScheduledQueue,
        icmp_guard: &mut R2oIcmpGuard,
        packet_ids: &[u32],
        original: &[u8],
        packets: Vec<WirePacket>,
        fate: OriginalFate,
        journal_origin: &Instant,
    ) -> io::Result<TransmissionOutcome> {
        let Some(raw) = raw else {
            eprintln!("r2o-datapath: нет raw socket для emit; исходный пакет пропущен");
            release_many(queue, packet_ids, OriginalFate::Pass, false)?;
            return Ok(TransmissionOutcome::Failed {
                code: r2o_datapath::flow_journal::R2O_JOURNAL_REFUSE_SEND,
                r2o_sends_done: false,
                payload_on_wire: false,
                original_spent: !packet_ids.is_empty(),
                original_taken: false,
            });
        };
        if let Some((packet_len, route_maxlen)) =
            r2o_first_oversized_emit(&packets, |packet| raw.packet_route_maxlen(packet))
        {
            eprintln!(
                "r2o-datapath: план отклонён до отправки: пакет {packet_len} байт превышает предел маршрута {route_maxlen}"
            );
            release_many(queue, packet_ids, OriginalFate::Pass, false)?;
            return Ok(TransmissionOutcome::Failed {
                code: r2o_datapath::flow_journal::R2O_JOURNAL_REFUSE_TOO_LONG,
                r2o_sends_done: false,
                payload_on_wire: false,
                original_spent: !packet_ids.is_empty(),
                original_taken: false,
            });
        }
        let now = Instant::now();
        let mut due = now;
        let mut first_delayed = packets.len();
        for (index, emitted) in packets.iter().enumerate() {
            let Some(next_due) =
                due.checked_add(Duration::from_micros(u64::from(emitted.delay_us)))
            else {
                eprintln!("r2o-datapath: переполнение срока emit; исходный пакет пропущен");
                release_many(queue, packet_ids, OriginalFate::Pass, false)?;
                return Ok(TransmissionOutcome::Failed {
                    code: r2o_datapath::flow_journal::R2O_JOURNAL_REFUSE_TOO_LONG,
                    r2o_sends_done: false,
                    payload_on_wire: false,
                    original_spent: !packet_ids.is_empty(),
                    original_taken: false,
                });
            };
            due = next_due;
            if due > now {
                first_delayed = index;
                break;
            }
        }
        let ticket = if first_delayed < packets.len() {
            let Some(ticket) = scheduled.reserve(original, packets.len() - first_delayed) else {
                eprintln!(
                    "r2o-datapath: очередь TCP заполнена или поток уже закрыт; пакет пропущен"
                );
                release_many(queue, packet_ids, OriginalFate::Pass, false)?;
                return Ok(TransmissionOutcome::Failed {
                    code: r2o_datapath::flow_journal::R2O_JOURNAL_REFUSE_QUEUE,
                    r2o_sends_done: false,
                    payload_on_wire: false,
                    original_spent: !packet_ids.is_empty(),
                    original_taken: false,
                });
            };
            Some(ticket)
        } else {
            None
        };

        if let Some(original_ttl) =
            r2o_core::packet::PacketView::parse(original).map(|view| view.hop_limit)
        {
            let at_ns = journal_timestamp(journal_origin);
            for emitted in &packets {
                icmp_guard.r2o_note(&emitted.packet, original_ttl, at_ns);
            }
        }

        let mut due = now;
        let mut payload_committed = false;
        let mut r2o_sends_done = false;
        let mut payload_on_wire = false;
        for (index, emitted) in packets.into_iter().enumerate() {
            let Some(next_due) =
                due.checked_add(Duration::from_micros(u64::from(emitted.delay_us)))
            else {
                if let Some(ticket) = ticket {
                    scheduled.cancel(ticket);
                }
                release_many(queue, packet_ids, OriginalFate::Pass, payload_committed)?;
                return Ok(TransmissionOutcome::Failed {
                    code: r2o_datapath::flow_journal::R2O_JOURNAL_REFUSE_TOO_LONG,
                    r2o_sends_done,
                    payload_on_wire,
                    original_spent: !packet_ids.is_empty(),
                    original_taken: false,
                });
            };
            due = next_due;
            if index < first_delayed {
                if let Err(error) = raw.send_packet(&emitted.packet) {
                    r2o_log_send_fail("raw-send не выполнен: ", &error);
                    if let Some(ticket) = ticket {
                        scheduled.cancel(ticket);
                    }
                    release_many(
                        queue,
                        packet_ids,
                        if payload_committed {
                            OriginalFate::Drop
                        } else {
                            OriginalFate::Pass
                        },
                        payload_committed,
                    )?;
                    return Ok(TransmissionOutcome::Failed {
                        code: refuse_of_errno(&error),
                        r2o_sends_done,
                        payload_on_wire,
                        original_spent: !packet_ids.is_empty(),
                        original_taken: payload_committed,
                    });
                }
                r2o_sends_done = true;
                if emitted.kind == EmitKind::Payload {
                    payload_committed = true;
                    payload_on_wire = true;
                }
                continue;
            }

            let Some(ticket) = ticket else {
                release_many(queue, packet_ids, OriginalFate::Pass, payload_committed)?;
                return Ok(TransmissionOutcome::Failed {
                    code: r2o_datapath::flow_journal::R2O_JOURNAL_REFUSE_QUEUE,
                    r2o_sends_done,
                    payload_on_wire,
                    original_spent: !packet_ids.is_empty(),
                    original_taken: false,
                });
            };
            let kind = emitted.kind;
            let push_ok = scheduled.push_reserved(ticket, due, emitted).is_ok();
            if push_ok {
                r2o_note_counter(&R2O_DEFERRED, 1);
            }
            if !push_ok {
                eprintln!("r2o-datapath: потерян зарезервированный emit; отменяю его пачку");
                scheduled.cancel(ticket);
                release_many(
                    queue,
                    packet_ids,
                    if payload_committed {
                        OriginalFate::Drop
                    } else {
                        OriginalFate::Pass
                    },
                    payload_committed,
                )?;
                return Ok(TransmissionOutcome::Failed {
                    code: r2o_datapath::flow_journal::R2O_JOURNAL_REFUSE_QUEUE,
                    r2o_sends_done,
                    payload_on_wire,
                    original_spent: !packet_ids.is_empty(),
                    original_taken: payload_committed,
                });
            }
            payload_committed |= kind == EmitKind::Payload;
        }
        release_many(queue, packet_ids, fate, payload_committed)?;
        Ok(ticket.map_or(TransmissionOutcome::Complete, |ticket| {
            TransmissionOutcome::Pending {
                ticket,
                r2o_sends_done,
                payload_on_wire,
            }
        }))
    }

    /// При завершении очередь отложенной отправки
    /// дренируется с `UINT64_MAX`. Уже отправлять нельзя: Flow-записи с
    /// ожидающим исполнением получают `exec_failed(QUEUE)`, владеющие
    /// UDP-хвосты отменяются, остальное считается `stale_deferred`.
    #[allow(clippy::too_many_arguments)]
    /// ECANCELED — ненулевая ошибка, поэтому
    /// владелец получает NF_ACCEPT, а не остаётся без вердикта.
    fn r2o_shutdown_owned_verdict(
        owner_id: u32,
        mut send_verdict: impl FnMut(u32, u32) -> io::Result<()>,
    ) {
        let _ = send_verdict(owner_id, NF_ACCEPT);
    }

    fn r2o_drain_scheduled_shutdown(
        queue: &mut QueueSocket,
        raw: Option<&RawSocket>,
        scheduled: &mut ScheduledQueue,
        pending_applied: &mut HashMap<FlowTicket, PendingApplied>,
        pending_udp_releases: &mut HashMap<FlowTicket, PendingUdpRelease>,
        udp_follow: &mut R2oUdpFollowTable,
        udp_deferred_verdicts: &mut R2oUdpDeferredVerdicts,
        udp_deferred_resends: &mut R2oUdpDeferredResends,
        tcp_sessions: &mut TcpSessions,
        udp_sessions: &mut R2oUdpSessions,
        holding: &mut HoldTable,
        flow_journal: &mut R2oFlowJournal,
        journal_origin: &Instant,
    ) {
        let far = Instant::now() + Duration::from_secs(100 * 365 * 24 * 3600);
        loop {
            match scheduled.pop_due_ex(far, 65536) {
                ScheduledPop::Empty => break,
                ScheduledPop::Emitted { owner, .. } => {
                    match owner {
                        ScheduledOwner::Flow(ticket) => {
                            if let Some(pending) = pending_applied.remove(&ticket) {
                                let damaged = r2o_fail_pending_applied(
                                    tcp_sessions,
                                    flow_journal,
                                    journal_timestamp(journal_origin),
                                    &pending,
                                    r2o_datapath::flow_journal::R2O_JOURNAL_REFUSE_QUEUE,
                                );
                                if damaged {
                                    r2o_release_damaged_tcp_hold(
                                        queue,
                                        raw,
                                        holding,
                                        tcp_sessions,
                                        pending.r2o_tcp_packet.as_deref(),
                                    );
                                }
                                if let Some(packet) = pending.r2o_udp_packet.as_deref() {
                                    udp_sessions.r2o_note_execution_failure(
                                        packet,
                                        pending.r2o_sends_done,
                                        pending.payload_on_wire,
                                        pending.original_spent,
                                        pending.original_taken,
                                    );
                                }
                            } else if let Some(pending) = pending_udp_releases.remove(&ticket) {
                                r2o_cancel_delayed_udp_batch(
                                    queue,
                                    udp_follow,
                                    udp_deferred_verdicts,
                                    udp_deferred_resends,
                                    pending,
                                );
                            }
                            r2o_note_counter(&R2O_STALE_DEFERRED, 1);
                        }
                        // C `d2k_udp_out_owned_emit(..., ECANCELED)`:
                        // ненулевая ошибка → NF_ACCEPT, чтобы ID не остался
                        // без вердикта. Raw — только stale.
                        ScheduledOwner::Owned(owner_id) => {
                            r2o_shutdown_owned_verdict(owner_id, |id, verdict| {
                                queue.send_verdict(id, verdict)
                            });
                            r2o_note_counter(&R2O_STALE_DEFERRED, 1);
                        }
                        ScheduledOwner::Raw => {
                            r2o_note_counter(&R2O_STALE_DEFERRED, 1);
                        }
                    }
                }
                ScheduledPop::OversizedOwned { owner_id } => {
                    r2o_shutdown_owned_verdict(owner_id, |id, verdict| {
                        queue.send_verdict(id, verdict)
                    });
                    r2o_note_counter(&R2O_STALE_DEFERRED, 1);
                }
                ScheduledPop::Dropped => {
                    r2o_note_counter(&R2O_STALE_DEFERRED, 1);
                }
            }
        }
    }

    fn flush_scheduled(
        queue: &mut QueueSocket,
        raw: Option<&RawSocket>,
        route_gate: &R2oRouteGate,
        probe_mark: u32,
        scheduled: &mut ScheduledQueue,
        pending_applied: &mut HashMap<FlowTicket, PendingApplied>,
        pending_udp_releases: &mut HashMap<FlowTicket, PendingUdpRelease>,
        udp_follow: &mut R2oUdpFollowTable,
        udp_deferred_verdicts: &mut R2oUdpDeferredVerdicts,
        udp_deferred_resends: &mut R2oUdpDeferredResends,
        tcp_sessions: &mut TcpSessions,
        udp_sessions: &mut R2oUdpSessions,
        control: &mut Option<ControlServer>,
        holding: &mut HoldTable,
        voice_trial_proofs: &mut R2oVoiceTrialProofs,
        flow_journal: &mut R2oFlowJournal,
        journal_origin: &Instant,
    ) {
        while let Some((emitted, ticket)) = scheduled.pop_due(Instant::now()) {
            if pending_applied
                .get(&ticket)
                .and_then(|pending| pending.tcp_execution)
                .is_some_and(|execution| {
                    !tcp_sessions.r2o_send_pending(&execution.key, execution.id)
                })
            {
                r2o_note_counter(&R2O_STALE_DEFERRED, 1);
                scheduled.cancel(ticket);
                pending_applied.remove(&ticket);
                continue;
            }
            let Some(raw) = raw else {
                eprintln!("r2o-datapath: отложенный emit отменён без raw socket");
                scheduled.cancel(ticket);
                if let Some(pending) = pending_udp_releases.remove(&ticket) {
                    r2o_cancel_delayed_udp_batch(
                        queue,
                        udp_follow,
                        udp_deferred_verdicts,
                        udp_deferred_resends,
                        pending,
                    );
                }
                if let Some(pending) = pending_applied.remove(&ticket) {
                    let damaged = r2o_fail_pending_applied(
                        tcp_sessions,
                        flow_journal,
                        journal_timestamp(journal_origin),
                        &pending,
                        r2o_datapath::flow_journal::R2O_JOURNAL_REFUSE_SEND,
                    );
                    if damaged {
                        r2o_release_damaged_tcp_hold(
                            queue,
                            raw,
                            holding,
                            tcp_sessions,
                            pending.r2o_tcp_packet.as_deref(),
                        );
                    }
                    if let Some(packet) = pending.r2o_udp_packet.as_deref() {
                        udp_sessions.r2o_note_execution_failure(
                            packet,
                            pending.r2o_sends_done,
                            pending.payload_on_wire,
                            pending.original_spent,
                            pending.original_taken,
                        );
                    }
                }
                continue;
            };
            if let Err(error) = raw.send_packet(&emitted.packet) {
                r2o_log_send_fail("отложенный raw-send не выполнен: ", &error);
                scheduled.cancel(ticket);
                if let Some(pending) = pending_udp_releases.remove(&ticket) {
                    r2o_cancel_delayed_udp_batch(
                        queue,
                        udp_follow,
                        udp_deferred_verdicts,
                        udp_deferred_resends,
                        pending,
                    );
                }
                if let Some(pending) = pending_applied.remove(&ticket) {
                    let damaged = r2o_fail_pending_applied(
                        tcp_sessions,
                        flow_journal,
                        journal_timestamp(journal_origin),
                        &pending,
                        refuse_of_errno(&error),
                    );
                    if damaged {
                        r2o_release_damaged_tcp_hold(
                            queue,
                            Some(raw),
                            holding,
                            tcp_sessions,
                            pending.r2o_tcp_packet.as_deref(),
                        );
                    }
                    if let Some(packet) = pending.r2o_udp_packet.as_deref() {
                        udp_sessions.r2o_note_execution_failure(
                            packet,
                            pending.r2o_sends_done,
                            pending.payload_on_wire,
                            pending.original_spent,
                            pending.original_taken,
                        );
                    }
                }
            } else {
                r2o_note_counter(&R2O_EMITTED_LATE, 1);
                if let Some(pending) = pending_applied.get_mut(&ticket) {
                    pending.r2o_sends_done = true;
                    pending.payload_on_wire |= emitted.kind == EmitKind::Payload;
                }
                if emitted.kind == EmitKind::Payload
                    && let Some(pending) = pending_udp_releases.get_mut(&ticket)
                {
                    pending.payload_on_wire = true;
                }
                if !scheduled.has_pending(ticket)
                    && let Some(pending) = pending_udp_releases.remove(&ticket)
                {
                    r2o_complete_delayed_udp_batch(
                        queue,
                        Some(raw),
                        route_gate,
                        probe_mark,
                        tcp_sessions,
                        udp_sessions,
                        pending,
                    );
                }
                if !scheduled.has_pending(ticket)
                    && let Some(pending) = pending_applied.remove(&ticket)
                {
                    r2o_finish_tcp_execution(
                        tcp_sessions,
                        pending.tcp_execution,
                        true,
                        false,
                        false,
                        false,
                    );
                    if let Some(event) = pending.event {
                        if let Some(sequence) = pending.sequence {
                            holding.note_http_execution(sequence, &event);
                        }
                        if let Some(packet) = pending.voice_request {
                            voice_trial_proofs.note_applied(&packet, &event, Instant::now());
                        }
                        send_applied_event(
                            tcp_sessions,
                            control,
                            flow_journal,
                            journal_timestamp(journal_origin),
                            &event,
                        );
                    }
                }
            }
        }
        let stale_tickets = pending_udp_releases
            .keys()
            .copied()
            .filter(|ticket| !scheduled.has_pending(*ticket))
            .collect::<Vec<_>>();
        for ticket in stale_tickets {
            if let Some(pending) = pending_udp_releases.remove(&ticket) {
                r2o_cancel_delayed_udp_batch(
                    queue,
                    udp_follow,
                    udp_deferred_verdicts,
                    udp_deferred_resends,
                    pending,
                );
            }
        }
        let at_ns = journal_timestamp(journal_origin);
        pending_applied.retain(|ticket, pending| {
            if scheduled.has_pending(*ticket) {
                true
            } else {
                let damaged = r2o_fail_pending_applied(
                    tcp_sessions,
                    flow_journal,
                    at_ns,
                    pending,
                    r2o_datapath::flow_journal::R2O_JOURNAL_REFUSE_QUEUE,
                );
                if damaged {
                    r2o_release_damaged_tcp_hold(
                        queue,
                        raw,
                        holding,
                        tcp_sessions,
                        pending.r2o_tcp_packet.as_deref(),
                    );
                }
                if let Some(packet) = pending.r2o_udp_packet.as_deref() {
                    udp_sessions.r2o_note_execution_failure(
                        packet,
                        pending.r2o_sends_done,
                        pending.payload_on_wire,
                        pending.original_spent,
                        pending.original_taken,
                    );
                }
                false
            }
        });
    }

    fn release_many(
        queue: &mut QueueSocket,
        packet_ids: &[u32],
        fate: OriginalFate,
        payload_sent: bool,
    ) -> io::Result<()> {
        release_many_with(packet_ids, fate, payload_sent, |id, action| {
            queue.send_verdict(id, action)
        })
    }

    fn release_many_with(
        packet_ids: &[u32],
        fate: OriginalFate,
        payload_sent: bool,
        mut send_verdict: impl FnMut(u32, u32) -> io::Result<()>,
    ) -> io::Result<()> {
        let mut first_error = None;
        for &packet_id in packet_ids {
            let result = release_with(packet_id, fate, payload_sent, &mut send_verdict);
            if let Err(error) = result {
                first_error.get_or_insert(error);
            }
        }
        first_error.map_or(Ok(()), Err)
    }

    fn release_with(
        packet_id: u32,
        fate: OriginalFate,
        payload_sent: bool,
        mut send_verdict: impl FnMut(u32, u32) -> io::Result<()>,
    ) -> io::Result<()> {
        match fate {
            OriginalFate::Pass => send_verdict(packet_id, NF_ACCEPT),
            OriginalFate::Drop => {
                if let Err(error) = send_verdict(packet_id, NF_DROP) {
                    if payload_sent {
                        return Err(error);
                    }
                    eprintln!("r2o-datapath: не отправлен DROP verdict: {error}");
                    send_verdict(packet_id, NF_ACCEPT)?;
                }
                Ok(())
            }
            OriginalFate::Hold => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "TCP runtime не удерживает NFQUEUE packet",
            )),
        }
    }

    #[cfg(test)]
    mod tests {
        #[test]
        fn syn_notification_cache_uses_the_sequence_and_expires_below_capacity() {
            use super::{Duration, HashMap, Instant, r2o_remember_syn_notification};

            let now = Instant::now();
            let flow = [0; r2o_core::control::KEY_LEN];
            let first = (flow, 3000);
            let second = (flow, 3001);
            let mut events = HashMap::new();

            r2o_remember_syn_notification(&mut events, first, now, || true);
            r2o_remember_syn_notification(&mut events, first, now + Duration::from_secs(9), || {
                panic!("повтор того же SYN ещё в кэше")
            });
            r2o_remember_syn_notification(
                &mut events,
                second,
                now + Duration::from_secs(9),
                || true,
            );
            assert_eq!(events[&second], now + Duration::from_secs(9));
            r2o_remember_syn_notification(
                &mut events,
                first,
                now + Duration::from_secs(10),
                || true,
            );
            assert_eq!(events[&first], now + Duration::from_secs(10));
        }

        #[test]
        fn syn_notification_cache_retries_rejected_frames_and_respects_capacity() {
            use super::{
                Duration, HashMap, Instant, R2O_SYN_EVENT_CAPACITY, r2o_remember_syn_notification,
            };

            let now = Instant::now();
            let flow = [0; r2o_core::control::KEY_LEN];
            let first = (flow, 0);
            let mut events = HashMap::new();
            r2o_remember_syn_notification(&mut events, first, now, || false);
            assert!(events.is_empty());
            r2o_remember_syn_notification(&mut events, first, now, || true);
            assert_eq!(events[&first], now);
            for sequence in 1..R2O_SYN_EVENT_CAPACITY as u32 {
                events.insert((flow, sequence), now);
            }

            let next = (flow, R2O_SYN_EVENT_CAPACITY as u32);
            r2o_remember_syn_notification(&mut events, next, now + Duration::from_secs(9), || {
                panic!("свежие записи заняли все места")
            });
            assert_eq!(events.len(), R2O_SYN_EVENT_CAPACITY);
            r2o_remember_syn_notification(&mut events, next, now + Duration::from_secs(10), || {
                true
            });
            assert_eq!(events.len(), 1);
            assert_eq!(events[&next], now + Duration::from_secs(10));
        }

        #[test]
        fn nfq_latency_reports_upper_bounds_for_nearest_ranks() {
            let mut latency = super::NfqLatency::new();
            assert_eq!(latency.upper_micros(100), None);
            latency.observe(std::time::Duration::from_nanos(250));
            assert_eq!(latency.upper_micros(100), Some(1));
            for _ in 0..94 {
                latency.observe(std::time::Duration::from_micros(10));
            }
            for _ in 0..4 {
                latency.observe(std::time::Duration::from_micros(50));
            }
            latency.observe(std::time::Duration::from_millis(5));
            assert_eq!(latency.samples, 100);
            assert_eq!(latency.upper_micros(20), Some(15));
            assert_eq!(latency.upper_micros(100), Some(63));
        }

        #[test]
        fn run_stats_lines_include_c_fields() {
            let plan = super::r2o_plan_stats_line(7, 5, 100, 20, 80, 20, 2, 3, 4);
            for fragment in [
                "план подготовлен 7",
                "ДОИСПОЛНЕН 5",
                "выпущено 100",
                "отложено 20",
                "сразу 80",
                "из очереди 20",
                "потоков испорчено 2",
                "отложенных протухло 3",
                "уведомлений потеряно 4",
            ] {
                assert!(plan.contains(fragment), "нет «{fragment}» в {plan}");
            }
            let hold = super::r2o_hold_ownership_line(10, 9, 1);
            assert!(hold.contains("взято у ядра=10"));
            assert!(hold.contains("возвращено на провод оригиналов=9"));
            assert!(hold.contains("не возвращено=1"));
        }

        #[test]
        fn parse_c_u32_matches_strtoul_base_zero() {
            for (input, expected) in [
                ("", Some(0)),
                (" ", None),
                ("10", Some(10)),
                ("0x10", Some(16)),
                ("0X10", Some(16)),
                ("010", Some(8)),
                ("+10", Some(10)),
                (" 10", Some(10)),
                ("\t0x20", Some(32)),
                ("10 ", None),
                ("-1", None),
                ("-0", Some(0)),
                ("0x", None),
                ("09", None),
                ("00", Some(0)),
                ("0xffffffff", Some(u32::MAX)),
                ("0x100000000", None),
                ("4294967295", Some(u32::MAX)),
                ("4294967296", None),
                ("abc", None),
                ("0x1g", None),
                ("1/2", None),
            ] {
                assert_eq!(super::parse_c_u32(input), expected, "arg_u32({input:?})");
            }
            assert_eq!(super::parse_mark("010"), Some(8));
            assert_eq!(super::parse_mark("0x2e"), Some(0x2e));
            assert_eq!(super::parse_mark("2e"), None);
        }

        #[test]
        fn http80_portal_line_matches_c_fields() {
            let log = r2o_datapath::hold::Http80PortalLog {
                host: b"RuTracker.org".to_vec(),
                family: 4,
                server: [195, 82, 146, 214, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                server_port: 80,
                portal: b"http://lawfilter.ertelecom.ru".to_vec(),
                reply_ns: 700_000,
                rtt_ns: 2_000_000,
            };
            let line =
                super::r2o_http80_portal_line(&log, "замена: клиенту 307 на https, серверу RST");
            assert!(line.contains("HTTP RuTracker.org (IPv4 195.82.146.214:80)"));
            assert!(line.contains("30x на http://lawfilter.ertelecom.ru"));
            assert!(line.contains("через 700 мкс"));
            assert!(line.contains("RTT потока 2000 мкс"));
            assert!(line.ends_with("замена: клиенту 307 на https, серверу RST"));

            let v6 = r2o_datapath::hold::Http80PortalLog {
                host: b"example.test".to_vec(),
                family: 6,
                server: [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
                server_port: 8080,
                portal: b"http://portal.example".to_vec(),
                reply_ns: 1_500,
                rtt_ns: 0,
            };
            let line = super::r2o_http80_portal_line(&v6, "наблюдение — пропущена как есть");
            assert!(line.contains("(IPv6 2001:db8::2:8080)"));
            assert!(line.contains("через 1 мкс"));
        }
        #[test]
        fn offline_self_check_matches_c() {
            assert!(super::offline_self_check().is_ok());
        }

        #[test]
        fn shutdown_owned_emits_accept_once_and_drain_is_idempotent() {
            use r2o_datapath::scheduler::{ScheduledOwner, ScheduledPop, ScheduledQueue};

            let mut scheduled = ScheduledQueue::with_limits(8, 65536).unwrap();
            scheduled
                .push_owned(
                    Instant::now(),
                    WirePacket {
                        packet: vec![0x45; 28],
                        kind: EmitKind::Payload,
                        delay_us: 0,
                    },
                    42,
                )
                .unwrap();
            let far = Instant::now() + Duration::from_secs(3600);
            let first = scheduled.pop_due_ex(far, 65536);
            assert!(matches!(
                first,
                ScheduledPop::Emitted {
                    owner: ScheduledOwner::Owned(42),
                    ..
                }
            ));
            assert!(matches!(
                scheduled.pop_due_ex(far, 65536),
                ScheduledPop::Empty
            ));

            let mut verdicts = Vec::new();
            super::r2o_shutdown_owned_verdict(42, |id, verdict| {
                verdicts.push((id, verdict));
                Ok(())
            });
            assert_eq!(verdicts, [(42, NF_ACCEPT)]);
        }

        #[test]
        fn hold_verdicts_continue_after_failure_like_c() {
            let mut ids = Vec::new();
            let result =
                super::release_many_with(&[10, 20, 30], OriginalFate::Pass, false, |id, _| {
                    ids.push(id);
                    if id == 20 {
                        Err(std::io::Error::from_raw_os_error(libc::EIO))
                    } else {
                        Ok(())
                    }
                });
            assert!(result.is_err());
            assert_eq!(ids, vec![10, 20, 30]);
        }

        use super::{
            ControlServer, EmitKind, NF_ACCEPT, NF_DROP, OriginalFate, PacketDecision,
            PendingApplied, Plan, R2oFlowJournal, R2oQuicSessions, R2oTcpExecution, ReceiveError,
            RuntimeMode, TcpSessions, WirePacket, decide_with_tcp_session_mode,
            format_journal_details, format_journal_key, format_journal_line_c,
            handle_control_command, load_plan, needs_raw_socket, observe_quic_packet,
            observe_stun_packet, parse_options, r2o_both_family_arguments,
            r2o_clean_handshake_event, r2o_datapath_payload, r2o_execution_is_damaged,
            r2o_fail_pending_applied, r2o_finish_tcp_execution, r2o_first_oversized_emit,
            r2o_is_controller_probe, r2o_packet_route_skip, r2o_release_delayed_udp_batch_with,
            r2o_tcp_early_rst_event, r2o_tcp_rst_cut_signal_event, r2o_udp_decide_once,
            r2o_udp_hold_ready, r2o_udp_mark_plain_pass, r2o_udp_mark_planned,
            r2o_udp_packet_admitted_at_hook, r2o_udp_packet_admitted_for_mode, release_many_with,
            release_with, send_applied_event, send_hello_event, send_journal_snapshot,
            send_journal_updates, udp_packet_admitted,
        };
        use r2o_core::control::{
            KEY_LEN, R2oTcpCleanHandshakeEvent, R2oTcpEarlyRstEvent, R2oTcpRstCutSignalEvent,
        };
        use r2o_core::stun::binding_request;
        use r2o_datapath::engine::decide_with_session;
        use r2o_datapath::engine::{R2oTcpExchangeEvent, R2oTcpRstCutEvent, R2oTcpRstEvent};
        use r2o_datapath::netlink::{
            QueuePacket, R2O_NF_INET_FORWARD, R2O_NF_INET_LOCAL_OUT, R2O_NF_INET_POST_ROUTING,
        };
        use r2o_datapath::r2o_route::{
            R2O_ROUTE_OTHER_DEV, R2oRouteFamily, R2oRouteGate, R2oRoutedFlows,
        };
        use r2o_datapath::r2o_udp_hold::R2oUdpFollowTable;
        use r2o_datapath::r2o_udp_hold::R2oUdpHeldPacket;
        use r2o_datapath::r2o_udp_sessions::R2oUdpSessions;
        use std::io;

        #[test]
        fn cap_refresh_composition_orders_grow_send_maxlen_greet() {
            let order = std::cell::RefCell::new(Vec::new());
            let applied = super::r2o_apply_route_maxlen(
                1600,
                |value| {
                    order.borrow_mut().push(("grow", value));
                    1
                },
                |value| order.borrow_mut().push(("send_maxlen", value)),
                |value| {
                    order.borrow_mut().push(("greet", value));
                    Ok(())
                },
            )
            .unwrap();
            assert!(applied);
            assert_eq!(
                order.into_inner(),
                [("grow", 1600), ("send_maxlen", 1600), ("greet", 1600)]
            );

            let after_refusal = std::cell::RefCell::new(Vec::new());
            let applied = super::r2o_apply_route_maxlen(
                9000,
                |value| {
                    after_refusal.borrow_mut().push(("grow", value));
                    -1
                },
                |value| after_refusal.borrow_mut().push(("send_maxlen", value)),
                |value| {
                    after_refusal.borrow_mut().push(("greet", value));
                    Ok(())
                },
            )
            .unwrap();
            assert!(!applied);
            assert_eq!(after_refusal.into_inner(), [("grow", 9000)]);
        }

        #[test]
        fn udp_receive_sequence_wraps_without_drop_like_c() {
            assert_eq!(super::r2o_next_udp_receive_seq(0), 1);
            assert_eq!(super::r2o_next_udp_receive_seq(u64::MAX - 1), u64::MAX);
            assert_eq!(super::r2o_next_udp_receive_seq(u64::MAX), 0);
        }

        #[test]
        fn poll_extra_ready_matches_c_route_and_control_masks() {
            let none = [0 as libc::c_short; 3];
            assert!(!super::r2o_poll_extra_ready(&none, None));
            assert!(!super::r2o_poll_extra_ready(&none, Some(0)));
            let ready = [libc::POLLIN, libc::POLLHUP, libc::POLLERR];
            assert!(super::r2o_poll_extra_ready(&ready, Some(0)));
            assert!(super::r2o_poll_extra_ready(&ready, Some(1)));
            assert!(super::r2o_poll_extra_ready(&ready, Some(2)));
            assert!(!super::r2o_poll_extra_ready(&ready, Some(3)));
            assert!(!super::r2o_poll_extra_ready(&[libc::POLLOUT], Some(0)));
        }

        #[test]
        fn route_scope_reports_flows_separately_from_packet_reasons() {
            let mut gate = super::R2oRouteGate::default();
            gate.set_keenetic_marks(vec![7].into());
            let mut stats = super::RouteScopeStats::default();
            for reason in [
                super::RouteScopeSkip::Policy,
                super::RouteScopeSkip::Egress,
                super::RouteScopeSkip::Mark(9),
                super::RouteScopeSkip::KnownFlow,
            ] {
                stats.total += 1;
                stats.record(reason, Some(12));
            }
            let scope = stats.diagnostics(&gate, "eth0", 3);
            assert_eq!(scope["allowed_policy"], "0x7");
            assert_eq!(scope["skipped_flows_total"], 3);
            assert_eq!(scope["skipped_packets_total"], 4);
            assert_eq!(scope["by_mark"]["9"], 1);
            assert_eq!(scope["by_egress_ifindex"]["12"], 1);
            assert_eq!(scope["outside_policy_packets"], 1);
            assert_eq!(scope["known_flow_packets"], 1);
        }

        #[test]
        fn receive_error_policy_preserves_poll_and_empty_queue_cases() {
            assert!(super::receive_error_requires_flush(
                &ReceiveError::LostPackets
            ));
            assert!(!super::receive_error_requires_flush(&ReceiveError::Wait(
                io::Error::other("poll failure"),
            )));
            assert!(super::receive_error_requires_flush(&ReceiveError::Io(
                io::Error::other("receive failure",)
            )));
            assert!(!super::receive_error_requires_flush(&ReceiveError::Io(
                io::Error::from(io::ErrorKind::Interrupted,)
            )));
            assert!(!super::receive_error_requires_flush(&ReceiveError::Io(
                io::Error::from(io::ErrorKind::WouldBlock,)
            )));
        }

        #[test]
        fn process_cost_reads_linux_stat_ticks_and_rss() {
            let stat = "4242 (r2o worker (test)) S 0 0 0 0 0 0 0 0 0 0 123 45";
            let statm = "500 11 0 0 0 0 0";
            let cost = super::r2o_process_cost_from_proc(stat, statm, 100, 4096);
            println!("R2O_PROCESS_COST={},{}", cost.0, cost.1);
            assert_eq!(cost, (1680, 44));
        }

        #[test]
        fn process_stats_line_uptime_cpu_and_rss_format() {
            assert_eq!(
                super::r2o_process_stats_line(4242, Duration::from_secs(2), 25, 44),
                "--- r2o-datapath[4242], 2 с; процессор 25 мс (1,25 %), RSS 44 КиБ ---"
            );
            assert_eq!(
                super::r2o_process_stats_line(4242, Duration::from_secs(20), 10, 44),
                "--- r2o-datapath[4242], 20 с; процессор 10 мс (0,05 %), RSS 44 КиБ ---"
            );
        }

        #[test]
        fn process_cost_reads_current_proc_rss() {
            let (_, rss_kb) = super::r2o_process_cost();
            assert!(rss_kb > 0);
        }

        const QUIC_INITIAL: &[u8] =
            include_bytes!("../../r2o-core/tests/fixtures/quic_v1_initial.bin");

        #[test]
        fn учёт_повреждения_исполнения_различает_tcp_и_udp() {
            assert!(r2o_execution_is_damaged(6, false, true, true));
            assert!(!r2o_execution_is_damaged(17, false, true, true));
            assert!(r2o_execution_is_damaged(17, true, false, false));
            assert!(!r2o_execution_is_damaged(6, false, true, false));
        }

        #[test]
        fn tcp_отказ_при_снятом_оригинале_повреждает_поток() {
            fn syn_packet() -> Vec<u8> {
                let mut packet = vec![0; 40];
                packet[0] = 0x45;
                packet[2..4].copy_from_slice(&40_u16.to_be_bytes());
                packet[8] = 64;
                packet[9] = 6;
                packet[12..16].copy_from_slice(&[192, 0, 2, 10]);
                packet[16..20].copy_from_slice(&[198, 51, 100, 20]);
                packet[20..22].copy_from_slice(&41000_u16.to_be_bytes());
                packet[22..24].copy_from_slice(&443_u16.to_be_bytes());
                packet[24..28].copy_from_slice(&700_u32.to_be_bytes());
                packet[32] = 0x50;
                packet[33] = 0x02;
                packet
            }

            let packet = syn_packet();
            let mut damaged = TcpSessions::default();
            assert_eq!(
                decide_with_session(&mut damaged, &Plan::default(), &packet),
                PacketDecision::Accept,
            );
            let key = damaged.r2o_begin_execution(&packet, 71, 0, true).unwrap();
            r2o_finish_tcp_execution(
                &mut damaged,
                Some(R2oTcpExecution { key, id: 71 }),
                false,
                false,
                true,
                true,
            );
            assert!(damaged.r2o_is_damaged_packet(&packet));

            let mut intact = TcpSessions::default();
            decide_with_session(&mut intact, &Plan::default(), &packet);
            let key = intact.r2o_begin_execution(&packet, 72, 0, false).unwrap();
            assert!(intact.r2o_send_pending(&key, 72));
            assert!(!r2o_finish_tcp_execution(
                &mut intact,
                Some(R2oTcpExecution { key, id: 72 }),
                false,
                false,
                true,
                false,
            ));
            assert!(!intact.r2o_is_damaged_packet(&packet));
            assert!(!intact.r2o_send_pending(&key, 72));
            assert!(!intact.r2o_mark_plan_done_for_execution(&key, 72));
        }

        #[test]
        fn завершение_отмечает_и_журналирует_незаконченный_tcp_план_один_раз() {
            let mut packet = vec![0; 40];
            packet[0] = 0x45;
            packet[2..4].copy_from_slice(&40_u16.to_be_bytes());
            packet[8] = 64;
            packet[9] = 6;
            packet[12..16].copy_from_slice(&[192, 0, 2, 10]);
            packet[16..20].copy_from_slice(&[198, 51, 100, 20]);
            packet[20..22].copy_from_slice(&41000_u16.to_be_bytes());
            packet[22..24].copy_from_slice(&443_u16.to_be_bytes());
            packet[24..28].copy_from_slice(&700_u32.to_be_bytes());
            packet[32] = 0x50;
            packet[33] = 0x02;

            let mut sessions = TcpSessions::default();
            decide_with_session(&mut sessions, &Plan::default(), &packet);
            // C `d2k_session_exec_failed` решает по сохранённому на потоке
            // `fl->orig_taken`; сценарий — оригинал снят DROP-вердиктом.
            let key = sessions.r2o_begin_execution(&packet, 77, 0, true).unwrap();
            let event = r2o_core::control::AppliedEvent {
                key,
                plan_id: [0xa5; 16],
                trial_id: [0x5a; 16],
                execution_id: 77,
                binding: r2o_core::control::BindingContext {
                    generation: 9,
                    kind: 1,
                    family: 4,
                    shape: 2,
                    temporary: true,
                    epoch: [0x3c; 16],
                },
            };
            let pending = PendingApplied {
                event: Some(event),
                tcp_execution: Some(R2oTcpExecution { key, id: 77 }),
                sequence: None,
                voice_request: None,
                r2o_udp_packet: None,
                r2o_tcp_packet: Some(packet),
                r2o_sends_done: false,
                payload_on_wire: false,
                original_spent: true,
                original_taken: true,
            };
            let mut journal = R2oFlowJournal::with_capacity(4).unwrap();

            assert!(r2o_fail_pending_applied(
                &mut sessions,
                &mut journal,
                123,
                &pending,
                r2o_datapath::flow_journal::R2O_JOURNAL_REFUSE_QUEUE,
            ));
            assert_eq!(journal.count(), 2);
            assert_eq!(
                journal.get(0).unwrap().kind,
                r2o_datapath::flow_journal::R2oFlowJournalKind::PlanUnsent,
            );
            assert_eq!(
                journal.get(1).unwrap().kind,
                r2o_datapath::flow_journal::R2oFlowJournalKind::PlanDamaged,
            );
            assert!(!r2o_fail_pending_applied(
                &mut sessions,
                &mut journal,
                124,
                &pending,
                r2o_datapath::flow_journal::R2O_JOURNAL_REFUSE_QUEUE,
            ));
            assert_eq!(journal.count(), 2);
        }

        #[test]
        fn udp_resend_refused_line_matches_c_limit_and_address() {
            let packet = udp_packet([192, 0, 2, 1], [198, 51, 100, 2], 50_000, 443);
            let error = io::Error::from_raw_os_error(libc::EACCES);
            let line = super::r2o_udp_resend_refused_line(&packet, &error, 1).unwrap();
            assert!(line.contains("192.0.2.1:50000 -> 198.51.100.2:443 (IPv4, 28 байт)"));
            assert!(line.contains("Permission denied"));
            assert!(!line.contains("дальше только счётчик"));
            assert!(
                super::r2o_udp_resend_refused_line(&packet, &error, 16)
                    .unwrap()
                    .contains("дальше только счётчик")
            );
            assert!(super::r2o_udp_resend_refused_line(&packet, &error, 17).is_none());
            assert!(
                super::r2o_udp_resend_refused_line(&[0; 5], &error, 1)
                    .unwrap()
                    .contains("?:0")
            );
        }

        #[test]
        fn udp_marked_line_matches_c_text_and_limit() {
            let tagged = super::r2o_udp_marked_line(1, 0x2e, 40_000, 443).unwrap();
            assert!(tagged.contains("поток UDP 40000 -> 443"));
            assert!(tagged.contains("меткой клиента 0x2e"));
            assert!(!tagged.contains("дальше"));
            let sixteenth = super::r2o_udp_marked_line(16, 0x2e, 1, 2).unwrap();
            assert!(sixteenth.contains("дальше только счётчик"));
            assert!(super::r2o_udp_marked_line(17, 0x2e, 1, 2).is_none());
            let other =
                super::r2o_udp_marked_line(1, r2o_datapath::r2o_route::R2O_ROUTE_OTHER_DEV, 1, 2)
                    .unwrap();
            assert!(other.contains("другой интерфейс"));
        }

        #[test]
        fn now_ns_uses_clock_monotonic_like_c() {
            let before = super::r2o_now_ns();
            assert!(before > 0, "CLOCK_MONOTONIC не вернул время");
            let mut direct = libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            assert_eq!(
                unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut direct) },
                0
            );
            let direct_ns = u64::try_from(direct.tv_sec).unwrap() * 1_000_000_000
                + u64::try_from(direct.tv_nsec).unwrap();
            assert!(
                direct_ns.abs_diff(before) < 1_000_000_000,
                "now_ns не совпал с CLOCK_MONOTONIC: {before} vs {direct_ns}"
            );
            assert!(super::r2o_now_ns() >= before);
        }

        #[test]
        fn log_send_fail_limits_busy_lines_like_c() {
            let busy = io::Error::from_raw_os_error(libc::ENOBUFS);
            let mut lines = 0_u32;
            for _ in 0..15 {
                let line = super::r2o_send_fail_line("raw: ", &busy, &mut lines).unwrap();
                assert!(!line.contains("дальше"));
            }
            let line = super::r2o_send_fail_line("raw: ", &busy, &mut lines).unwrap();
            assert!(line.contains("дальше только счётчик «сокет полон»"));
            assert_eq!(lines, 16);
            assert!(super::r2o_send_fail_line("raw: ", &busy, &mut lines).is_none());
            assert_eq!(lines, 17);

            let eagain = io::Error::from_raw_os_error(libc::EAGAIN);
            assert!(super::r2o_send_fail_line("raw: ", &eagain, &mut 0).is_some());

            // Не-busy ошибка не ограничена счётчиком.
            let other = io::Error::from_raw_os_error(libc::EACCES);
            let mut other_lines = 0_u32;
            for _ in 0..20 {
                assert!(super::r2o_send_fail_line("raw: ", &other, &mut other_lines).is_some());
            }
            assert_eq!(other_lines, 0);
        }

        #[test]
        fn метка_зонда_требует_ненулевого_точного_совпадения() {
            assert!(!r2o_is_controller_probe(None, 0x2e));
            assert!(!r2o_is_controller_probe(Some(0x2e), 0));
            assert!(r2o_is_controller_probe(Some(0x2e), 0x2e));
            assert!(!r2o_is_controller_probe(Some(0x2f), 0x2e));
        }

        #[test]
        fn проверяет_все_посылки_по_маршрутному_mtu_до_первой_отправки() {
            let packets = [
                WirePacket {
                    packet: vec![1; 100],
                    kind: EmitKind::Fake,
                    delay_us: 0,
                },
                WirePacket {
                    packet: vec![2; 1501],
                    kind: EmitKind::Payload,
                    delay_us: 0,
                },
            ];
            let mut checked = 0;
            assert_eq!(
                r2o_first_oversized_emit(&packets, |_| {
                    checked += 1;
                    1500
                }),
                Some((1501, 1500))
            );
            assert_eq!(checked, 2);
        }

        #[test]
        fn udp_hold_ready_требует_имя_или_полный_снимок() {
            let key = [0; r2o_core::control::KEY_LEN];
            let empty = r2o_datapath::capture::QuicHello {
                key,
                host: Vec::new(),
                snapshot: None,
                r2o_first_hello: false,
            };
            assert!(!r2o_udp_hold_ready(Some(&empty)));
            assert!(!r2o_udp_hold_ready(None));
            let address_only = r2o_datapath::capture::QuicHello {
                snapshot: r2o_core::quic_snapshot::r2o_quic_snapshot_pack(&[include_bytes!(
                    "../../r2o-core/tests/fixtures/quic_v1_initial_no_sni.bin"
                )]),
                ..empty
            };
            assert!(r2o_udp_hold_ready(Some(&address_only)));
            let named = r2o_datapath::capture::QuicHello {
                key,
                host: b"example.test".to_vec(),
                snapshot: None,
                r2o_first_hello: true,
            };
            assert!(r2o_udp_hold_ready(Some(&named)));
        }

        #[test]
        fn quicdeny_пропускает_проверочный_initial_контроллера() {
            let mut packet = udp_packet([192, 0, 2, 10], [198, 51, 100, 20], 50_501, 443);
            packet.extend_from_slice(QUIC_INITIAL);
            let ip_length = packet.len() as u16;
            packet[2..4].copy_from_slice(&ip_length.to_be_bytes());
            packet[24..26].copy_from_slice(&(8_u16 + QUIC_INITIAL.len() as u16).to_be_bytes());
            let plan = Plan {
                transport: 17,
                proto: 2,
                qdeny: 1,
                ..Plan::default()
            };
            assert!(r2o_core::quic::is_authenticated_initial(QUIC_INITIAL));

            let mut sessions = TcpSessions::default();
            let mut control = None;
            let mut journal = R2oFlowJournal::with_capacity(4).unwrap();
            let origin = std::time::Instant::now();
            assert_eq!(
                decide_with_tcp_session_mode(
                    &mut sessions,
                    &plan,
                    &packet,
                    &mut control,
                    &mut journal,
                    &origin,
                    true,
                    0,
                ),
                PacketDecision::Accept
            );
            assert!(sessions.is_empty());
            assert_eq!(journal.count(), 0);
        }

        #[test]
        fn чистым_событием_считается_только_tcp_serverhello_без_плана() {
            let mut key = [0; KEY_LEN];
            key[0] = 4;
            key[1..5].copy_from_slice(&[192, 0, 2, 10]);
            key[17..21].copy_from_slice(&[198, 51, 100, 80]);
            key[33..35].copy_from_slice(&45_000_u16.to_be_bytes());
            key[35..37].copy_from_slice(&443_u16.to_be_bytes());
            key[37] = 6;
            let exchange = R2oTcpExchangeEvent {
                key,
                code: 22,
                num: 40,
                tos: 1,
                server_hello: true,
                planned: R2oTcpExchangeEvent::PLANNED_NO,
            };

            assert_eq!(
                r2o_clean_handshake_event(&exchange),
                Some(R2oTcpCleanHandshakeEvent { key })
            );
            let mut planned = exchange;
            planned.planned = R2oTcpExchangeEvent::PLANNED_YES;
            assert_eq!(r2o_clean_handshake_event(&planned), None);
            let mut incomplete = exchange;
            incomplete.server_hello = false;
            assert_eq!(r2o_clean_handshake_event(&incomplete), None);
        }

        #[test]
        fn ранний_rst_сохраняет_направление_и_факт_исполнения_плана() {
            let mut key = [0; KEY_LEN];
            key[0] = 4;
            key[1..5].copy_from_slice(&[192, 0, 2, 10]);
            key[17..21].copy_from_slice(&[198, 51, 100, 80]);
            key[33..35].copy_from_slice(&45_000_u16.to_be_bytes());
            key[35..37].copy_from_slice(&443_u16.to_be_bytes());
            key[37] = 6;
            let event = R2oTcpRstEvent {
                key,
                ttl: 124,
                reference_ttl: 64,
                traffic_class: 0,
                ip_id: 0,
                server_hello: false,
                planned: R2oTcpExchangeEvent::PLANNED_NO,
                client_shape: 0,
                client_is_low: true,
            };

            assert_eq!(
                r2o_tcp_early_rst_event(&event),
                Some(R2oTcpEarlyRstEvent {
                    key,
                    client_is_low: true,
                    planned: false,
                    ttl: 124,
                    reference_ttl: 64,
                    traffic_class: 0,
                    ip_id: 0,
                })
            );
            let mut unknown = event;
            unknown.planned = 0;
            assert_eq!(r2o_tcp_early_rst_event(&unknown), None);
        }

        #[test]
        fn защитно_снятый_rst_передаёт_сигнал_для_планировщика() {
            let mut key = [0; KEY_LEN];
            key[0] = 4;
            key[1..5].copy_from_slice(&[192, 0, 2, 10]);
            key[17..21].copy_from_slice(&[198, 51, 100, 80]);
            key[33..35].copy_from_slice(&45_000_u16.to_be_bytes());
            key[35..37].copy_from_slice(&443_u16.to_be_bytes());
            key[37] = 6;
            let packet_event = R2oTcpRstCutEvent {
                key,
                ttl: 127,
                reference_ttl: 64,
                traffic_class: 0x2e,
                ip_id: 1234,
                server_hello: false,
                planned: 2,
                client_shape: 1,
                client_is_low: true,
            };

            let signal = r2o_tcp_rst_cut_signal_event(&packet_event);
            let frame = r2o_core::control::Frame {
                kind: r2o_core::control::EVENT_R2O_TCP_RST_CUT,
                body: signal.event_body().unwrap(),
            };
            assert_eq!(
                r2o_core::control::decode_r2o_tcp_rst_cut_signal(&frame),
                Ok(R2oTcpRstCutSignalEvent {
                    key,
                    client_is_low: true,
                    ttl: 127,
                    reference_ttl: 64,
                    traffic_class: 0x2e,
                    ip_id: 1234,
                })
            );
        }
        use std::os::unix::net::UnixStream;
        use std::time::{Duration, Instant};

        #[test]
        fn управляющая_команда_обновляет_бюджеты_tcp_и_отвергает_ошибку() {
            let mut plans = r2o_datapath::control::NamePlans::default();
            let mut sessions = TcpSessions::default();
            let valid = r2o_core::control::Frame {
                kind: r2o_core::control::COMMAND_SET_TCP_STALL_BUDGETS,
                body: vec![2, 0, 15, 0, 35],
            };
            let ack = handle_control_command(&mut plans, &mut sessions, &valid);
            assert!(ack.ok);
            assert_eq!(ack.command, valid.kind);

            let invalid = r2o_core::control::Frame {
                kind: r2o_core::control::COMMAND_SET_TCP_STALL_BUDGETS,
                body: vec![1, 0, 0],
            };
            let ack = handle_control_command(&mut plans, &mut sessions, &invalid);
            assert!(!ack.ok);
            assert_eq!(ack.reason, r2o_core::control::ACK_BAD_ARGS);
        }

        #[test]
        fn заполненная_udp_таблица_останавливает_обработку_нового_потока() {
            let mut sessions = R2oUdpSessions::new().unwrap();
            let now = Instant::now();
            for index in 0..1536_u16 {
                let packet = udp_packet(
                    [10, (index >> 8) as u8, index as u8, 1],
                    [203, 0, 113, 8],
                    53000,
                    7000,
                );
                assert!(udp_packet_admitted(&mut sessions, &packet, now));
            }

            let refused = udp_packet([10, 7, 0, 1], [203, 0, 113, 8], 53000, 7000);
            assert!(!udp_packet_admitted(
                &mut sessions,
                &refused,
                now + Duration::from_secs(1)
            ));
            assert_eq!(sessions.stats().flows, 1536);
            assert_eq!(sessions.stats().refusals, 1);
        }

        #[test]
        fn observe_режим_сохраняет_udp_поток_для_наблюдения() {
            let mut sessions = R2oUdpSessions::new().unwrap();
            let now = Instant::now();
            let packet = udp_packet([10, 7, 0, 1], [203, 0, 113, 8], 53000, 7000);

            assert!(r2o_udp_packet_admitted_for_mode(
                RuntimeMode::Observe,
                &mut sessions,
                &packet,
                now,
                Some(R2O_NF_INET_LOCAL_OUT),
                false,
            ));
            assert_eq!(sessions.stats().flows, 1);
            assert_eq!(sessions.stats().refusals, 0);
        }

        #[test]
        fn observe_режим_не_отказывает_при_полной_udp_таблице() {
            let mut sessions = R2oUdpSessions::new().unwrap();
            let now = Instant::now();
            for index in 0..1536_u16 {
                let packet = udp_packet(
                    [10, (index >> 8) as u8, index as u8, 1],
                    [203, 0, 113, 8],
                    53000,
                    7000,
                );
                assert!(r2o_udp_packet_admitted_at_hook(
                    &mut sessions,
                    &packet,
                    now,
                    Some(R2O_NF_INET_LOCAL_OUT),
                    false,
                ));
            }

            let packet = udp_packet([10, 7, 0, 1], [203, 0, 113, 8], 53000, 7000);
            assert!(r2o_udp_packet_admitted_for_mode(
                RuntimeMode::Observe,
                &mut sessions,
                &packet,
                now + Duration::from_secs(1),
                Some(R2O_NF_INET_LOCAL_OUT),
                false,
            ));
            assert!(!r2o_udp_packet_admitted_for_mode(
                RuntimeMode::Apply,
                &mut sessions,
                &packet,
                now + Duration::from_secs(1),
                Some(R2O_NF_INET_LOCAL_OUT),
                false,
            ));
            assert_eq!(sessions.stats().flows, 1536);
            assert_eq!(sessions.stats().refusals, 2);
        }

        #[test]
        fn r2o_udp_hold_считает_повторную_обработку_головы_в_окне() {
            let now = Instant::now();
            let mut sessions = R2oUdpSessions::new().unwrap();
            let packet = udp_packet([192, 0, 2, 1], [198, 51, 100, 2], 40_000, 443);
            let hook = Some(R2O_NF_INET_LOCAL_OUT);

            for index in 0..7 {
                assert!(r2o_udp_packet_admitted_at_hook(
                    &mut sessions,
                    &packet,
                    now + Duration::from_millis(index),
                    hook,
                    false,
                ));
            }
            assert!(r2o_udp_packet_admitted_at_hook(
                &mut sessions,
                &packet,
                now + Duration::from_millis(7),
                hook,
                false,
            ));
            assert!(sessions.r2o_begin_hold(&packet));

            assert!(r2o_udp_packet_admitted_at_hook(
                &mut sessions,
                &packet,
                now + Duration::from_millis(8),
                hook,
                false,
            ));
            assert!(r2o_udp_packet_admitted_at_hook(
                &mut sessions,
                &packet,
                now + Duration::from_millis(9),
                hook,
                false,
            ));
            assert!(!sessions.r2o_begin_hold(&packet));
        }

        #[test]
        fn обычный_принятый_первый_udp_пакет_открывает_окно_только_для_клиента() {
            let now = Instant::now();
            let hook = Some(R2O_NF_INET_LOCAL_OUT);
            let packet = udp_packet([192, 0, 2, 1], [198, 51, 100, 2], 40_000, 3478);
            let mut sessions = R2oUdpSessions::new().unwrap();
            let mut follow = R2oUdpFollowTable::new();
            let route_gate = R2oRouteGate::default();

            assert!(r2o_udp_packet_admitted_at_hook(
                &mut sessions,
                &packet,
                now,
                hook,
                false,
            ));
            assert!(r2o_udp_mark_plain_pass(
                &sessions,
                &mut follow,
                &route_gate,
                0,
                0,
                &packet,
                None,
                now,
                1,
                true,
            ));
            assert!(follow.r2o_match(&packet, now, 1).is_some());

            assert!(r2o_udp_packet_admitted_at_hook(
                &mut sessions,
                &packet,
                now + std::time::Duration::from_millis(1),
                hook,
                false,
            ));
            assert!(!r2o_udp_mark_plain_pass(
                &sessions,
                &mut follow,
                &route_gate,
                0,
                0,
                &packet,
                None,
                now + std::time::Duration::from_millis(1),
                2,
                true,
            ));
            assert!(
                follow
                    .r2o_match(&packet, now + std::time::Duration::from_millis(6), 2)
                    .is_none()
            );

            let reply = udp_packet([198, 51, 100, 2], [192, 0, 2, 1], 3478, 40_000);
            assert!(r2o_udp_packet_admitted_at_hook(
                &mut sessions,
                &reply,
                now + std::time::Duration::from_millis(7),
                Some(r2o_datapath::netlink::R2O_NF_INET_LOCAL_IN),
                false,
            ));
            assert!(!r2o_udp_mark_plain_pass(
                &sessions,
                &mut follow,
                &route_gate,
                0,
                0,
                &reply,
                None,
                now + std::time::Duration::from_millis(7),
                3,
                true,
            ));
        }

        #[test]
        fn udp_path_passed_planned_regression() {
            use std::fmt::Write as _;

            let now = Instant::now();
            let hook = Some(r2o_datapath::netlink::R2O_NF_INET_POST_ROUTING);
            let mut output = String::new();
            let client = [192, 0, 2, 1];
            let server = [198, 51, 100, 2];
            let multicast = [239, 1, 1, 1];

            let first = udp_packet(client, server, 40_000, 443);
            let mut sessions = R2oUdpSessions::new().unwrap();
            let mut follow = R2oUdpFollowTable::new();
            let route_gate = R2oRouteGate::default();
            assert!(r2o_udp_packet_admitted_at_hook(
                &mut sessions,
                &first,
                now,
                hook,
                false,
            ));
            writeln!(
                output,
                "first_passed rc={}",
                u8::from(r2o_udp_mark_plain_pass(
                    &sessions,
                    &mut follow,
                    &route_gate,
                    0,
                    0,
                    &first,
                    hook,
                    now,
                    1001,
                    true,
                ))
            )
            .unwrap();
            assert!(r2o_udp_packet_admitted_at_hook(
                &mut sessions,
                &first,
                now + Duration::from_millis(1),
                hook,
                false,
            ));
            writeln!(
                output,
                "second_passed rc={}",
                u8::from(r2o_udp_mark_plain_pass(
                    &sessions,
                    &mut follow,
                    &route_gate,
                    0,
                    0,
                    &first,
                    hook,
                    now + Duration::from_millis(1),
                    1002,
                    true,
                ))
            )
            .unwrap();

            let mut sessions = R2oUdpSessions::new().unwrap();
            let mut follow = R2oUdpFollowTable::new();
            assert!(r2o_udp_packet_admitted_at_hook(
                &mut sessions,
                &first,
                now,
                hook,
                false,
            ));
            writeln!(
                output,
                "marked_passed rc={}",
                u8::from(r2o_udp_mark_plain_pass(
                    &sessions,
                    &mut follow,
                    &route_gate,
                    0,
                    0x3f,
                    &first,
                    hook,
                    now,
                    1001,
                    true,
                ))
            )
            .unwrap();

            let mut sessions = R2oUdpSessions::new().unwrap();
            let mut follow = R2oUdpFollowTable::new();
            let mut tcp = first.clone();
            tcp[9] = 6;
            assert!(r2o_udp_packet_admitted_at_hook(
                &mut sessions,
                &tcp,
                now,
                hook,
                false,
            ));
            writeln!(
                output,
                "tcp_passed rc={}",
                u8::from(r2o_udp_mark_plain_pass(
                    &sessions,
                    &mut follow,
                    &route_gate,
                    0,
                    0,
                    &tcp,
                    hook,
                    now,
                    1001,
                    true,
                ))
            )
            .unwrap();

            let mut sessions = R2oUdpSessions::new().unwrap();
            let mut follow = R2oUdpFollowTable::new();
            let mut fragment = first.clone();
            fragment[6..8].copy_from_slice(&0x2000_u16.to_be_bytes());
            assert!(r2o_udp_packet_admitted_at_hook(
                &mut sessions,
                &fragment,
                now,
                hook,
                false,
            ));
            writeln!(
                output,
                "fragment_passed rc={}",
                u8::from(r2o_udp_mark_plain_pass(
                    &sessions,
                    &mut follow,
                    &route_gate,
                    0,
                    0,
                    &fragment,
                    hook,
                    now,
                    1001,
                    true,
                ))
            )
            .unwrap();

            let mut sessions = R2oUdpSessions::new().unwrap();
            let mut follow = R2oUdpFollowTable::new();
            let mut ipv6 = vec![0_u8; 40 + 8 + 4];
            ipv6[0] = 0x60;
            ipv6[4..6].copy_from_slice(&((8 + 4) as u16).to_be_bytes());
            ipv6[6] = 17;
            ipv6[7] = 64;
            ipv6[8] = 0x20;
            ipv6[9] = 0x01;
            ipv6[23] = 1;
            ipv6[24] = 0x20;
            ipv6[25] = 0x01;
            ipv6[39] = 2;
            ipv6[40..42].copy_from_slice(&40_000_u16.to_be_bytes());
            ipv6[42..44].copy_from_slice(&443_u16.to_be_bytes());
            ipv6[44..46].copy_from_slice(&((8 + 4) as u16).to_be_bytes());
            assert!(r2o_udp_packet_admitted_at_hook(
                &mut sessions,
                &ipv6,
                now,
                hook,
                false,
            ));
            writeln!(
                output,
                "ipv6_passed rc={}",
                u8::from(r2o_udp_mark_plain_pass(
                    &sessions,
                    &mut follow,
                    &route_gate,
                    0,
                    0,
                    &ipv6,
                    hook,
                    now,
                    1001,
                    true,
                ))
            )
            .unwrap();

            let mut sessions = R2oUdpSessions::new().unwrap();
            let mut follow = R2oUdpFollowTable::new();
            let multicast_packet = udp_packet(client, multicast, 40_000, 443);
            assert!(r2o_udp_packet_admitted_at_hook(
                &mut sessions,
                &multicast_packet,
                now,
                hook,
                false,
            ));
            writeln!(
                output,
                "multicast_passed rc={}",
                u8::from(r2o_udp_mark_plain_pass(
                    &sessions,
                    &mut follow,
                    &route_gate,
                    0,
                    0,
                    &multicast_packet,
                    hook,
                    now,
                    1001,
                    true,
                ))
            )
            .unwrap();

            let mut sessions = R2oUdpSessions::new().unwrap();
            let mut follow = R2oUdpFollowTable::new();
            assert!(r2o_udp_packet_admitted_at_hook(
                &mut sessions,
                &first,
                now,
                hook,
                false,
            ));
            writeln!(
                output,
                "first_planned rc={}",
                u8::from(r2o_udp_mark_planned(
                    &mut follow,
                    &route_gate,
                    0,
                    0,
                    &first,
                    now,
                    Some(now + Duration::from_millis(30)),
                    1001,
                    true,
                ))
            )
            .unwrap();

            let mut follow = R2oUdpFollowTable::new();
            writeln!(
                output,
                "bad_mark_planned rc={}",
                u8::from(r2o_udp_mark_planned(
                    &mut follow,
                    &route_gate,
                    0,
                    0x3f,
                    &first,
                    now,
                    Some(now + Duration::from_millis(30)),
                    1001,
                    true,
                ))
            )
            .unwrap();

            let sessions = R2oUdpSessions::new().unwrap();
            let mut follow = R2oUdpFollowTable::new();
            writeln!(
                output,
                "short_passed rc={}",
                u8::from(r2o_udp_mark_plain_pass(
                    &sessions,
                    &mut follow,
                    &route_gate,
                    0,
                    0,
                    &first[..19],
                    hook,
                    now,
                    1001,
                    true,
                ))
            )
            .unwrap();

            {
                let hold_now = Instant::now();
                let mut hold = r2o_datapath::r2o_udp_hold::R2oUdpHoldTable::new();
                for id in 1..=3_u32 {
                    assert_eq!(
                        hold.r2o_feed(
                            id,
                            0,
                            &first,
                            hold_now + Duration::from_millis(u64::from(id)),
                        ),
                        r2o_datapath::r2o_udp_hold::R2oUdpHoldFeed::Held
                    );
                }
                let batch = hold.r2o_take(&first).unwrap();
                let mut release_follow = R2oUdpFollowTable::new();
                let mut verdicts = Vec::new();
                let mut raw = 0_u32;
                let stats = r2o_datapath::r2o_udp_hold::r2o_release_batch_with(
                    &batch,
                    1,
                    false,
                    true,
                    |_| true,
                    |_| {
                        raw += 1;
                        Ok::<_, io::Error>(())
                    },
                    |_, _| {},
                    |id, verdict| {
                        verdicts.push((id, verdict));
                        Ok::<_, io::Error>(())
                    },
                );
                release_follow.r2o_mark(&first, hold_now + Duration::from_millis(10), None, 7);
                writeln!(output, "release taken=1 count={}", batch.packets.len()).unwrap();
                for (id, verdict) in verdicts {
                    writeln!(output, "release verdict id={id} v={verdict}").unwrap();
                }
                writeln!(output, "release raw={raw}").unwrap();
                writeln!(
                    output,
                    "release follow={} live={}",
                    u8::from(
                        release_follow
                            .r2o_match(&first, hold_now + Duration::from_millis(10), 7)
                            .is_some()
                    ),
                    release_follow.r2o_stats().live
                )
                .unwrap();
                assert_eq!(stats.resent, 2);
            }

            if let Ok(path) = std::env::var("R2O_UDP_PATH_DIFF_OUTPUT") {
                std::fs::write(path, &output).unwrap();
            }
            assert!(output.contains("first_passed rc=1\n"));
            assert!(output.contains("second_passed rc=0\n"));
            assert!(output.contains("marked_passed rc=0\n"));
            assert!(output.contains("first_planned rc=1\n"));
        }

        #[test]
        fn udp_prepost_codes_regression() {
            use std::fmt::Write as _;

            fn initial_packet(id: u16, source_port: u16, salt: u8) -> Vec<u8> {
                let mut packet = vec![0_u8; 28 + 1200];
                packet[0] = 0x45;
                let total = packet.len() as u16;
                packet[2..4].copy_from_slice(&total.to_be_bytes());
                packet[4..6].copy_from_slice(&id.to_be_bytes());
                packet[8] = 64;
                packet[9] = 17;
                packet[12..16].copy_from_slice(&[192, 168, 1, 67]);
                packet[16..20].copy_from_slice(&[57, 144, 248, 192]);
                packet[20..22].copy_from_slice(&source_port.to_be_bytes());
                packet[22..24].copy_from_slice(&443_u16.to_be_bytes());
                packet[24..26].copy_from_slice(&(8_u16 + 1200).to_be_bytes());
                let payload = &mut packet[28..];
                payload.fill(salt);
                payload[0] = 0xC3;
                payload[1] = 0;
                payload[2] = 0;
                payload[3] = 0;
                payload[4] = 1;
                payload[5] = 8;
                payload[6..14].fill(0x11);
                payload[14] = 0;
                payload[15] = 0;
                payload[16] = 0x40 | ((1200 - 18) >> 8) as u8;
                payload[17] = (1200 - 18) as u8;
                packet
            }

            fn release_batch(
                batch: &r2o_datapath::r2o_udp_hold::R2oUdpHoldBatch,
                verdict: &mut Option<u32>,
            ) {
                let _ = r2o_datapath::r2o_udp_hold::r2o_release_batch_with(
                    batch,
                    NF_ACCEPT,
                    false,
                    true,
                    |_| true,
                    |_| Ok::<_, io::Error>(()),
                    |_, _| {},
                    |_, value| {
                        *verdict = Some(value);
                        Ok::<_, io::Error>(())
                    },
                );
            }

            let now = Instant::now();
            let hook = Some(r2o_datapath::netlink::R2O_NF_INET_POST_ROUTING);
            let mut output = String::new();

            {
                let mut sessions = R2oUdpSessions::new().unwrap();
                let mut hold = r2o_datapath::r2o_udp_hold::R2oUdpHoldTable::new();
                let packet = initial_packet(1, 50100, 1);
                assert!(r2o_udp_packet_admitted_at_hook(
                    &mut sessions,
                    &packet,
                    now,
                    hook,
                    false,
                ));
                assert!(r2o_datapath::r2o_udp_hold::r2o_udp_hold_candidate(
                    &packet, hook
                ));
                assert!(sessions.r2o_begin_hold(&packet));
                assert_eq!(
                    hold.r2o_feed(1, 0, &packet, now),
                    r2o_datapath::r2o_udp_hold::R2oUdpHoldFeed::Held
                );
                let mut verdict = None;
                let batches = hold.r2o_flush(now + Duration::from_millis(100));
                assert_eq!(batches.len(), 1);
                release_batch(&batches[0], &mut verdict);
                writeln!(
                    output,
                    "A pre=1 wait=1 post=1 released={} verdict={}",
                    batches.len(),
                    verdict.unwrap()
                )
                .unwrap();
            }

            {
                let plain = udp_packet([192, 0, 2, 1], [198, 51, 100, 2], 50101, 443);
                let pre = u8::from(r2o_datapath::r2o_udp_hold::r2o_udp_hold_candidate(
                    &plain, hook,
                ));
                writeln!(output, "B pre={pre} post=0").unwrap();
            }

            {
                let mut sessions = R2oUdpSessions::new().unwrap();
                let mut hold = r2o_datapath::r2o_udp_hold::R2oUdpHoldTable::new();
                let packet = initial_packet(3, 50102, 1);
                assert!(r2o_udp_packet_admitted_at_hook(
                    &mut sessions,
                    &packet,
                    now,
                    hook,
                    false,
                ));
                assert!(sessions.r2o_begin_hold(&packet));
                assert_eq!(
                    hold.r2o_feed(3, 0, &packet, now),
                    r2o_datapath::r2o_udp_hold::R2oUdpHoldFeed::Held
                );
                let batch = hold.r2o_take(&packet).expect("slot is held");
                let mut verdict = None;
                release_batch(&batch, &mut verdict);
                writeln!(output, "C pre=1 post=3 verdict={}", verdict.unwrap()).unwrap();
            }

            {
                let mut sessions = R2oUdpSessions::new().unwrap();
                let mut hold = r2o_datapath::r2o_udp_hold::R2oUdpHoldTable::new();
                let packet = initial_packet(4, 50103, 1);
                assert!(r2o_udp_packet_admitted_at_hook(
                    &mut sessions,
                    &packet,
                    now,
                    hook,
                    false,
                ));
                assert!(sessions.r2o_begin_hold(&packet));
                assert_eq!(
                    hold.r2o_feed(4, 0, &packet, now),
                    r2o_datapath::r2o_udp_hold::R2oUdpHoldFeed::Held
                );
                assert!(hold.r2o_take(&packet).is_some());
                assert!(hold.r2o_take(&packet).is_none());
                writeln!(output, "D pre=1 post=4").unwrap();
            }

            {
                let mut sessions = R2oUdpSessions::new().unwrap();
                let mut hold = r2o_datapath::r2o_udp_hold::R2oUdpHoldTable::new();
                let packet = initial_packet(5, 50104, 1);
                assert!(r2o_udp_packet_admitted_at_hook(
                    &mut sessions,
                    &packet,
                    now,
                    hook,
                    false,
                ));
                assert!(sessions.r2o_begin_hold(&packet));
                assert_eq!(
                    hold.r2o_feed(5, 0, &packet, now),
                    r2o_datapath::r2o_udp_hold::R2oUdpHoldFeed::Held
                );
                let batch = hold.r2o_take(&packet).expect("slot is held");
                writeln!(output, "E pre=1 post=2 count={}", batch.packets.len()).unwrap();
            }

            {
                let mut sessions = R2oUdpSessions::new().unwrap();
                let packet = initial_packet(6, 50105, 1);
                assert!(r2o_udp_packet_admitted_at_hook(
                    &mut sessions,
                    &packet,
                    now,
                    hook,
                    false,
                ));
                assert!(!sessions.r2o_begin_hold_at_mark(&packet, 0x2e));
                writeln!(output, "F pre=0").unwrap();
            }

            if let Ok(path) = std::env::var("R2O_UDP_PREPOST_DIFF_OUTPUT") {
                std::fs::write(path, &output).unwrap();
            }
            assert!(output.contains("A pre=1 wait=1 post=1 released=1 verdict=1\n"));
            assert!(output.contains("D pre=1 post=4\n"));
            assert!(output.contains("E pre=1 post=2 count=1\n"));
            assert!(output.contains("F pre=0\n"));
        }

        #[test]
        fn плановый_udp_drop_открывает_окно_для_позднего_хвоста() {
            let now = Instant::now();
            let due = now + Duration::from_millis(30);
            let head = udp_packet([192, 0, 2, 1], [198, 51, 100, 2], 51_300, 50_004);
            let tail = head.clone();
            let mut follow = R2oUdpFollowTable::new();

            assert!(r2o_udp_mark_planned(
                &mut follow,
                &R2oRouteGate::default(),
                0,
                0,
                &head,
                now,
                Some(due),
                7,
                true,
            ));
            assert_eq!(
                follow
                    .r2o_match(&tail, now + Duration::from_millis(1), 7)
                    .unwrap()
                    .at,
                Some(due)
            );
            assert!(
                follow
                    .r2o_match(&tail, due + Duration::from_millis(5), 8)
                    .is_none()
            );
        }

        #[test]
        fn отложенный_udp_план_сначала_отправляет_raw_хвост_и_затем_drop() {
            let head = udp_packet([192, 0, 2, 1], [198, 51, 100, 2], 51_300, 50_004);
            let tail = udp_packet([192, 0, 2, 1], [198, 51, 100, 2], 51_300, 50_004);
            let packets = [
                R2oUdpHeldPacket {
                    id: 71,
                    mark: 0,
                    packet: head,
                },
                R2oUdpHeldPacket {
                    id: 72,
                    mark: 0,
                    packet: tail,
                },
            ];
            let events = std::cell::RefCell::new(Vec::new());
            events.borrow_mut().push("вердикт:71:0".to_string());

            r2o_release_delayed_udp_batch_with(
                &packets,
                OriginalFate::Drop,
                false,
                true,
                true,
                true,
                |_| true,
                |packet| {
                    events.borrow_mut().push(format!("raw:{}", packet.id));
                    Ok::<_, io::Error>(())
                },
                |id, verdict| {
                    events.borrow_mut().push(format!("вердикт:{id}:{verdict}"));
                    Ok(())
                },
            );

            assert_eq!(*events.borrow(), ["вердикт:71:0", "raw:72", "вердикт:72:0"]);
        }

        #[test]
        fn r2o_udp_план_исполняется_один_раз_на_поток_и_снова_после_истечения() {
            let now = Instant::now();
            let mut sessions = R2oUdpSessions::new().unwrap();
            let mut quic_sessions = R2oQuicSessions::default();
            let request = udp_packet([192, 0, 2, 1], [198, 51, 100, 2], 40_000, 443);
            assert!(udp_packet_admitted(&mut sessions, &request, now));

            let mut executions = 0;
            let plan = Plan::default();
            let first =
                r2o_udp_decide_once(&mut sessions, &mut quic_sessions, &plan, &request, || {
                    executions += 1;
                    PacketDecision::Drop
                });
            assert_eq!(first, PacketDecision::Drop);

            let reply = udp_packet([198, 51, 100, 2], [192, 0, 2, 1], 443, 40_000);
            assert!(udp_packet_admitted(
                &mut sessions,
                &reply,
                now + Duration::from_millis(1)
            ));
            let repeated =
                r2o_udp_decide_once(&mut sessions, &mut quic_sessions, &plan, &reply, || {
                    executions += 1;
                    PacketDecision::Drop
                });
            assert_eq!(
                repeated,
                PacketDecision::SkippedUdp {
                    note: "датаграмма едет от сервера — не клиентский Initial"
                }
            );
            assert_eq!(executions, 1);

            sessions.expire(now + Duration::from_secs(120) + Duration::from_millis(1));
            assert!(udp_packet_admitted(
                &mut sessions,
                &request,
                now + Duration::from_secs(120) + Duration::from_millis(1)
            ));
            let next_flow =
                r2o_udp_decide_once(&mut sessions, &mut quic_sessions, &plan, &request, || {
                    executions += 1;
                    PacketDecision::Drop
                });
            assert_eq!(next_flow, PacketDecision::Drop);
            assert_eq!(executions, 2);

            sessions.expire(now + Duration::from_secs(240) + Duration::from_millis(1));
            assert!(udp_packet_admitted(
                &mut sessions,
                &request,
                now + Duration::from_secs(240) + Duration::from_millis(1)
            ));
            let qdeny = Plan {
                qdeny: 1,
                ..Plan::default()
            };
            // C: первый `quicdeny` ставит `fl->quic_deny`, следующие
            // клиентские датаграммы снимаются ДО выбора/исполнения плана.
            // Поэтому замыкание исполняется только на первом пакете.
            for expected_executions in [3, 3] {
                assert_eq!(
                    r2o_udp_decide_once(
                        &mut sessions,
                        &mut quic_sessions,
                        &qdeny,
                        &request,
                        || {
                            executions += 1;
                            PacketDecision::Drop
                        }
                    ),
                    PacketDecision::Drop
                );
                assert_eq!(executions, expected_executions);
            }
        }

        #[test]
        fn r2o_метка_контроллера_исключает_зондовые_пакеты_из_состояния_datapath() {
            let payload = [0x16, 0x03, 0x03];
            let marked = super::QueuePacket {
                mark: Some(45),
                payload: Some(&payload),
                ..Default::default()
            };
            assert!(r2o_datapath_payload(&marked, 45).is_none());
            assert_eq!(r2o_datapath_payload(&marked, 46), Some(payload.as_slice()));
            assert_eq!(r2o_datapath_payload(&marked, 0), Some(payload.as_slice()));

            let truncated = super::QueuePacket {
                payload: Some(&payload),
                truncated: true,
                ..Default::default()
            };
            assert!(r2o_datapath_payload(&truncated, 45).is_none());
        }

        #[test]
        fn r2o_runtime_оставляет_весь_маршрутный_udp_поток_ядру() {
            let mut gate = R2oRouteGate::default();
            gate.r2o_set_rules(R2oRouteFamily::Ipv4, Vec::new());
            gate.r2o_set_default_ifindices(R2oRouteFamily::Ipv4, Some(vec![5]));
            let mut flows = R2oRoutedFlows::default();
            let now = Instant::now();
            let request = udp_packet([192, 0, 2, 1], [198, 51, 100, 2], 40000, 443);
            let reply = udp_packet([198, 51, 100, 2], [192, 0, 2, 1], 443, 40000);
            let outbound = QueuePacket {
                payload: Some(&request),
                hook: Some(R2O_NF_INET_POST_ROUTING),
                output_device: Some(9),
                ..Default::default()
            };
            assert_eq!(
                r2o_packet_route_skip(
                    &gate,
                    &mut flows,
                    &outbound,
                    outbound.hook,
                    libc::AF_INET as u16,
                    0x2e,
                    0x2d,
                    now,
                ),
                Some(super::RouteScopeSkip::Egress)
            );

            let inbound = QueuePacket {
                payload: Some(&reply),
                hook: Some(R2O_NF_INET_FORWARD),
                output_device: Some(2),
                ..Default::default()
            };
            assert_eq!(
                r2o_packet_route_skip(
                    &gate,
                    &mut flows,
                    &inbound,
                    inbound.hook,
                    libc::AF_INET as u16,
                    0x2e,
                    0x2d,
                    now + Duration::from_millis(1),
                ),
                Some(super::RouteScopeSkip::KnownFlow)
            );
            assert_eq!(
                gate.r2o_route_mark(super::R2oRoutePacket {
                    family: R2oRouteFamily::Ipv4,
                    outbound: true,
                    mark: None,
                    probe_mark: 0x2e,
                    datapath_mark: 0x2d,
                    output_ifindex: Some(9),
                }),
                R2O_ROUTE_OTHER_DEV
            );

            gate.r2o_set_rules(R2oRouteFamily::Ipv6, Vec::new());
            gate.r2o_set_default_ifindices(R2oRouteFamily::Ipv6, Some(vec![5]));
            let client = [0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
            let server = [0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
            let other_server = [0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2];
            let request6 = udp_packet_v6(client, server, 40_000, 443);
            let reply6 = udp_packet_v6(server, client, 443, 40_000);
            let unrelated_reply6 = udp_packet_v6(other_server, client, 443, 40_000);
            let outbound6 = QueuePacket {
                payload: Some(&request6),
                hook: Some(R2O_NF_INET_POST_ROUTING),
                output_device: Some(9),
                ..Default::default()
            };
            assert_eq!(
                r2o_packet_route_skip(
                    &gate,
                    &mut flows,
                    &outbound6,
                    outbound6.hook,
                    libc::AF_INET6 as u16,
                    0x2e,
                    0x2d,
                    now + Duration::from_millis(2),
                ),
                Some(super::RouteScopeSkip::Egress)
            );

            let inbound6 = QueuePacket {
                payload: Some(&reply6),
                hook: Some(R2O_NF_INET_FORWARD),
                output_device: Some(2),
                ..Default::default()
            };
            assert_eq!(
                r2o_packet_route_skip(
                    &gate,
                    &mut flows,
                    &inbound6,
                    inbound6.hook,
                    libc::AF_INET6 as u16,
                    0x2e,
                    0x2d,
                    now + Duration::from_millis(3),
                ),
                Some(super::RouteScopeSkip::KnownFlow)
            );

            let unrelated6 = QueuePacket {
                payload: Some(&unrelated_reply6),
                hook: Some(R2O_NF_INET_FORWARD),
                output_device: Some(2),
                ..Default::default()
            };
            assert_eq!(
                r2o_packet_route_skip(
                    &gate,
                    &mut flows,
                    &unrelated6,
                    unrelated6.hook,
                    libc::AF_INET6 as u16,
                    0x2e,
                    0x2d,
                    now + Duration::from_millis(4),
                ),
                None
            );
        }

        fn udp_packet(
            source: [u8; 4],
            destination: [u8; 4],
            source_port: u16,
            destination_port: u16,
        ) -> Vec<u8> {
            let mut packet = vec![0; 28];
            packet[0] = 0x45;
            packet[2..4].copy_from_slice(&28_u16.to_be_bytes());
            packet[8] = 64;
            packet[9] = 17;
            packet[12..16].copy_from_slice(&source);
            packet[16..20].copy_from_slice(&destination);
            packet[20..22].copy_from_slice(&source_port.to_be_bytes());
            packet[22..24].copy_from_slice(&destination_port.to_be_bytes());
            packet[24..26].copy_from_slice(&8_u16.to_be_bytes());
            packet
        }

        fn udp_packet_v6(
            source: [u8; 16],
            destination: [u8; 16],
            source_port: u16,
            destination_port: u16,
        ) -> Vec<u8> {
            let mut packet = vec![0; 48];
            packet[0] = 0x60;
            packet[4..6].copy_from_slice(&8_u16.to_be_bytes());
            packet[6] = 17;
            packet[7] = 64;
            packet[8..24].copy_from_slice(&source);
            packet[24..40].copy_from_slice(&destination);
            packet[40..42].copy_from_slice(&source_port.to_be_bytes());
            packet[42..44].copy_from_slice(&destination_port.to_be_bytes());
            packet[44..46].copy_from_slice(&8_u16.to_be_bytes());
            packet
        }

        #[test]
        fn installed_tls_probe_can_reassemble_client_hello() {
            assert!(super::r2o_inline_hold_allowed(
                RuntimeMode::Apply,
                true,
                true
            ));
            assert!(!super::r2o_inline_hold_allowed(
                RuntimeMode::Observe,
                true,
                true
            ));
        }

        #[test]
        fn controller_probes_are_never_held_waiting_for_a_plan() {
            assert!(!super::r2o_inline_hold_allowed(
                super::RuntimeMode::Apply,
                true,
                false
            ));
            assert!(super::r2o_inline_hold_allowed(
                super::RuntimeMode::Apply,
                false,
                false
            ));
            assert!(!super::r2o_inline_hold_allowed(
                super::RuntimeMode::Observe,
                false,
                false
            ));
        }

        #[test]
        fn controller_only_mode_requires_control_and_defaults_to_observe() {
            let args = [
                "--controller-only",
                "--control",
                "/tmp/r2o-datapath.sock",
                "--r2o-udp-reverse-visible",
                "--queue",
                "2000",
                "--iface",
                "eth0",
                "--mark",
                "45",
            ]
            .map(str::to_owned);
            let options = parse_options(&args).unwrap();
            assert!(options.controller_only);
            assert!(options.reverse_queue_visible);
            assert_eq!(options.mode, RuntimeMode::Observe);
            assert_eq!(options.interface.as_deref(), Some("eth0"));
            assert_eq!(
                options.control_path.as_deref(),
                Some(std::path::Path::new("/tmp/r2o-datapath.sock"))
            );
            assert!(options.plan_path.ends_with("current.r2op"));
            assert_eq!(load_plan(&options).unwrap(), super::Plan::default());

            let old_options = parse_options(&["--queue".into(), "2000".into()]).unwrap();
            assert!(!old_options.controller_only);
            assert_eq!(old_options.mode, RuntimeMode::Observe);
            assert_eq!(
                old_options.plan_path,
                std::path::Path::new("/etc/r2o/plans/current.r2op")
            );

            let apply_options = parse_options(
                &[
                    "--controller-only",
                    "--control",
                    "/tmp/r2o-datapath.sock",
                    "--queue",
                    "2000",
                    "--mark",
                    "45",
                    "--mode",
                    "apply",
                ]
                .map(str::to_owned),
            )
            .unwrap();
            assert_eq!(apply_options.mode, RuntimeMode::Apply);
        }

        #[test]
        fn cli_aliases_map_to_the_same_options() {
            let aliases = parse_options(
                &["--queue", "2000", "--flows", "64", "--udp-reverse-hook"].map(str::to_owned),
            )
            .unwrap();
            let canonical = parse_options(
                &[
                    "--queue",
                    "2000",
                    "--r2o-flow-capacity",
                    "64",
                    "--r2o-udp-reverse-visible",
                ]
                .map(str::to_owned),
            )
            .unwrap();
            assert_eq!(aliases.flow_capacity.slots(), 64);
            assert_eq!(aliases.flow_capacity.limit(), 48);
            assert_eq!(aliases.flow_capacity, canonical.flow_capacity);
            assert!(aliases.reverse_queue_visible);
            assert!(canonical.reverse_queue_visible);
        }

        #[test]
        fn r2o_параметры_route_gate_принимают_шестнадцатеричные_метки_и_none() {
            let args = [
                "--mark",
                "0x2d",
                "--probe-mark",
                "0x2e",
                "--only-mark",
                "0xffffaaa/0xffffff00",
            ]
            .map(str::to_owned);
            let options = parse_options(&args).unwrap();
            assert_eq!(options.mark, 0x2d);
            assert_eq!(options.probe_mark, 0x2e);
            assert_eq!(
                options.only_mark,
                Some(super::R2oRoutePolicy::new(true, 0xffffaaa, 0xffffff00))
            );

            let none = parse_options(&["--only-mark".into(), "none".into()]).unwrap();
            assert_eq!(
                none.only_mark,
                Some(super::R2oRoutePolicy::new(false, 0, 0))
            );
            assert!(parse_options(&["--only-mark".into(), "0x20/0".into()]).is_err());
            assert!(parse_options(&["--mark".into(), "bad".into()]).is_err());
            assert!(
                parse_options(&[
                    "--mark".into(),
                    "0x2e".into(),
                    "--probe-mark".into(),
                    "0x2e".into(),
                ])
                .is_err()
            );
        }

        #[test]
        fn r2o_профиль_control_wire_разбирается_и_проверяется() {
            let options = parse_options(&[
                "--control-wire".into(),
                "v22".into(),
                "--control-release-id".into(),
                "dev".into(),
            ])
            .unwrap();
            assert_eq!(options.control_wire, r2o_core::control::WireProfile::V22);
            assert_eq!(options.control_release_id, "dev");
            assert_eq!(
                parse_options(&[]).unwrap().control_wire,
                r2o_core::control::WireProfile::V48
            );
            assert!(parse_options(&["--control-wire".into(), "v49".into()]).is_err());
            assert!(parse_options(&["--control-release-id".into(), "bad id".into()]).is_err());
        }

        #[test]
        fn r2o_ёмкость_таблиц_потоков_настраивается_и_ноль_отклоняется() {
            let configured = parse_options(&["--r2o-flow-capacity".into(), "64".into()]).unwrap();
            assert_eq!(configured.flow_capacity.slots(), 64);
            assert_eq!(configured.flow_capacity.limit(), 48);
            assert_eq!(parse_options(&[]).unwrap().flow_capacity.limit(), 1536);
            assert!(parse_options(&["--r2o-flow-capacity".into(), "0".into(),]).is_err());
            assert!(parse_options(&["--r2o-flow-capacity".into(), "4294967296".into()]).is_err());
        }

        #[test]
        fn session_new_plan_capacity_comes_from_flow_slots_like_c() {
            // Plans capacity = d2k_track_capacity(flows).
            let options = parse_options(&["--r2o-flow-capacity".into(), "64".into()]).unwrap();
            let plans =
                r2o_datapath::control::NamePlans::with_capacity(options.flow_capacity.slots());
            assert_eq!(plans.r2o_plan_capacity(), options.flow_capacity.slots());
            assert_eq!(plans.r2o_plan_capacity(), 64);
        }

        #[test]
        fn r2o_интервал_сводки_повторяет_значения_донора() {
            assert_eq!(
                parse_options(&[]).unwrap().stats_interval,
                Some(Duration::from_secs(10))
            );
            assert_eq!(
                parse_options(&["--stats".into(), "900".into()])
                    .unwrap()
                    .stats_interval,
                Some(Duration::from_secs(900))
            );
            assert_eq!(
                parse_options(&["--stats".into(), "0".into()])
                    .unwrap()
                    .stats_interval,
                None
            );
        }

        #[test]
        fn r2o_срок_хранения_потоков_совпадает_с_донорским_параметром_idle() {
            assert_eq!(parse_options(&[]).unwrap().r2o_idle_timeout.as_secs(), 120);
            assert_eq!(
                parse_options(&["--idle".into(), "17".into()])
                    .unwrap()
                    .r2o_idle_timeout
                    .as_secs(),
                17
            );
            assert_eq!(
                parse_options(&["--idle".into(), "0".into()])
                    .unwrap()
                    .r2o_idle_timeout,
                Duration::ZERO
            );
            assert!(parse_options(&["--idle".into(), "4294967296".into()]).is_err());
        }

        #[test]
        fn r2o_глубина_журнала_совпадает_с_донорским_значением_и_допускает_отключение() {
            assert_eq!(parse_options(&[]).unwrap().journal_capacity, 256);
            assert_eq!(
                parse_options(&["--journal".into(), "0".into()])
                    .unwrap()
                    .journal_capacity,
                0
            );
            assert_eq!(
                parse_options(&["--journal".into(), "17".into()])
                    .unwrap()
                    .journal_capacity,
                17
            );
            assert!(parse_options(&["--journal".into(), "bad".into()]).is_err());
        }

        #[test]
        fn ct_probe_logs_only_changes_in_availability() {
            let mut up = false;
            let mut told_off = false;
            let mut logs = Vec::new();
            let mut probes = Vec::new();
            super::r2o_ct_probe_state(
                &mut up,
                &mut told_off,
                true,
                |wait| {
                    probes.push(wait);
                    false
                },
                |text| logs.push(text),
            );
            assert_eq!(probes, [200]);
            assert!(!up);
            assert!(told_off);
            assert_eq!(
                logs,
                ["ctnetlink недоступен — проверяем счётчики TCP и QUIC по таблице /proc"]
            );

            // Повторный down не повторяет строку и на обновлении ждёт 0 мс.
            super::r2o_ct_probe_state(
                &mut up,
                &mut told_off,
                false,
                |wait| {
                    probes.push(wait);
                    false
                },
                |text| logs.push(text),
            );
            assert_eq!(probes, [200, 0]);
            assert_eq!(logs.len(), 1);

            // Появился: одно сообщение, после up проба не вызывается.
            super::r2o_ct_probe_state(
                &mut up,
                &mut told_off,
                false,
                |wait| {
                    probes.push(wait);
                    true
                },
                |text| logs.push(text),
            );
            assert!(up);
            assert_eq!(
                logs,
                [
                    "ctnetlink недоступен — проверяем счётчики TCP и QUIC по таблице /proc",
                    "счётчики TCP и QUIC снова доступны через ctnetlink"
                ]
            );
            super::r2o_ct_probe_state(
                &mut up,
                &mut told_off,
                false,
                |wait| {
                    probes.push(wait);
                    true
                },
                |text| logs.push(text),
            );
            assert_eq!(probes, [200, 0, 0]);
            assert_eq!(logs.len(), 2);
        }

        #[test]
        fn наблюдение_потока_берёт_proc_только_при_отказе_netlink() {
            use r2o_datapath::conntrack::{
                R2oConntrackInfo, R2oConntrackObservation, R2oConntrackOrigin, R2oConntrackTuple,
                R2oConntrackWatchResult, tuple_from_socket_addrs,
            };
            use r2o_datapath::proc_nat::{R2oProcEntry, R2oProcMatch};
            use std::cell::Cell;

            let tuple = tuple_from_socket_addrs(
                "192.0.2.1:53000".parse().unwrap(),
                "198.51.100.1:443".parse().unwrap(),
            )
            .unwrap();
            let reply = tuple_from_socket_addrs(
                "198.51.100.1:443".parse().unwrap(),
                "203.0.113.1:38000".parse().unwrap(),
            )
            .unwrap();
            let info = R2oConntrackInfo {
                original_packets: 4,
                reply_packets: 2,
                tcp_state: Some(3),
            };
            let zones = [None, None, Some(5)];
            let reads = Cell::new(0);
            let proc = |candidate_tuples: Vec<R2oConntrackTuple>| {
                assert_eq!(candidate_tuples, [tuple]);
                reads.set(reads.get() + 1);
                [(
                    tuple,
                    R2oProcMatch::Found(R2oProcEntry {
                        reply,
                        zones,
                        info: Some(info),
                    }),
                )]
            };
            let disconnected = |_: &R2oConntrackTuple| Err(std::io::ErrorKind::Unsupported.into());
            let observations = super::r2o_conntrack_observations([tuple], disconnected, proc);
            assert_eq!(
                observations[&tuple],
                R2oConntrackObservation {
                    info,
                    origin: R2oConntrackOrigin::Proc { reply, zones },
                }
            );
            assert_eq!(reads.get(), 1);

            for authoritative in [
                R2oConntrackWatchResult::Missing,
                R2oConntrackWatchResult::NoCounters,
            ] {
                assert!(
                    super::r2o_conntrack_observations([tuple], |_| Ok(authoritative), proc)
                        .is_empty()
                );
            }
            let direct = R2oConntrackObservation {
                origin: R2oConntrackOrigin::Netlink {
                    id: Some(23),
                    reply: tuple,
                },
                info: R2oConntrackInfo {
                    reply_packets: 50,
                    ..info
                },
            };
            assert_eq!(
                super::r2o_conntrack_observations(
                    [tuple],
                    |_| Ok(R2oConntrackWatchResult::Observed(direct)),
                    proc,
                )[&tuple],
                direct
            );
            assert_eq!(reads.get(), 1);
            for unresolved in [R2oProcMatch::Ambiguous, R2oProcMatch::Incomplete] {
                assert!(
                    super::r2o_conntrack_observations([tuple], disconnected, |candidates| {
                        assert_eq!(candidates, [tuple]);
                        [(tuple, unresolved)]
                    })
                    .is_empty()
                );
            }
        }

        #[test]
        fn cli_sched_slots_duration_log_and_health_match_donor_flags() {
            assert_eq!(parse_options(&[]).unwrap().sched_slots, 128);
            assert_eq!(
                parse_options(&["--sched-slots".into(), "17".into()])
                    .unwrap()
                    .sched_slots,
                17
            );
            assert!(parse_options(&["--sched-slots".into(), "0".into()]).is_err());
            assert_eq!(parse_options(&[]).unwrap().duration, None);
            assert_eq!(
                parse_options(&["--duration".into(), "17".into()])
                    .unwrap()
                    .duration,
                Some(Duration::from_secs(17))
            );
            assert_eq!(
                parse_options(&["--duration".into(), "0".into()])
                    .unwrap()
                    .duration,
                None
            );
            assert_eq!(
                parse_options(&["--log".into(), "/tmp/d2kd.log".into()])
                    .unwrap()
                    .log_path,
                Some(std::path::PathBuf::from("/tmp/d2kd.log"))
            );
            assert_eq!(
                parse_options(&["--health-file".into(), "/run/d2kd.health".into()])
                    .unwrap()
                    .health_path,
                Some(std::path::PathBuf::from("/run/d2kd.health"))
            );
        }

        #[test]
        fn cli_apply_and_copy_range_match_d2kd_limits() {
            assert_eq!(parse_options(&[]).unwrap().copy_range, 1600);
            assert_eq!(
                parse_options(&["--copy-range".into(), "64".into()])
                    .unwrap()
                    .copy_range,
                64
            );
            assert_eq!(
                parse_options(&["--copy-range".into(), "1600".into()])
                    .unwrap()
                    .copy_range,
                1600
            );
            assert!(parse_options(&["--copy-range".into(), "1601".into()]).is_err());
            assert!(parse_options(&["--copy-range".into(), "63".into()]).is_err());

            // Apply без источника планов и без метки
            // запрещён ещё на разборе аргументов.
            assert!(
                parse_options(&[
                    "--mode".into(),
                    "apply".into(),
                    "--mark".into(),
                    "45".into()
                ])
                .is_err()
            );
            assert!(
                parse_options(&[
                    "--mode".into(),
                    "apply".into(),
                    "--control".into(),
                    "/tmp/r2o.sock".into(),
                ])
                .is_err()
            );
            assert!(
                parse_options(&[
                    "--mode".into(),
                    "apply".into(),
                    "--mark".into(),
                    "45".into(),
                    "--control".into(),
                    "/tmp/r2o.sock".into(),
                ])
                .is_ok()
            );
        }

        #[test]
        fn load_plan_rejects_more_than_64_kib_like_c() {
            let path = std::env::temp_dir().join(format!(
                "r2o-plan-limit-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            let options = |path: &std::path::Path| super::Options {
                plan_path: path.to_owned(),
                plan_explicit: true,
                ..parse_options(&[]).unwrap()
            };
            std::fs::write(&path, vec![0_u8; 64 * 1024 + 1]).unwrap();
            let error = load_plan(&options(&path))
                .err()
                .expect("план длиннее 64 КиБ должен отвергаться")
                .to_string();
            assert!(error.contains("64 КиБ"), "неожиданная ошибка: {error}");
            std::fs::write(&path, vec![0_u8; 64 * 1024]).unwrap();
            let error = load_plan(&options(&path))
                .err()
                .expect("нулевой план не должен разбираться")
                .to_string();
            assert!(!error.contains("64 КиБ"), "предел сработал раньше: {error}");
            let _ = std::fs::remove_file(path);
        }

        #[test]
        fn stats_event_body_matches_c_zero_key_and_u32_counters() {
            let body = super::r2o_stats_event_body(0x1_0000_0001, 7);
            assert_eq!(body.len(), r2o_core::control::KEY_LEN + 8);
            assert!(body[..r2o_core::control::KEY_LEN].iter().all(|b| *b == 0));
            assert_eq!(
                &body[r2o_core::control::KEY_LEN..],
                &[0xff, 0xff, 0xff, 0xff, 0, 0, 0, 7]
            );
        }

        #[test]
        fn heartbeat_body_matches_d2k_runtime_format() {
            assert_eq!(
                super::r2o_heartbeat_body(42, 7, 1000, "boot", "rel-1", 48, "-", true, true, true),
                "D2KH1 42 7 1000 boot rel-1 48 - 1 1 1\n"
            );
            assert_eq!(
                super::r2o_heartbeat_body(1, 2, 3, "local", "dev", 48, "-", false, true, true),
                "D2KH1 1 2 3 local dev 48 - 0 1 1\n"
            );
        }

        #[test]
        fn heartbeat_file_is_written_atomically_with_private_mode() {
            use std::os::unix::fs::PermissionsExt;
            let path = std::env::temp_dir().join(format!(
                "r2o-heartbeat-{}-{}.health",
                std::process::id(),
                line!()
            ));
            let _ = std::fs::remove_file(&path);
            super::r2o_write_heartbeat(&path, false);
            let body = std::fs::read_to_string(&path).expect("heartbeat file");
            assert!(body.starts_with("D2KH1 "));
            assert!(body.ends_with(" - 0 1 1\n"));
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
            let _ = std::fs::remove_file(&path);
        }

        #[test]
        fn r2o_журнал_печатает_ipv4_и_ipv6_ключи_потоков() {
            let mut ipv4 = [0; r2o_core::control::KEY_LEN];
            ipv4[0] = 4;
            ipv4[1..5].copy_from_slice(&[192, 0, 2, 1]);
            ipv4[17..21].copy_from_slice(&[198, 51, 100, 2]);
            ipv4[33..35].copy_from_slice(&12345_u16.to_be_bytes());
            ipv4[35..37].copy_from_slice(&443_u16.to_be_bytes());
            assert_eq!(
                format_journal_key(&ipv4),
                "192.0.2.1:12345 → 198.51.100.2:443"
            );

            let mut ipv6 = [0; r2o_core::control::KEY_LEN];
            ipv6[0] = 6;
            ipv6[1..17].copy_from_slice(&std::net::Ipv6Addr::LOCALHOST.octets());
            ipv6[17..33].copy_from_slice(
                &"2001:db8::1"
                    .parse::<std::net::Ipv6Addr>()
                    .unwrap()
                    .octets(),
            );
            assert_eq!(format_journal_key(&ipv6), "[::1]:0 → [2001:db8::1]:0");
        }

        #[test]
        fn r2o_журнал_показывает_детали_подозрения() {
            let entry = r2o_datapath::flow_journal::R2oFlowJournalEntry {
                kind: r2o_datapath::flow_journal::R2oFlowJournalKind::R2oTcpStall,
                client_is_low: Some(true),
                elapsed_ms: 3000,
                num: 25,
                ..r2o_datapath::flow_journal::R2oFlowJournalEntry::default()
            };

            assert_eq!(
                format_journal_details(&entry),
                " клиент ниже сервера, прошло=3000 мс, пакетов=25"
            );
        }

        #[test]
        fn r2o_журнал_показывает_причину_и_контекст_отказа() {
            let entry = r2o_datapath::flow_journal::R2oFlowJournalEntry {
                kind: r2o_datapath::flow_journal::R2oFlowJournalKind::PlanDamaged,
                code: 4,
                plan_id: [0xa5; 16],
                trial_id: [0x5a; 16],
                execution_id: 77,
                ..r2o_datapath::flow_journal::R2oFlowJournalEntry::default()
            };

            let details = format_journal_details(&entry);

            assert!(details.contains("поток испорчен недоисполнением плана"));
            assert!(details.contains("исполнение=77"));
            assert!(details.contains("план=[a5"));
            assert!(details.contains("попытка=[5a"));
        }

        #[test]
        fn r2o_передаёт_clienthello_контроллеру_и_снимку_одновременно() {
            use std::time::{SystemTime, UNIX_EPOCH};

            let nonce = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let directory = std::env::temp_dir().join(format!("r2o-snapshot-fanout-{nonce}"));
            std::fs::create_dir(&directory).unwrap();
            let control_path = directory.join("datapath.sock");
            let snapshot_path = r2o_core::control::r2o_snapshot_socket_path(&control_path);
            let mut control = Some(ControlServer::open(&control_path, u16::MAX as u32).unwrap());
            let mut snapshot = Some(ControlServer::open(&snapshot_path, u16::MAX as u32).unwrap());
            let mut flow_journal = R2oFlowJournal::with_capacity(2).unwrap();
            let mut controller = UnixStream::connect(&control_path).unwrap();
            let mut browser_capture = UnixStream::connect(&snapshot_path).unwrap();
            control.as_mut().unwrap().poll().unwrap();
            snapshot.as_mut().unwrap().poll().unwrap();
            assert_eq!(
                r2o_core::control::decode_greeting(
                    &r2o_core::control::read_frame(&mut controller).unwrap()
                )
                .unwrap()
                .version,
                r2o_core::control::PROTOCOL_VERSION
            );
            assert_eq!(
                r2o_core::control::decode_greeting(
                    &r2o_core::control::read_frame(&mut browser_capture).unwrap()
                )
                .unwrap()
                .version,
                r2o_core::control::PROTOCOL_VERSION
            );

            use std::io::Write;
            controller
                .write_all(&r2o_core::control::encode_arm_shape("__SNI__", 6, 4).unwrap())
                .unwrap();
            let mut commands = control.as_mut().unwrap().poll().unwrap();
            assert_eq!(commands.len(), 1);
            let (ack, cached) = control
                .as_mut()
                .unwrap()
                .arm_client_shape(&commands.remove(0));
            assert!(ack.ok);
            assert!(cached.is_none());
            control.as_mut().unwrap().send_ack(ack).unwrap();
            assert!(
                r2o_core::control::decode_ack(
                    &r2o_core::control::read_frame(&mut controller).unwrap()
                )
                .unwrap()
                .ok
            );

            let mut body = vec![0; r2o_core::control::KEY_LEN];
            body[0] = 4;
            body[37] = 6;
            body.push(7);
            body.extend_from_slice(b"__SNI__");
            body.push(r2o_core::control::SHAPE_MODERN);
            body.extend_from_slice(&1275_u16.to_be_bytes());
            let client_hello = include_str!("../../r2o-controller/src/profiles/modern.hex")
                .lines()
                .flat_map(|line| line.split('#').next().unwrap_or_default().bytes())
                .filter(|byte| !byte.is_ascii_whitespace())
                .collect::<Vec<_>>()
                .chunks_exact(2)
                .map(|pair| {
                    let digit = |byte: u8| (byte as char).to_digit(16).unwrap() as u8;
                    (digit(pair[0]) << 4) | digit(pair[1])
                })
                .collect::<Vec<_>>();
            let key = body[..r2o_core::control::KEY_LEN].try_into().unwrap();
            let client_shape = r2o_core::control::ClientShapeEvent {
                key,
                host: b"__SNI__".to_vec(),
                shape: r2o_core::control::SHAPE_MODERN,
                client_hello: client_hello.clone(),
                tcp_has_timestamp: Some(true),
                tcp_client_is_low: None,
            }
            .event_body()
            .unwrap();
            send_hello_event(
                &mut control,
                &mut snapshot,
                &mut flow_journal,
                42,
                &body,
                Some(client_shape),
            );

            let captured_shape = r2o_core::control::read_frame(&mut controller).unwrap();
            assert_eq!(captured_shape.kind, r2o_core::control::EVENT_CLIENT_SHAPE);
            assert_eq!(
                r2o_core::control::decode_client_shape(&captured_shape)
                    .unwrap()
                    .client_hello,
                client_hello
            );
            let cached_arm = r2o_core::control::Frame {
                kind: r2o_core::control::COMMAND_ARM_SHAPE,
                body: vec![7, b'_', b'_', b'S', b'N', b'I', b'_', b'_', 6, 4],
            };
            let (cached_ack, cached_body) = control.as_mut().unwrap().arm_client_shape(&cached_arm);
            assert!(cached_ack.ok);
            assert_eq!(
                cached_body,
                Some((r2o_core::control::EVENT_CLIENT_SHAPE, captured_shape.body))
            );
            for reader in [&mut controller, &mut browser_capture] {
                let frame = r2o_core::control::read_frame(reader).unwrap();
                assert_eq!(frame.kind, r2o_core::control::EVENT_HELLO);
                assert_eq!(
                    r2o_core::control::decode_hello(&frame)
                        .unwrap()
                        .r2o_wire_len,
                    Some(1275)
                );
            }
            assert_eq!(flow_journal.count(), 2);
            let recorded = flow_journal.get(0).unwrap();
            assert_eq!(recorded.at_ns, 42);
            assert_eq!(recorded.name_len, 7);
            assert_eq!(recorded.client_shape, r2o_core::control::SHAPE_MODERN);
            assert_eq!(recorded.num, 1275);
            let shape = flow_journal.get(1).unwrap();
            assert_eq!(
                shape.kind,
                r2o_datapath::flow_journal::R2oFlowJournalKind::Shape
            );
            assert_eq!(shape.key, recorded.key);
            drop(browser_capture);
            drop(controller);
            drop(snapshot);
            drop(control);
            std::fs::remove_dir_all(directory).unwrap();
        }

        #[test]
        fn ctlsrv_pump_v22_frames_match_c() {
            use std::fmt::Write as _;

            let mut key = [0_u8; r2o_core::control::KEY_LEN];
            key[0] = 4;
            key[1..5].copy_from_slice(&[192, 0, 2, 1]);
            key[17..21].copy_from_slice(&[198, 51, 100, 20]);
            key[33..35].copy_from_slice(&[0x9c, 0x40]);
            key[35..37].copy_from_slice(&[0x01, 0xbb]);
            key[37] = 6;
            let plan_id: [u8; 16] = std::array::from_fn(|index| index as u8);
            let trial_id: [u8; 16] = std::array::from_fn(|index| 16 + index as u8);
            let mut entries = Vec::new();
            let mut hello = r2o_datapath::flow_journal::R2oFlowJournalEntry {
                at_ns: 100,
                key,
                kind: r2o_datapath::flow_journal::R2oFlowJournalKind::Hello,
                name_len: 11,
                ..r2o_datapath::flow_journal::R2oFlowJournalEntry::default()
            };
            hello.name[..11].copy_from_slice(b"example.com");
            entries.push(hello);

            entries.push(r2o_datapath::flow_journal::R2oFlowJournalEntry {
                at_ns: 101,
                key,
                kind: r2o_datapath::flow_journal::R2oFlowJournalKind::Suspect,
                code: 3,
                ttl: 63,
                reference_ttl: 64,
                tos: 46,
                ip_id: 0x1234,
                planned: 1,
                client_shape: 1,
                num: 1000,
                ..r2o_datapath::flow_journal::R2oFlowJournalEntry::default()
            });
            entries.push(r2o_datapath::flow_journal::R2oFlowJournalEntry {
                at_ns: 102,
                key,
                kind: r2o_datapath::flow_journal::R2oFlowJournalKind::PlanApplied,
                plan_id,
                trial_id,
                ..r2o_datapath::flow_journal::R2oFlowJournalEntry::default()
            });
            entries.push(r2o_datapath::flow_journal::R2oFlowJournalEntry {
                at_ns: 103,
                key,
                kind: r2o_datapath::flow_journal::R2oFlowJournalKind::PlanDone,
                plan_id,
                trial_id,
                ..r2o_datapath::flow_journal::R2oFlowJournalEntry::default()
            });
            entries.push(r2o_datapath::flow_journal::R2oFlowJournalEntry {
                at_ns: 104,
                key,
                kind: r2o_datapath::flow_journal::R2oFlowJournalKind::PlanRefused,
                code: 5,
                plan_id,
                trial_id,
                ..r2o_datapath::flow_journal::R2oFlowJournalEntry::default()
            });
            entries.push(r2o_datapath::flow_journal::R2oFlowJournalEntry {
                at_ns: 105,
                key,
                kind: r2o_datapath::flow_journal::R2oFlowJournalKind::PlanUnsent,
                code: 1,
                plan_id,
                trial_id,
                ..r2o_datapath::flow_journal::R2oFlowJournalEntry::default()
            });
            entries.push(r2o_datapath::flow_journal::R2oFlowJournalEntry {
                at_ns: 106,
                key,
                kind: r2o_datapath::flow_journal::R2oFlowJournalKind::PlanDamaged,
                code: 4,
                plan_id,
                trial_id,
                ..r2o_datapath::flow_journal::R2oFlowJournalEntry::default()
            });
            entries.push(r2o_datapath::flow_journal::R2oFlowJournalEntry {
                at_ns: 107,
                key,
                kind: r2o_datapath::flow_journal::R2oFlowJournalKind::Exchange,
                code: 22,
                tos: 0x0f,
                num: 500,
                server_hello: true,
                planned: 2,
                ..r2o_datapath::flow_journal::R2oFlowJournalEntry::default()
            });

            let mut output = String::new();
            for entry in entries {
                for (kind, body) in entry.to_v22_frames() {
                    write!(output, "frame type={kind:04x} body=").unwrap();
                    for byte in body {
                        write!(output, "{byte:02x}").unwrap();
                    }
                    output.push('\n');
                }
            }
            if let Ok(path) = std::env::var("R2O_CTLSRV_PUMP_DIFF_OUTPUT") {
                std::fs::write(path, &output).unwrap();
            }
            assert_eq!(output.lines().count(), 7);
            assert!(output.contains("frame type=0001 body=04c0000201"));
        }

        #[test]
        fn r2o_передаёт_снимок_кольца_и_последующие_записи_контроллеру() {
            use std::time::{SystemTime, UNIX_EPOCH};

            let nonce = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let directory = std::env::temp_dir().join(format!("r2o-journal-stream-{nonce}"));
            std::fs::create_dir(&directory).unwrap();
            let control_path = directory.join("datapath.sock");
            let mut control = ControlServer::open(&control_path, u16::MAX as u32).unwrap();
            let mut journal = R2oFlowJournal::with_capacity(3).unwrap();
            let mut first = r2o_datapath::flow_journal::R2oFlowJournalEntry {
                at_ns: 11,
                ..r2o_datapath::flow_journal::R2oFlowJournalEntry::default()
            };
            first.key[0] = 4;
            first.key[37] = 6;
            journal.push(first);
            let mut second = r2o_datapath::flow_journal::R2oFlowJournalEntry {
                at_ns: 22,
                ..r2o_datapath::flow_journal::R2oFlowJournalEntry::default()
            };
            second.key[0] = 4;
            second.key[37] = 6;
            journal.push(second);

            let mut client = UnixStream::connect(&control_path).unwrap();
            control.poll().unwrap();
            r2o_core::control::read_frame(&mut client).unwrap();
            send_journal_snapshot(&mut control, &journal).unwrap();

            let first_frame = r2o_core::control::read_frame(&mut client).unwrap();
            let second_frame = r2o_core::control::read_frame(&mut client).unwrap();
            let summary_frame = r2o_core::control::read_frame(&mut client).unwrap();
            assert_eq!(
                r2o_datapath::flow_journal::R2oFlowJournalEntry::from_event_frame(&first_frame)
                    .unwrap()
                    .at_ns,
                11
            );
            assert_eq!(
                r2o_datapath::flow_journal::R2oFlowJournalEntry::from_event_frame(&second_frame)
                    .unwrap()
                    .at_ns,
                22
            );
            assert_eq!(
                r2o_datapath::flow_journal::R2oFlowJournalSummary::from_event_frame(&summary_frame)
                    .unwrap()
                    .count,
                2
            );

            let mut seen = journal.added();
            let mut third = r2o_datapath::flow_journal::R2oFlowJournalEntry {
                at_ns: 33,
                ..r2o_datapath::flow_journal::R2oFlowJournalEntry::default()
            };
            third.key[0] = 4;
            third.key[37] = 6;
            journal.push(third);
            send_journal_updates(&mut control, &journal, &mut seen).unwrap();

            assert_eq!(
                r2o_datapath::flow_journal::R2oFlowJournalEntry::from_event_frame(
                    &r2o_core::control::read_frame(&mut client).unwrap()
                )
                .unwrap()
                .at_ns,
                33
            );
            drop(client);
            drop(control);
            std::fs::remove_dir(directory).unwrap();
        }

        #[test]
        fn r2o_журналирует_исполненный_план_даже_без_подключённого_контроллера() {
            let mut key = [0; r2o_core::control::KEY_LEN];
            key[0] = 4;
            key[37] = 6;
            let event = r2o_core::control::AppliedEvent {
                key,
                plan_id: [0xa5; 16],
                trial_id: [0x5a; 16],
                execution_id: 77,
                binding: r2o_core::control::BindingContext {
                    generation: 9,
                    kind: 1,
                    family: 4,
                    shape: 2,
                    temporary: true,
                    epoch: [0x3c; 16],
                },
            };
            let mut control = None;
            let mut flow_journal = R2oFlowJournal::with_capacity(2).unwrap();

            send_applied_event(
                &mut super::TcpSessions::default(),
                &mut control,
                &mut flow_journal,
                123,
                &event,
            );

            let entry = flow_journal.get(0).unwrap();
            assert_eq!(entry.at_ns, 123);
            assert_eq!(
                entry.kind,
                r2o_datapath::flow_journal::R2oFlowJournalKind::PlanDone
            );
            assert_eq!(entry.plan_id, [0xa5; 16]);
            assert_eq!(entry.trial_id, [0x5a; 16]);
            assert_eq!(entry.execution_id, 77);
            assert_eq!(entry.binding, Some(event.binding));
        }

        #[test]
        fn r2o_передаёт_tcp_обмен_из_runtime_в_общий_журнал() {
            fn отправить_tcp_пакет(
                sessions: &mut TcpSessions,
                journal: &mut R2oFlowJournal,
                control: &mut Option<ControlServer>,
                origin: &Instant,
                source: ([u8; 4], u16),
                destination: ([u8; 4], u16),
                flags: u8,
                sequence: u32,
                payload: &[u8],
            ) -> Vec<u8> {
                let mut packet = vec![0; 40 + payload.len()];
                let packet_len = packet.len() as u16;
                packet[0] = 0x45;
                packet[2..4].copy_from_slice(&packet_len.to_be_bytes());
                packet[8] = 64;
                packet[9] = 6;
                packet[12..16].copy_from_slice(&source.0);
                packet[16..20].copy_from_slice(&destination.0);
                packet[20..22].copy_from_slice(&source.1.to_be_bytes());
                packet[22..24].copy_from_slice(&destination.1.to_be_bytes());
                packet[24..28].copy_from_slice(&sequence.to_be_bytes());
                packet[32] = 0x50;
                packet[33] = flags;
                packet[34..36].copy_from_slice(&4096_u16.to_be_bytes());
                packet[40..].copy_from_slice(payload);
                super::decide_with_tcp_session(
                    sessions,
                    &super::Plan::default(),
                    &packet,
                    control,
                    journal,
                    origin,
                );
                packet
            }

            let клиент: ([u8; 4], u16) = ([192, 0, 2, 10], 41000);
            let сервер: ([u8; 4], u16) = ([198, 51, 100, 20], 443);
            let mut ключ = [0; r2o_core::control::KEY_LEN];
            ключ[0] = 4;
            ключ[1..5].copy_from_slice(&клиент.0);
            ключ[17..21].copy_from_slice(&сервер.0);
            ключ[33..35].copy_from_slice(&клиент.1.to_be_bytes());
            ключ[35..37].copy_from_slice(&сервер.1.to_be_bytes());
            ключ[37] = 6;

            let mut client_hello = vec![0x16, 0x03, 0x03, 0, 47, 1, 0, 0, 43, 0x03, 0x03];
            client_hello.extend_from_slice(&[0; 32]);
            client_hello.extend_from_slice(&[0, 0, 2, 0x13, 1, 1, 0, 0, 0]);
            let mut server_hello = vec![0x16, 0x03, 0x03, 0, 42, 2, 0, 0, 38];
            server_hello.extend_from_slice(&[0; 38]);
            let application_data = [0x17, 0x03, 0x03, 0, 1, 0];

            let mut sessions = TcpSessions::default();
            let mut journal = R2oFlowJournal::with_capacity(4).unwrap();
            let mut control = None;
            let origin = Instant::now();
            отправить_tcp_пакет(
                &mut sessions,
                &mut journal,
                &mut control,
                &origin,
                клиент,
                сервер,
                0x02,
                700,
                &[],
            );
            отправить_tcp_пакет(
                &mut sessions,
                &mut journal,
                &mut control,
                &origin,
                сервер,
                клиент,
                0x12,
                900,
                &[],
            );
            let hello_packet = отправить_tcp_пакет(
                &mut sessions,
                &mut journal,
                &mut control,
                &origin,
                клиент,
                сервер,
                0x18,
                701,
                &client_hello,
            );
            let applied = super::AppliedEvent {
                key: ключ,
                plan_id: [0xa5; 16],
                trial_id: [0x5a; 16],
                execution_id: 77,
                binding: r2o_core::control::BindingContext {
                    generation: 9,
                    kind: 1,
                    family: 4,
                    shape: 2,
                    temporary: true,
                    epoch: [0x3c; 16],
                },
            };
            assert_eq!(
                sessions.r2o_begin_execution(&hello_packet, 77, 0, false),
                Some(ключ)
            );
            send_applied_event(&mut sessions, &mut control, &mut journal, 1, &applied);
            отправить_tcp_пакет(
                &mut sessions,
                &mut journal,
                &mut control,
                &origin,
                сервер,
                клиент,
                0x18,
                900,
                &server_hello,
            );
            assert_eq!(journal.count(), 2);
            let первый_обмен = journal.get(1).unwrap();
            assert_eq!(первый_обмен.key, ключ);
            assert_eq!(
                первый_обмен.kind,
                r2o_datapath::flow_journal::R2oFlowJournalKind::Exchange
            );
            assert_eq!(первый_обмен.code, 0x16);
            assert_eq!(первый_обмен.num, 47);
            assert_eq!(первый_обмен.tos, 0x04);
            assert!(первый_обмен.server_hello);
            assert_eq!(первый_обмен.planned, 1);

            отправить_tcp_пакет(
                &mut sessions,
                &mut journal,
                &mut control,
                &origin,
                сервер,
                клиент,
                0x18,
                947,
                &application_data,
            );
            assert_eq!(journal.count(), 3);
            let второй_обмен = journal.get(2).unwrap();
            assert_eq!(
                второй_обмен.kind,
                r2o_datapath::flow_journal::R2oFlowJournalKind::Exchange
            );
            assert_eq!(второй_обмен.code, 0x16);
            assert_eq!(второй_обмен.num, 53);
            assert_eq!(второй_обмен.tos, 0x0c);
            assert!(второй_обмен.server_hello);
        }

        fn tcp_journal_packet(
            source: ([u8; 4], u16),
            destination: ([u8; 4], u16),
            flags: u8,
            ttl: u8,
            sequence: u32,
            acknowledgment: u32,
            payload: &[u8],
        ) -> Vec<u8> {
            let mut packet = vec![0; 40 + payload.len()];
            let packet_len = packet.len() as u16;
            packet[0] = 0x45;
            packet[2..4].copy_from_slice(&packet_len.to_be_bytes());
            packet[8] = ttl;
            packet[9] = 6;
            packet[12..16].copy_from_slice(&source.0);
            packet[16..20].copy_from_slice(&destination.0);
            packet[20..22].copy_from_slice(&source.1.to_be_bytes());
            packet[22..24].copy_from_slice(&destination.1.to_be_bytes());
            packet[24..28].copy_from_slice(&sequence.to_be_bytes());
            packet[28..32].copy_from_slice(&acknowledgment.to_be_bytes());
            packet[32] = 0x50;
            packet[33] = flags;
            packet[34..36].copy_from_slice(&4096_u16.to_be_bytes());
            packet[40..].copy_from_slice(payload);
            packet
        }

        #[test]
        fn r2o_передаёт_снятый_чужой_rst_из_runtime_в_общий_журнал() {
            let клиент: ([u8; 4], u16) = ([192, 0, 2, 10], 41000);
            let сервер: ([u8; 4], u16) = ([198, 51, 100, 20], 443);
            let mut client_hello = vec![0x16, 0x03, 0x03, 0, 47, 1, 0, 0, 43, 0x03, 0x03];
            client_hello.extend_from_slice(&[0; 32]);
            client_hello.extend_from_slice(&[0, 0, 2, 0x13, 1, 1, 0, 0, 0]);

            let mut план = super::Plan::default();
            план.transport = 6;
            план.proto = 1;
            план.guards = r2o_core::plan::GUARD_RST_ALIEN;
            let mut sessions = TcpSessions::default();
            let mut journal = R2oFlowJournal::with_capacity(4).unwrap();
            let nonce = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let directory = std::env::temp_dir().join(format!("r2o-rst-cut-{nonce}"));
            std::fs::create_dir(&directory).unwrap();
            let control_path = directory.join("datapath.sock");
            let mut control = Some(ControlServer::open(&control_path, u16::MAX as u32).unwrap());
            let mut controller = UnixStream::connect(&control_path).unwrap();
            let origin = Instant::now();
            control.as_mut().unwrap().poll().unwrap();
            assert_eq!(
                r2o_core::control::decode_greeting(
                    &r2o_core::control::read_frame(&mut controller).unwrap()
                )
                .unwrap()
                .version,
                r2o_core::control::PROTOCOL_VERSION
            );
            for packet in [
                tcp_journal_packet(клиент, сервер, 0x02, 64, 700, 0, &[]),
                tcp_journal_packet(сервер, клиент, 0x12, 124, 900, 701, &[]),
                tcp_journal_packet(клиент, сервер, 0x18, 64, 701, 901, &client_hello),
            ] {
                super::decide_with_tcp_session(
                    &mut sessions,
                    &план,
                    &packet,
                    &mut control,
                    &mut journal,
                    &origin,
                );
            }
            let mut ключ = [0; r2o_core::control::KEY_LEN];
            ключ[0] = 4;
            ключ[1..5].copy_from_slice(&клиент.0);
            ключ[17..21].copy_from_slice(&сервер.0);
            ключ[33..35].copy_from_slice(&клиент.1.to_be_bytes());
            ключ[35..37].copy_from_slice(&сервер.1.to_be_bytes());
            ключ[37] = 6;
            sessions.mark_plan_done(&ключ);

            let mut сброс = tcp_journal_packet(сервер, клиент, 0x14, 127, 901, 701, &[]);
            сброс[4..6].copy_from_slice(&900_u16.to_be_bytes());
            assert_eq!(
                super::decide_with_tcp_session(
                    &mut sessions,
                    &план,
                    &сброс,
                    &mut control,
                    &mut journal,
                    &origin,
                ),
                super::PacketDecision::Drop,
            );
            let signal = loop {
                let frame = r2o_core::control::read_frame(&mut controller).unwrap();
                if frame.kind == r2o_core::control::EVENT_R2O_TCP_RST_CUT {
                    break frame;
                }
            };
            assert_eq!(
                r2o_core::control::decode_r2o_tcp_rst_cut_signal(&signal).unwrap(),
                R2oTcpRstCutSignalEvent {
                    key: ключ,
                    client_is_low: true,
                    ttl: 127,
                    reference_ttl: 124,
                    traffic_class: 0,
                    ip_id: 900,
                }
            );
            assert_eq!(journal.count(), 1);
            let запись = journal.get(0).unwrap();
            assert_eq!(
                запись.kind,
                r2o_datapath::flow_journal::R2oFlowJournalKind::R2oTcpRstCut
            );
            assert_eq!(запись.code, 4);
            assert_eq!(запись.ttl, 127);
            assert_eq!(запись.reference_ttl, 124);
            assert_eq!(запись.planned, 1);
            assert_eq!(запись.client_is_low, Some(true));
            assert_eq!(запись.kind.russian_name(), "чужой RST TCP снят защитой");
            let кадр = запись.to_event_frame().unwrap();
            let mut декодировано =
                r2o_datapath::flow_journal::R2oFlowJournalEntry::from_event_frame(&кадр).unwrap();
            декодировано.note = запись.note;
            assert_eq!(декодировано, *запись);

            super::decide_with_tcp_session(
                &mut sessions,
                &план,
                &сброс,
                &mut control,
                &mut journal,
                &origin,
            );
            assert_eq!(
                journal.count(),
                1,
                "повтор снятого RST не создаёт запись снова"
            );
            drop(control);
            drop(controller);
            std::fs::remove_dir_all(directory).unwrap();
        }

        #[test]
        fn r2o_передаёт_ранний_rst_в_общий_журнал() {
            let клиент: ([u8; 4], u16) = ([192, 0, 2, 10], 41000);
            let сервер: ([u8; 4], u16) = ([198, 51, 100, 20], 443);
            let mut sni = Vec::new();
            sni.extend_from_slice(&15_u16.to_be_bytes());
            sni.push(0);
            sni.extend_from_slice(&12_u16.to_be_bytes());
            sni.extend_from_slice(b"example.test");
            let mut extensions = Vec::new();
            extensions.extend_from_slice(&0_u16.to_be_bytes());
            extensions.extend_from_slice(&(sni.len() as u16).to_be_bytes());
            extensions.extend_from_slice(&sni);
            let mut body = vec![0x03, 0x03];
            body.extend_from_slice(&[0; 32]);
            body.extend_from_slice(&[0, 0, 2, 0x13, 1, 1, 0]);
            body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
            body.extend_from_slice(&extensions);
            let mut handshake = vec![1];
            handshake.extend_from_slice(&[
                ((body.len() >> 16) & 0xff) as u8,
                ((body.len() >> 8) & 0xff) as u8,
                (body.len() & 0xff) as u8,
            ]);
            handshake.extend_from_slice(&body);
            let mut client_hello = vec![0x16, 0x03, 0x03];
            client_hello.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
            client_hello.extend_from_slice(&handshake);
            let mut sessions = TcpSessions::default();
            let mut journal = R2oFlowJournal::with_capacity(4).unwrap();
            let mut control = None;
            let origin = Instant::now();
            for packet in [
                tcp_journal_packet(клиент, сервер, 0x02, 64, 700, 0, &[]),
                tcp_journal_packet(сервер, клиент, 0x12, 124, 900, 701, &[]),
                tcp_journal_packet(клиент, сервер, 0x18, 64, 701, 901, &client_hello),
            ] {
                super::decide_with_tcp_session(
                    &mut sessions,
                    &super::Plan::default(),
                    &packet,
                    &mut control,
                    &mut journal,
                    &origin,
                );
            }

            let mut сброс = tcp_journal_packet(сервер, клиент, 0x14, 127, 901, 701, &[]);
            сброс[1] = 0x2e;
            сброс[4..6].copy_from_slice(&0x5a17_u16.to_be_bytes());
            assert_eq!(
                super::decide_with_tcp_session(
                    &mut sessions,
                    &super::Plan::default(),
                    &сброс,
                    &mut control,
                    &mut journal,
                    &origin,
                ),
                super::PacketDecision::Accept,
            );

            assert_eq!(journal.count(), 1);
            let entry = journal.get(0).unwrap();
            assert_eq!(
                entry.kind,
                r2o_datapath::flow_journal::R2oFlowJournalKind::R2oTcpRst
            );
            assert_eq!(entry.code, 1);
            assert_eq!(entry.ttl, 127);
            assert_eq!(entry.reference_ttl, 124);
            assert_eq!(entry.tos, 0x2e);
            assert_eq!(entry.ip_id, 0x5a17);
            assert!(!entry.server_hello);
            assert_eq!(entry.planned, 2);
            assert_eq!(entry.client_shape, r2o_core::control::SHAPE_LEGACY);
            assert_eq!(entry.client_is_low, Some(true));
            let mut декодировано =
                r2o_datapath::flow_journal::R2oFlowJournalEntry::from_event_frame(
                    &entry.to_event_frame().unwrap(),
                )
                .unwrap();
            декодировано.note = entry.note;
            assert_eq!(декодировано, *entry);
            println!(
                "R2O_DIFF code={} ttl={} ref={} tos={} ipid={} planned={} shape={} client_is_low={}",
                entry.code,
                entry.ttl,
                entry.reference_ttl,
                entry.tos,
                entry.ip_id,
                entry.planned,
                entry.client_shape,
                u8::from(entry.client_is_low.unwrap_or_default()),
            );
        }

        #[test]
        fn udp_plan_already_applied_skips_second_initial_and_quic_accessors_match() {
            use r2o_core::control::{COMMAND_SET_NAME, Frame, SHAPE_QUIC};
            use r2o_datapath::control::NamePlans;
            use r2o_datapath::engine::{TcpSessions, decide_with_session};
            use r2o_datapath::r2o_quic::R2oQuicSessions;
            use r2o_datapath::r2o_udp_sessions::R2oUdpSessions;

            fn udp_packet(payload: &[u8]) -> Vec<u8> {
                let mut packet = vec![0; 28 + payload.len()];
                let length = packet.len() as u16;
                packet[0] = 0x45;
                packet[2..4].copy_from_slice(&length.to_be_bytes());
                packet[8] = 64;
                packet[9] = 17;
                packet[12..16].copy_from_slice(&[192, 0, 2, 10]);
                packet[16..20].copy_from_slice(&[198, 51, 100, 20]);
                packet[20..22].copy_from_slice(&53_123_u16.to_be_bytes());
                packet[22..24].copy_from_slice(&443_u16.to_be_bytes());
                packet[24..26].copy_from_slice(&(8_u16 + payload.len() as u16).to_be_bytes());
                packet[28..].copy_from_slice(payload);
                packet
            }

            let mut records = Vec::new();
            records.extend_from_slice(b"D2KP");
            records.extend_from_slice(&1_u16.to_be_bytes());
            records.extend_from_slice(&10_u16.to_be_bytes());
            records.extend_from_slice(&0_u16.to_be_bytes());
            records.extend_from_slice(&3_u16.to_be_bytes());
            records.extend_from_slice(&[0x00, 0x01, 0x00, 0x10]);
            records.extend_from_slice(&[0x51; 16]);
            records.extend_from_slice(&[0x00, 0x02, 0x00, 0x02, 17, 2]);
            records.extend_from_slice(&[0x01, 0x0f, 0x00, 0x01, 0x01]);
            let mut body = vec![b"example.com".len() as u8];
            body.extend_from_slice(b"example.com");
            body.extend_from_slice(&[SHAPE_QUIC, 4]);
            body.extend_from_slice(&records);
            let mut plans = NamePlans::with_capacity(8);
            assert!(
                plans
                    .handle(&Frame {
                        kind: COMMAND_SET_NAME,
                        body,
                    })
                    .ok
            );

            let initial = include_bytes!("../../r2o-core/tests/fixtures/quic_v1_initial.bin");
            let packet = udp_packet(initial);
            let mut udp = R2oUdpSessions::new().unwrap();
            let mut quic = R2oQuicSessions::default();
            assert!(udp.r2o_observe_packet_at_hook(
                &packet,
                Instant::now(),
                Some(r2o_datapath::netlink::R2O_NF_INET_POST_ROUTING),
            ));
            let hello = quic
                .capture_hello_at_hook(
                    &packet,
                    Some(r2o_datapath::netlink::R2O_NF_INET_POST_ROUTING),
                )
                .expect("QUIC hello");
            assert_eq!(hello.host, b"example.com");
            assert!(udp.r2o_mark_hello_seen(&packet, true));
            assert_eq!(quic.r2o_init_ring_done(), 1);
            assert_eq!(quic.r2o_qsnap_done(), 1);
            assert_eq!(quic.r2o_quic_name(), 1);
            let selected = plans
                .select_with_quic_host_at_hook_probe(
                    &packet,
                    Some(hello.host.as_slice()),
                    None,
                    false,
                )
                .expect("QUIC plan");
            assert!(!udp.r2o_skip_plan_applied(&packet));
            let mut tcp_sessions = TcpSessions::default();
            let decision = super::r2o_udp_decide_once_mode(
                &mut udp,
                &mut quic,
                selected,
                &packet,
                false,
                None,
                false,
                || decide_with_session(&mut tcp_sessions, selected, &packet),
            );
            assert!(matches!(
                decision,
                r2o_datapath::engine::PacketDecision::Transmit { .. }
                    | r2o_datapath::engine::PacketDecision::Replace(_)
            ));
            assert!(udp.r2o_skip_plan_applied(&packet));
            let first_sends_left = udp.r2o_sends_left_for_packet(&packet);
            let second_sends_left = first_sends_left;
            let second_skip = udp
                .r2o_second_hello_skip_note(&packet)
                .expect("C saw_hello && plan_done");
            let second = super::r2o_udp_decide_once_mode(
                &mut udp,
                &mut quic,
                selected,
                &packet,
                false,
                Some(second_skip),
                false,
                || panic!("второй Initial не должен доходить до decide"),
            );
            assert_eq!(
                second,
                r2o_datapath::engine::PacketDecision::SkippedUdp {
                    note: "поток уже показывал приветствие"
                }
            );

            let n1 = match &decision {
                r2o_datapath::engine::PacketDecision::Transmit { packets, .. } => packets.len(),
                r2o_datapath::engine::PacketDecision::Replace(_) => 1,
                _ => 0,
            };
            // C `out->verdict`: Replace всегда снимает оригинал (его байты
            // ушли нашей посылкой), Transmit — по судьбе плана.
            let first_verdict = match &decision {
                r2o_datapath::engine::PacketDecision::Transmit { fate, .. } => {
                    u8::from(*fate == r2o_core::plan::OriginalFate::Drop)
                }
                r2o_datapath::engine::PacketDecision::Replace(_) => 1,
                _ => 0,
            };
            let mut output = format!(
                "Q1 planned-named first applied=1 skip=0 skipped=\"\" n={n1} plan_done=1 sends_left={first_sends_left} ring={} ring_live={} qsnap={} quic_name=\"example.com\" shape_miss={} verdict={first_verdict}\n",
                quic.r2o_init_ring_done(),
                quic.r2o_init_ring_len(),
                quic.r2o_qsnap_done(),
                u8::from(quic.r2o_last_quic_shape_miss())
            );
            output.push_str(&format!(
                "Q1 planned-named second applied=0 skip=1 skipped=\"поток уже показывал приветствие\" n=0 plan_done=1 sends_left={second_sends_left} ring={} ring_live={} qsnap={} quic_name=\"\" shape_miss={} verdict=0\n",
                quic.r2o_init_ring_done(),
                quic.r2o_init_ring_len(),
                quic.r2o_qsnap_done(),
                u8::from(quic.r2o_last_quic_shape_miss())
            ));

            let unnamed =
                include_bytes!("../../r2o-core/tests/fixtures/quic_v1_initial_no_sni.bin");
            let mut empty_udp = R2oUdpSessions::new().unwrap();
            let mut empty_quic = R2oQuicSessions::default();
            let empty_packet = udp_packet(unnamed);
            let hook = r2o_datapath::netlink::R2O_NF_INET_POST_ROUTING;
            assert!(empty_udp.r2o_observe_packet_at_hook(
                &empty_packet,
                Instant::now(),
                Some(hook)
            ));
            empty_quic.r2o_clear_quic_audit();
            assert!(
                empty_quic
                    .capture_hello_at_hook(&empty_packet, Some(hook))
                    .is_some()
            );
            for index in 0..2 {
                let suffix = if index == 0 { "first" } else { "second" };
                output.push_str(&format!(
                    "Q2 empty-name {suffix} applied=0 skip=1 skipped=\"плана для этой цели нет\" n=0 plan_done=0 sends_left=0 ring={} ring_live={} qsnap={} quic_name=\"{}\" shape_miss={} verdict=0\n",
                    empty_quic.r2o_init_ring_done(),
                    empty_quic.r2o_init_ring_len(),
                    empty_quic.r2o_qsnap_done(),
                    String::from_utf8_lossy(empty_quic.r2o_last_quic_name()),
                    u8::from(empty_quic.r2o_last_quic_shape_miss())
                ));
            }

            let mut named_udp = R2oUdpSessions::new().unwrap();
            let mut named_quic = R2oQuicSessions::default();
            let named_packet = udp_packet(initial);
            assert!(named_udp.r2o_observe_packet_at_hook(
                &named_packet,
                Instant::now(),
                Some(hook)
            ));
            named_quic.r2o_clear_quic_audit();
            assert!(
                named_quic
                    .capture_hello_at_hook(&named_packet, Some(hook))
                    .is_some()
            );
            for index in 0..2 {
                let suffix = if index == 0 { "first" } else { "second" };
                output.push_str(&format!(
                    "Q3 named-no-plan {suffix} applied=0 skip=1 skipped=\"плана для этой цели нет\" n=0 plan_done=0 sends_left=0 ring={} ring_live={} qsnap={} quic_name=\"{}\" shape_miss={} verdict=0\n",
                    named_quic.r2o_init_ring_done(),
                    named_quic.r2o_init_ring_len(),
                    named_quic.r2o_qsnap_done(),
                    String::from_utf8_lossy(named_quic.r2o_last_quic_name()),
                    u8::from(named_quic.r2o_last_quic_shape_miss())
                ));
            }
            if let Ok(path) = std::env::var("R2O_QUIC_STATEFUL_DIFF_OUTPUT") {
                std::fs::write(path, output).unwrap();
            }
        }

        #[test]
        fn r2o_передаёт_первый_udp_ответ_из_runtime_в_общий_журнал() {
            fn пакет_udp(
                source: ([u8; 4], u16),
                destination: ([u8; 4], u16),
                payload: &[u8],
            ) -> Vec<u8> {
                let mut packet = vec![0; 28 + payload.len()];
                let packet_len = packet.len() as u16;
                packet[0] = 0x45;
                packet[2..4].copy_from_slice(&packet_len.to_be_bytes());
                packet[8] = 64;
                packet[9] = 17;
                packet[12..16].copy_from_slice(&source.0);
                packet[16..20].copy_from_slice(&destination.0);
                packet[20..22].copy_from_slice(&source.1.to_be_bytes());
                packet[22..24].copy_from_slice(&destination.1.to_be_bytes());
                packet[24..26].copy_from_slice(&(8_u16 + payload.len() as u16).to_be_bytes());
                packet[28..].copy_from_slice(payload);
                packet
            }

            let initial = include_bytes!("../../r2o-core/tests/fixtures/quic_v1_initial.bin");
            let client: ([u8; 4], u16) = ([192, 0, 2, 10], 53_123);
            let server: ([u8; 4], u16) = ([198, 51, 100, 20], 443);
            let start = Instant::now();
            let mut sessions = R2oQuicSessions::default();
            let mut journal = R2oFlowJournal::with_capacity(4).unwrap();
            let mut initial_packet = пакет_udp(client, server, initial);

            observe_quic_packet(
                &mut sessions,
                &initial_packet,
                start,
                None,
                &mut journal,
                &start,
            );
            assert_eq!(journal.count(), 0);

            let reply = пакет_udp(server, client, b"reply");
            observe_quic_packet(
                &mut sessions,
                &reply,
                start + std::time::Duration::from_millis(100),
                None,
                &mut journal,
                &start,
            );
            assert_eq!(journal.count(), 1);
            let first_reply = journal.get(0).unwrap();
            assert_eq!(first_reply.key[37], 17);
            assert_eq!(&first_reply.key[1..5], &client.0);
            assert_eq!(&first_reply.key[17..21], &server.0);
            assert_eq!(
                first_reply.kind,
                r2o_datapath::flow_journal::R2oFlowJournalKind::Exchange
            );
            assert_eq!(first_reply.code, 0);
            assert_eq!(first_reply.num, 5);

            let later_reply = пакет_udp(server, client, b"later");
            observe_quic_packet(
                &mut sessions,
                &later_reply,
                start + std::time::Duration::from_millis(200),
                None,
                &mut journal,
                &start,
            );
            assert_eq!(journal.count(), 1);

            let second_client: ([u8; 4], u16) = ([192, 0, 2, 11], 53_124);
            initial_packet = пакет_udp(second_client, server, initial);
            observe_quic_packet(
                &mut sessions,
                &initial_packet,
                start + std::time::Duration::from_millis(300),
                None,
                &mut journal,
                &start,
            );
            let empty_reply = пакет_udp(server, second_client, &[]);
            observe_quic_packet(
                &mut sessions,
                &empty_reply,
                start + std::time::Duration::from_millis(400),
                None,
                &mut journal,
                &start,
            );
            assert_eq!(journal.count(), 2);
            assert_eq!(journal.get(1).unwrap().num, 0);
        }

        #[test]
        fn r2o_передаёт_stun_подтверждение_transaction_id_в_общий_журнал() {
            fn пакет_udp(
                source: ([u8; 4], u16),
                destination: ([u8; 4], u16),
                payload: &[u8],
            ) -> Vec<u8> {
                let mut packet = vec![0; 28 + payload.len()];
                let packet_len = packet.len() as u16;
                packet[0] = 0x45;
                packet[2..4].copy_from_slice(&packet_len.to_be_bytes());
                packet[8] = 64;
                packet[9] = 17;
                packet[12..16].copy_from_slice(&source.0);
                packet[16..20].copy_from_slice(&destination.0);
                packet[20..22].copy_from_slice(&source.1.to_be_bytes());
                packet[22..24].copy_from_slice(&destination.1.to_be_bytes());
                packet[24..26].copy_from_slice(&(8_u16 + payload.len() as u16).to_be_bytes());
                packet[28..].copy_from_slice(payload);
                packet
            }

            let client = ([192, 0, 2, 10], 53_123);
            let server = ([198, 51, 100, 20], 3478);
            let transaction_id = [8; 12];
            let request = binding_request(transaction_id);
            let mut response = [0; 20];
            response[..8].copy_from_slice(&[0x01, 0x01, 0, 0, 0x21, 0x12, 0xa4, 0x42]);
            response[8..].copy_from_slice(&transaction_id);
            let start = Instant::now();
            let mut sessions = R2oUdpSessions::new().unwrap();
            let mut journal = R2oFlowJournal::with_capacity(4).unwrap();
            let request_packet = пакет_udp(client, server, &request);
            assert!(udp_packet_admitted(&mut sessions, &request_packet, start));
            observe_stun_packet(
                &mut sessions,
                &request_packet,
                start,
                Some(R2O_NF_INET_POST_ROUTING),
                &mut journal,
                &start,
            );

            let response_packet = пакет_udp(server, client, &response);
            assert!(udp_packet_admitted(
                &mut sessions,
                &response_packet,
                start + Duration::from_millis(20),
            ));
            observe_stun_packet(
                &mut sessions,
                &response_packet,
                start + Duration::from_millis(20),
                Some(R2O_NF_INET_FORWARD),
                &mut journal,
                &start,
            );

            let event = journal.get(0).unwrap();
            assert_eq!(
                event.kind,
                r2o_datapath::flow_journal::R2oFlowJournalKind::Exchange
            );
            assert_eq!(event.code, 2);
            assert_eq!(event.num, response.len() as u32);
            assert_eq!(&event.key[1..5], &client.0);
            assert_eq!(&event.key[17..21], &server.0);
        }

        #[test]
        fn observe_mode_is_explicit_and_rejects_unknown_values() {
            let options = parse_options(&[
                "--queue".into(),
                "2000".into(),
                "--mode".into(),
                "observe".into(),
            ])
            .unwrap();
            assert_eq!(options.mode, RuntimeMode::Observe);
            assert_eq!(load_plan(&options).unwrap(), super::Plan::default());

            assert!(
                parse_options(&[
                    "--queue".into(),
                    "2000".into(),
                    "--mode".into(),
                    "disabled".into(),
                ])
                .is_err()
            );
        }

        #[test]
        fn raw_socket_is_opened_only_for_transmit_plans_or_control() {
            let tcp_plan = super::Plan {
                transport: 6,
                ..super::Plan::default()
            };
            let fragment_plan = super::Plan {
                transport: 17,
                proto: r2o_core::plan::PROTO_QUIC,
                ipfrag: 1,
                ..super::Plan::default()
            };
            let clearance_plan = super::Plan {
                minexec: 10,
                transport: 17,
                proto: r2o_core::plan::PROTO_QUIC,
                payloads: vec![r2o_core::plan::Payload {
                    id: 1,
                    bytes: vec![0; 16],
                }],
                fakes: vec![r2o_core::plan::Fake {
                    payload_id: 1,
                    poison_id: 0,
                    repeats: 1,
                    placement: 0,
                    gap_us: 0,
                    tls_mod: 0,
                }],
                ..super::Plan::default()
            };
            let ttl_plan = super::Plan {
                minexec: 10,
                transport: 17,
                proto: r2o_core::plan::PROTO_QUIC,
                payloads: vec![r2o_core::plan::Payload {
                    id: 1,
                    bytes: r2o_core::plan::R2O_QUIC_TTL_PROBE_PAYLOAD.to_vec(),
                }],
                poisons: vec![r2o_core::plan::Poison {
                    id: 1,
                    ttl: 3,
                    flags: 0,
                    seq_shift: 0,
                    dataofs: None,
                    tcp_flags: None,
                    ack: None,
                    ack_corrupt: false,
                    ip_len: None,
                    tcp_window: None,
                    autottl: None,
                }],
                fakes: vec![r2o_core::plan::Fake {
                    payload_id: 1,
                    poison_id: 1,
                    repeats: 2,
                    placement: 0,
                    gap_us: 0,
                    tls_mod: 0,
                }],
                ..super::Plan::default()
            };
            let fake_plan = super::Plan {
                minexec: 10,
                transport: 17,
                proto: r2o_core::plan::PROTO_QUIC,
                payloads: vec![r2o_core::plan::Payload {
                    id: 1,
                    bytes: vec![1],
                }],
                fakes: vec![r2o_core::plan::Fake {
                    payload_id: 1,
                    poison_id: 0,
                    repeats: 1,
                    placement: 0,
                    gap_us: 0,
                    tls_mod: 0,
                }],
                ..super::Plan::default()
            };
            for plan in [
                &tcp_plan,
                &fragment_plan,
                &clearance_plan,
                &ttl_plan,
                &fake_plan,
            ] {
                assert!(!needs_raw_socket(RuntimeMode::Observe, plan, false));
                assert!(needs_raw_socket(RuntimeMode::Apply, plan, false));
            }
            assert!(!needs_raw_socket(
                RuntimeMode::Observe,
                &super::Plan::default(),
                true
            ));
            assert!(needs_raw_socket(
                RuntimeMode::Apply,
                &super::Plan::default(),
                true
            ));
        }

        #[test]
        fn controller_only_mode_rejects_missing_control_and_explicit_plan() {
            assert!(
                parse_options(&["--controller-only".into(), "--queue".into(), "2000".into()])
                    .is_err()
            );
            assert!(
                parse_options(&[
                    "--controller-only".into(),
                    "--control".into(),
                    "/tmp/r2o-datapath.sock".into(),
                    "--queue".into(),
                    "2000".into(),
                    "--plan".into(),
                    "/tmp/plan.r2op".into(),
                ])
                .is_err()
            );
        }

        #[test]
        fn failed_drop_after_payload_send_never_accepts_original() {
            let mut verdicts = Vec::new();
            let result = release_with(17, OriginalFate::Drop, true, |_, action| {
                verdicts.push(action);
                Err(io::Error::other("netlink failure"))
            });

            assert!(result.is_err());
            assert_eq!(verdicts, [NF_DROP]);
        }

        #[test]
        fn failed_drop_before_payload_send_keeps_fail_open_fallback() {
            let mut verdicts = Vec::new();
            let result = release_with(17, OriginalFate::Drop, false, |_, action| {
                verdicts.push(action);
                if action == NF_DROP {
                    Err(io::Error::other("netlink failure"))
                } else {
                    Ok(())
                }
            });

            assert!(result.is_ok());
            assert_eq!(verdicts, [NF_DROP, NF_ACCEPT]);
        }

        #[test]
        fn grouped_release_attempts_every_id_and_falls_back_per_packet() {
            let mut verdicts = Vec::new();
            let result =
                release_many_with(&[17, 18, 19], OriginalFate::Drop, false, |id, action| {
                    verdicts.push((id, action));
                    if action == NF_DROP {
                        Err(io::Error::other("netlink failure"))
                    } else {
                        Ok(())
                    }
                });

            assert!(result.is_ok());
            assert_eq!(
                verdicts,
                [
                    (17, NF_DROP),
                    (17, NF_ACCEPT),
                    (18, NF_DROP),
                    (18, NF_ACCEPT),
                    (19, NF_DROP),
                    (19, NF_ACCEPT),
                ]
            );
        }

        #[test]
        fn grouped_release_never_accepts_after_payload_was_sent() {
            let mut verdicts = Vec::new();
            let result = release_many_with(&[21, 22], OriginalFate::Drop, true, |id, action| {
                verdicts.push((id, action));
                Err(io::Error::other("netlink failure"))
            });

            assert!(result.is_err());
            assert_eq!(verdicts, [(21, NF_DROP), (22, NF_DROP)]);
        }

        #[test]
        fn both_mode_builds_independent_family_argument_sets() {
            let arguments: Vec<String> = [
                "--both",
                "--queue4",
                "2000",
                "--queue6",
                "2001",
                "--control4",
                "/run/dp4.sock",
                "--control6",
                "/run/dp6.sock",
                "--mode",
                "apply",
                "--mark",
                "45",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect();
            let jobs = r2o_both_family_arguments(&arguments).unwrap();
            assert_eq!(jobs.len(), 2);
            assert_eq!(jobs[0].0, "IPv4");
            assert!(
                jobs[0]
                    .1
                    .windows(2)
                    .any(|pair| pair == ["--family", "ipv4"])
            );
            assert!(jobs[0].1.windows(2).any(|pair| pair == ["--queue", "2000"]));
            assert!(
                jobs[0]
                    .1
                    .windows(2)
                    .any(|pair| pair == ["--control", "/run/dp4.sock"])
            );
            assert_eq!(jobs[1].0, "IPv6");
            assert!(
                jobs[1]
                    .1
                    .windows(2)
                    .any(|pair| pair == ["--family", "ipv6"])
            );
            assert!(jobs[1].1.windows(2).any(|pair| pair == ["--queue", "2001"]));
            assert!(
                jobs[1]
                    .1
                    .windows(2)
                    .any(|pair| pair == ["--control", "/run/dp6.sock"])
            );
        }

        #[test]
        fn both_mode_allows_ipv4_only_and_rejects_single_family_flags() {
            let ipv4_only: Vec<String> = ["--both", "--queue4", "2000"]
                .into_iter()
                .map(str::to_owned)
                .collect();
            let jobs = r2o_both_family_arguments(&ipv4_only).unwrap();
            assert_eq!(jobs.len(), 1);
            assert_eq!(jobs[0].0, "IPv4");

            for option in ["--queue", "--family", "--control"] {
                let arguments: Vec<String> = ["--both", option, "2000"]
                    .into_iter()
                    .map(str::to_owned)
                    .collect();
                assert!(r2o_both_family_arguments(&arguments).is_err());
            }
        }

        #[test]
        fn proto_name_matches_c() {
            assert_eq!(super::proto_name(6), "tcp");
            assert_eq!(super::proto_name(17), "udp");
            assert_eq!(super::proto_name(0), "?");
            assert_eq!(super::proto_name(1), "?");
        }

        #[test]
        fn refuse_of_errno_matches_c() {
            let too_long = std::io::Error::from_raw_os_error(libc::EMSGSIZE);
            assert_eq!(
                super::refuse_of_errno(&too_long),
                r2o_datapath::flow_journal::R2O_JOURNAL_REFUSE_TOO_LONG
            );
            let send = std::io::Error::from_raw_os_error(libc::EIO);
            assert_eq!(
                super::refuse_of_errno(&send),
                r2o_datapath::flow_journal::R2O_JOURNAL_REFUSE_SEND
            );
        }

        #[test]
        fn refuse_coded_silent_for_probe_none_like_c() {
            use r2o_datapath::flow_journal::{
                R2O_JOURNAL_REFUSE_NONE, R2O_JOURNAL_REFUSE_TOO_LONG, R2oFlowJournal,
            };

            let mut key = [0_u8; r2o_core::control::KEY_LEN];
            key[0] = 4;
            key[1..5].copy_from_slice(&[192, 0, 2, 10]);
            key[17..21].copy_from_slice(&[198, 51, 100, 20]);
            key[33..35].copy_from_slice(&41000_u16.to_be_bytes());
            key[35..37].copy_from_slice(&443_u16.to_be_bytes());
            key[37] = 6;
            let event = |code| super::RefusedEvent {
                key,
                code,
                plan_id: [0; 16],
                trial_id: [0; 16],
                client_shape: None,
                execution_id: None,
                binding: None,
            };
            let mut control: Option<super::ControlServer> = None;
            let mut journal = R2oFlowJournal::with_capacity(4).unwrap();

            super::r2o_refuse_coded(
                &mut control,
                &mut journal,
                1,
                &event(R2O_JOURNAL_REFUSE_NONE),
                Some("плана для этой цели нет"),
                true,
            );
            assert_eq!(journal.count(), 0, "проба с NONE молчит, как C");

            super::r2o_refuse_coded(
                &mut control,
                &mut journal,
                2,
                &event(R2O_JOURNAL_REFUSE_TOO_LONG),
                Some("слишком длинный"),
                true,
            );
            assert_eq!(journal.count(), 1, "другой код пробы пишется");

            super::r2o_refuse_coded(
                &mut control,
                &mut journal,
                3,
                &event(R2O_JOURNAL_REFUSE_NONE),
                Some("плана для этой цели нет"),
                false,
            );
            assert_eq!(journal.count(), 2, "обычный поток с NONE пишется");
            assert_eq!(journal.get(1).unwrap().code, R2O_JOURNAL_REFUSE_NONE);
            assert_eq!(
                journal.get(1).unwrap().note.as_deref(),
                Some("плана для этой цели нет")
            );
        }

        #[test]
        fn note_unassembled_пишет_отказы_http_и_tls_как_c() {
            use r2o_datapath::flow_journal::{
                R2O_JOURNAL_REFUSE_NONE, R2oFlowJournal, R2oFlowJournalKind,
            };
            use r2o_datapath::hold::{R2oIncompleteCaptureDiagnostic, R2oIncompleteCaptureKind};

            let flow = r2o_datapath::capture::TcpFlowKey {
                low_address: r2o_core::addr::Address::parse("192.0.2.10").unwrap(),
                high_address: r2o_core::addr::Address::parse("198.51.100.20").unwrap(),
                low_port: 41000,
                high_port: 443,
            };
            let mut holding = super::HoldTable::default();
            holding.r2o_test_push_incomplete_diagnostic(R2oIncompleteCaptureDiagnostic {
                flow,
                kind: R2oIncompleteCaptureKind::Tls,
                captured_bytes: 40,
                declared_record_bytes: Some(1200),
            });
            holding.r2o_test_push_incomplete_diagnostic(R2oIncompleteCaptureDiagnostic {
                flow,
                kind: R2oIncompleteCaptureKind::Http,
                captured_bytes: 12,
                declared_record_bytes: None,
            });

            let sessions = super::TcpSessions::default();
            let mut control: Option<super::ControlServer> = None;
            let mut journal = R2oFlowJournal::with_capacity(4).unwrap();
            super::r2o_report_incomplete_captures(
                &mut holding,
                &sessions,
                &mut control,
                &mut journal,
                &std::time::Instant::now(),
            );

            assert_eq!(journal.count(), 2);
            let tls = journal.get(0).unwrap();
            assert_eq!(tls.kind, R2oFlowJournalKind::PlanRefused);
            assert_eq!(tls.code, R2O_JOURNAL_REFUSE_NONE);
            assert_eq!(
                tls.note.as_deref(),
                Some("составное приветствие не собралось — план не применён к его пакетам")
            );
            assert_eq!(tls.key, flow.wire_key());
            assert_eq!(tls.plan_id, [0; 16]);
            assert_eq!(tls.trial_id, [0; 16]);

            let http = journal.get(1).unwrap();
            assert_eq!(
                http.note.as_deref(),
                Some("HTTP: составной запрос отпущен — граница не доказана")
            );
            assert_eq!(http.code, R2O_JOURNAL_REFUSE_NONE);
            assert!(holding.r2o_take_incomplete_diagnostics().is_empty());
        }

        #[test]
        fn on_signal_ставит_stop_как_c() {
            use std::sync::atomic::Ordering;

            super::STOP.store(false, Ordering::Relaxed);
            super::request_stop(libc::SIGTERM);
            assert!(super::STOP.load(Ordering::Relaxed));
            // Повторный сигнал оставляет флаг взведённым (C `stop_flag=1`).
            super::request_stop(libc::SIGINT);
            assert!(super::STOP.load(Ordering::Relaxed));
            super::STOP.store(false, Ordering::Relaxed);
        }

        #[test]
        fn resend_originals_считает_ошибки_и_пробует_все_как_c() {
            let originals = vec![b"a".to_vec(), b"b".to_vec(), b"c".to_vec()];
            let mut attempted = Vec::new();
            let failed = super::r2o_resend_originals_with(&originals, |packet| {
                attempted.push(packet.to_vec());
                if packet == b"b" {
                    Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe))
                } else {
                    Ok(())
                }
            });
            assert_eq!(failed, 1);
            assert_eq!(attempted, originals, "C пробует каждый оригинал");

            let empty: Vec<Vec<u8>> = Vec::new();
            assert_eq!(
                super::r2o_resend_originals_with(&empty, |_| {
                    panic!("пустой список не должен отправляться")
                }),
                0
            );
            // Без raw-сокета C-путь недостижим; Rust честно считает все
            // оригиналы неотправленными.
            assert_eq!(super::r2o_resend_owned_originals(None, &originals), 3);
        }

        #[test]
        fn delayed_verdict_done_повторяет_ветви_c() {
            use super::{
                OriginalFate, Plan, R2oTcpExecution, R2oUdpSessions, TcpSessions,
                r2o_delayed_verdict_done,
            };
            use r2o_datapath::engine::decide_with_session;

            let mut packet = vec![0; 28];
            packet[0] = 0x45;
            packet[2..4].copy_from_slice(&28_u16.to_be_bytes());
            packet[8] = 64;
            packet[9] = 17;
            packet[12..16].copy_from_slice(&[192, 0, 2, 10]);
            packet[16..20].copy_from_slice(&[198, 51, 100, 20]);
            packet[20..22].copy_from_slice(&50000_u16.to_be_bytes());
            packet[22..24].copy_from_slice(&443_u16.to_be_bytes());
            packet[24..26].copy_from_slice(&8_u16.to_be_bytes());
            let key = r2o_datapath::control::flow_journal_key_for_packet(&packet).unwrap();
            let execution = R2oTcpExecution { key, id: 42 };

            // token 0 (нет исполнения) — ничего не меняет, как C.
            let mut udp = R2oUdpSessions::new().unwrap();
            assert!(udp.observe_packet(&packet, Instant::now()));
            assert!(udp.r2o_mark_plan_applied(&packet));
            r2o_delayed_verdict_done(
                &mut TcpSessions::default(),
                &mut udp,
                None,
                Some(&packet),
                false,
                0,
                OriginalFate::Drop,
            );
            assert!(udp.r2o_plan_applied(&packet), "token=0 не трогает план");

            // complete=true: для UDP план уже отмечен применённым.
            r2o_delayed_verdict_done(
                &mut TcpSessions::default(),
                &mut udp,
                Some(execution),
                Some(&packet),
                true,
                2,
                OriginalFate::Drop,
            );
            assert!(udp.r2o_plan_applied(&packet));

            // incomplete + sent!=0: C exec_failed → udp_replan/повтор Initial.
            r2o_delayed_verdict_done(
                &mut TcpSessions::default(),
                &mut udp,
                Some(execution),
                Some(&packet),
                false,
                1,
                OriginalFate::Drop,
            );
            assert!(!udp.r2o_plan_applied(&packet), "потеря даёт повтор плана");

            // incomplete + sent==0: оригинал цел, план не сбрасывается.
            let mut intact = R2oUdpSessions::new().unwrap();
            assert!(intact.observe_packet(&packet, Instant::now()));
            assert!(intact.r2o_mark_plan_applied(&packet));
            r2o_delayed_verdict_done(
                &mut TcpSessions::default(),
                &mut intact,
                Some(execution),
                Some(&packet),
                false,
                0,
                OriginalFate::Drop,
            );
            assert!(intact.r2o_plan_applied(&packet));

            // TCP complete: session_sent завершает исполнение.
            let mut syn = vec![0; 40];
            syn[0] = 0x45;
            syn[2..4].copy_from_slice(&40_u16.to_be_bytes());
            syn[8] = 64;
            syn[9] = 6;
            syn[12..16].copy_from_slice(&[192, 0, 2, 10]);
            syn[16..20].copy_from_slice(&[198, 51, 100, 20]);
            syn[20..22].copy_from_slice(&41000_u16.to_be_bytes());
            syn[22..24].copy_from_slice(&443_u16.to_be_bytes());
            syn[24..28].copy_from_slice(&700_u32.to_be_bytes());
            syn[32] = 0x50;
            syn[33] = 0x02;
            let mut tcp = TcpSessions::default();
            decide_with_session(&mut tcp, &Plan::default(), &syn);
            let tcp_key = tcp.r2o_begin_execution(&syn, 43, 0, false).unwrap();
            r2o_delayed_verdict_done(
                &mut tcp,
                &mut udp,
                Some(R2oTcpExecution {
                    key: tcp_key,
                    id: 43,
                }),
                None,
                true,
                0,
                OriginalFate::Drop,
            );
            assert_eq!(tcp.session_done(), 1);

            // TCP incomplete + sent!=0 + orig_taken: порча потока.
            let mut tcp2 = TcpSessions::default();
            decide_with_session(&mut tcp2, &Plan::default(), &syn);
            let tcp_key2 = tcp2.r2o_begin_execution(&syn, 44, 0, true).unwrap();
            r2o_delayed_verdict_done(
                &mut tcp2,
                &mut udp,
                Some(R2oTcpExecution {
                    key: tcp_key2,
                    id: 44,
                }),
                None,
                false,
                1,
                OriginalFate::Drop,
            );
            assert!(tcp2.session_flow_damaged(&tcp_key2));
        }

        #[test]
        fn jrn_kind_c_names_match_donor() {
            use r2o_datapath::flow_journal::R2oFlowJournalKind as K;
            assert_eq!(K::Hello.c_name_with_name(true), "приветствие");
            assert_eq!(K::Hello.c_name_with_name(false), "приветствие без имени");
            assert_eq!(K::PlanApplied.c_name(), "план применён");
            assert_eq!(K::PlanRefused.c_name(), "план не применён");
            assert_eq!(K::Suspect.c_name(), "подозрение");
            assert_eq!(K::Exchange.c_name(), "обмен пошёл");
            assert_eq!(K::Shape.c_name(), "снята форма приветствия");
            assert_eq!(K::PlanDone.c_name(), "");
            assert_eq!(K::PlanUnsent.c_name(), "посылка не ушла");
            assert_eq!(K::PlanDamaged.c_name(), "поток испорчен");
        }

        #[test]
        fn journal_line_matches_c_print_journal_format() {
            let mut entry = r2o_datapath::flow_journal::R2oFlowJournalEntry {
                at_ns: 5_000_000,
                kind: r2o_datapath::flow_journal::R2oFlowJournalKind::PlanRefused,
                note: Some("плана для этой цели нет"),
                ..Default::default()
            };
            entry.key[0] = 4;
            entry.key[1..5].copy_from_slice(&[1, 2, 3, 4]);
            entry.key[17..21].copy_from_slice(&[5, 6, 7, 8]);
            entry.key[33..35].copy_from_slice(&7_u16.to_be_bytes());
            entry.key[35..37].copy_from_slice(&9_u16.to_be_bytes());
            entry.key[37] = 17;
            assert_eq!(
                format_journal_line_c(1_000_000, &entry),
                "       4 мс  udp 1.2.3.4:7 - 5.6.7.8:9  план не применён: плана для этой цели нет"
            );
        }

        #[test]
        fn journal_writer_uses_the_c_stdout_text_contract() {
            let mut journal = r2o_datapath::flow_journal::R2oFlowJournal::with_capacity(1).unwrap();
            let mut out = Vec::new();
            super::r2o_write_journal(&mut out, &journal, 0).unwrap();
            assert_eq!(String::from_utf8(out).unwrap(), "журнал пуст\n");

            let mut entry = r2o_datapath::flow_journal::R2oFlowJournalEntry {
                at_ns: 1_000_000,
                kind: r2o_datapath::flow_journal::R2oFlowJournalKind::Hello,
                ..Default::default()
            };
            entry.key[0] = 4;
            entry.key[37] = 6;
            journal.push(entry);
            let mut out = Vec::new();
            super::r2o_write_journal(&mut out, &journal, 0).unwrap();
            let text = String::from_utf8(out).unwrap();
            assert!(text.starts_with("--- журнал: 1 записей, затёрто 0 ---\n"));
            assert!(text.contains("tcp 0.0.0.0:0 - 0.0.0.0:0  приветствие без имени"));
        }

        #[test]
        fn journal_regression() {
            use r2o_datapath::flow_journal::{
                R2oFlowJournal, R2oFlowJournalEntry, R2oFlowJournalKind,
            };

            fn ipv4_key_6() -> [u8; r2o_core::control::KEY_LEN] {
                let mut key = [0_u8; r2o_core::control::KEY_LEN];
                key[0] = 4;
                key[1..5].copy_from_slice(&[192, 0, 2, 1]);
                key[17..21].copy_from_slice(&[198, 51, 100, 2]);
                key[33..35].copy_from_slice(&[0x1f, 0x90]);
                key[35..37].copy_from_slice(&[0x00, 0x50]);
                key[37] = 6;
                key
            }
            fn ipv4_key_17() -> [u8; r2o_core::control::KEY_LEN] {
                let mut key = ipv4_key_6();
                key[37] = 17;
                key
            }
            fn ipv6_key() -> [u8; r2o_core::control::KEY_LEN] {
                let mut key = [0_u8; r2o_core::control::KEY_LEN];
                key[0] = 6;
                let low: [u8; 16] = std::array::from_fn(|i| 0x20 + i as u8);
                let high: [u8; 16] = std::array::from_fn(|i| 0x30 + i as u8);
                key[1..17].copy_from_slice(&low);
                key[17..33].copy_from_slice(&high);
                key[33..35].copy_from_slice(&[0x1f, 0x90]);
                key[35..37].copy_from_slice(&[0x00, 0x50]);
                key[37] = 6;
                key
            }
            fn with_name(mut entry: R2oFlowJournalEntry, name: &str) -> R2oFlowJournalEntry {
                entry.name_len = name.len() as u8;
                entry.name[..name.len()].copy_from_slice(name.as_bytes());
                entry
            }

            let start = 1_000_000_000_u64;
            let mut out = Vec::new();

            let empty = R2oFlowJournal::with_capacity(2).unwrap();
            out.extend_from_slice(b"== empty ==\n");
            super::r2o_write_journal(&mut out, &empty, start).unwrap();

            let mut records = R2oFlowJournal::with_capacity(8).unwrap();
            records.push(with_name(
                R2oFlowJournalEntry {
                    at_ns: start + 500_000_000,
                    key: ipv4_key_6(),
                    kind: R2oFlowJournalKind::Hello,
                    ..Default::default()
                },
                "example.com",
            ));
            records.push(R2oFlowJournalEntry {
                at_ns: start + 1_000_000_000,
                key: ipv4_key_17(),
                kind: R2oFlowJournalKind::PlanRefused,
                note: Some("плана для этой цели нет"),
                ..Default::default()
            });
            records.push(R2oFlowJournalEntry {
                at_ns: start + 1_500_000_000,
                key: ipv6_key(),
                kind: R2oFlowJournalKind::PlanDone,
                ..Default::default()
            });
            records.push(R2oFlowJournalEntry {
                at_ns: start + 1_750_000_000,
                key: ipv4_key_6(),
                kind: R2oFlowJournalKind::Hello,
                ..Default::default()
            });
            out.extend_from_slice(b"== records ==\n");
            super::r2o_write_journal(&mut out, &records, start).unwrap();

            let mut ring = R2oFlowJournal::with_capacity(2).unwrap();
            ring.push(with_name(
                R2oFlowJournalEntry {
                    at_ns: start + 100_000_000,
                    key: ipv4_key_6(),
                    kind: R2oFlowJournalKind::Hello,
                    ..Default::default()
                },
                "example.com",
            ));
            ring.push(with_name(
                R2oFlowJournalEntry {
                    at_ns: start + 200_000_000,
                    key: ipv4_key_6(),
                    kind: R2oFlowJournalKind::PlanApplied,
                    ..Default::default()
                },
                "example.com",
            ));
            ring.push(R2oFlowJournalEntry {
                at_ns: start + 300_000_000,
                key: ipv4_key_6(),
                kind: R2oFlowJournalKind::Suspect,
                code: 1,
                ..Default::default()
            });
            out.extend_from_slice(b"== ring ==\n");
            super::r2o_write_journal(&mut out, &ring, start).unwrap();

            if let Ok(path) = std::env::var("R2O_JOURNAL_DIFF_OUTPUT") {
                std::fs::write(path, &out).unwrap();
            }
            let text = String::from_utf8(out).unwrap();
            assert!(text.contains("== records ==\n--- журнал: 4 записей, затёрто 0 ---\n"));
            assert!(text.contains("== ring ==\n--- журнал: 2 записей, затёрто 1 ---\n"));
        }

        #[test]
        fn journal_text_matches_c_print_journal_empty_and_header() {
            let empty = r2o_datapath::flow_journal::R2oFlowJournal::with_capacity(2).unwrap();
            assert_eq!(super::r2o_format_journal(&empty, 0), "журнал пуст\n");

            let mut journal = r2o_datapath::flow_journal::R2oFlowJournal::with_capacity(2).unwrap();
            journal.push(r2o_datapath::flow_journal::R2oFlowJournalEntry {
                at_ns: 1_000_000,
                kind: r2o_datapath::flow_journal::R2oFlowJournalKind::PlanDone,
                ..Default::default()
            });
            journal.push(r2o_datapath::flow_journal::R2oFlowJournalEntry {
                at_ns: 2_000_000,
                kind: r2o_datapath::flow_journal::R2oFlowJournalKind::PlanDone,
                ..Default::default()
            });
            journal.push(r2o_datapath::flow_journal::R2oFlowJournalEntry {
                at_ns: 3_000_000,
                kind: r2o_datapath::flow_journal::R2oFlowJournalKind::PlanDone,
                ..Default::default()
            });
            let text = super::r2o_format_journal(&journal, 0);
            assert!(text.starts_with("--- журнал: 2 записей, затёрто 1 ---\n"));
            assert_eq!(text.lines().count(), 3, "шапка + две строки");
        }
    }
}

#[cfg(target_os = "linux")]
fn main() {
    r2o_core::memory_diagnostics::retain_build_identity();
    if let Err(error) = app::run() {
        eprintln!("r2o-datapath: {error}");
        std::process::exit(1);
    }
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("r2o-datapath запускается только на Linux с NFQUEUE");
    std::process::exit(1);
}
