#[cfg(test)]
mod tests {
    use super::super::attach::*;
    use super::super::drain::*;
    use super::super::*;
    use gedefense_common::{
        BPF_GUARD_STATE_ABI, BPF_GUARD_STATE_ABI_SHIFT, BPF_GUARD_STATE_ARMED_SHIFT,
        BPF_GUARD_STATE_MAGIC, BPF_GUARD_STATE_MAGIC_SHIFT,
    };

    fn sample_event() -> BpfGuardEvent {
        BpfGuardEvent {
            ts_ns: 1_700_000_000_000_000_000,
            pid: 4242,
            tgid: 4241,
            uid: 1000,
            action: gedefense_common::BPF_GUARD_ACTION_OBSERVED,
            command: gedefense_common::BPF_GUARD_COMMAND_PROG_LOAD,
            prog_type: gedefense_common::BPF_GUARD_PROG_TYPE_LSM,
            reserved: 0,
            helper_mask: 0,
            helper_ids: [0; BPF_GUARD_HELPER_IDS_PER_EVENT],
            exe_dev: 0,
            exe_ino: 0,
            comm: *b"bpftool\0\0\0\0\0\0\0\0\0",
        }
    }

    #[test]
    fn state_word_carries_epoch_armed_magic_and_abi() {
        let word = encode_state_word(0xdead_beef_cafe_f00d, true, false);
        assert!(gedefense_common::bpf_guard_state_armed(word));
        assert!(!gedefense_common::bpf_guard_state_enforce(word));
        let enforced = encode_state_word(0xdead_beef_cafe_f00d, true, true);
        assert!(gedefense_common::bpf_guard_state_armed(enforced));
        assert!(gedefense_common::bpf_guard_state_enforce(enforced));
        assert_eq!((word & u64::from(u32::MAX)) as u32, 0xcafe_f00d);
        assert_eq!((word >> BPF_GUARD_STATE_ARMED_SHIFT) & 1, 1, "armed bit");
        assert_eq!(
            (word >> BPF_GUARD_STATE_MAGIC_SHIFT) & 0xff,
            u64::from(BPF_GUARD_STATE_MAGIC)
        );
        assert_eq!(
            (word >> BPF_GUARD_STATE_ABI_SHIFT) & 0xff,
            u64::from(BPF_GUARD_STATE_ABI)
        );
        assert!(!gedefense_common::bpf_guard_state_armed(encode_state_word(
            7, false, false
        )));
        assert!(!gedefense_common::bpf_guard_state_armed(0));
    }

    #[test]
    fn epoch_rendering_is_sixteen_lowercase_hex_chars() {
        let core_epoch = 0x0123_4567_89ab_cdefu64;
        assert_eq!(format!("{core_epoch:016x}"), "0123456789abcdef");
        let epoch = random_epoch();
        assert_ne!(epoch, 0);
        let rendered = format!("{epoch:016x}");
        assert_eq!(rendered.len(), 16);
        assert!(rendered
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
    }

    #[test]
    fn event_text_record_has_fifteen_bounded_fields() {
        let record = encode_event_text(&sample_event());
        assert_eq!(record.split(':').count(), 15);
        assert_eq!(
            record,
            "1700000000000000000:4242:4241:1000:1:5:29:0:0:0:0:0:0:0:627066746f6f6c"
        );
        // Worst-case 16-record batch fits the documented payload budget.
        let max_record = "18446744073709551615:4294967295:4294967295:4294967295:3:255:63:7:65535:65535:65535:65535:4294967295:18446744073709551615:00112233445566778899aabbccddeeff";
        assert!(max_record.split(':').count() == 15);
        let worst_batch =
            max_record.len() * BPF_GUARD_MAX_EVENTS_PER_DRAIN + BPF_GUARD_MAX_EVENTS_PER_DRAIN + 21;
        assert!(worst_batch <= BPF_GUARD_MAX_DRAIN_PAYLOAD_BYTES);
    }

    /// Minimal synthetic BTF image with one FUNC named `function`.
    fn synthetic_btf(function: &str) -> Vec<u8> {
        const HEADER: usize = 24;
        let strings = format!("\0{function}\0other\0");
        let func_name_off = 1u32;
        let mut types = Vec::new();
        // One FUNC type: name_off, info = kind(12) << 24, value = 0.
        types.extend_from_slice(&func_name_off.to_le_bytes());
        types.extend_from_slice(&(12u32 << 24).to_le_bytes());
        types.extend_from_slice(&0u32.to_le_bytes());
        let mut image = Vec::new();
        image.extend_from_slice(&0xeb9fu16.to_le_bytes());
        image.push(1);
        image.push(0);
        image.extend_from_slice(&(HEADER as u32).to_le_bytes());
        image.extend_from_slice(&0u32.to_le_bytes()); // type_off
        image.extend_from_slice(&(types.len() as u32).to_le_bytes());
        image.extend_from_slice(&(types.len() as u32).to_le_bytes()); // str_off
        image.extend_from_slice(&(strings.len() as u32).to_le_bytes());
        image.extend_from_slice(&types);
        image.extend_from_slice(strings.as_bytes());
        image
    }

    /// Encodes one event in the fixed 64-byte wire layout so the shared decoder
    /// can be exercised from the core side (the wire contract itself is
    /// asserted in `gedefense-common`).
    fn encode_wire(event: &BpfGuardEvent) -> [u8; gedefense_common::BPF_GUARD_EVENT_WIRE_BYTES] {
        let mut raw = [0u8; gedefense_common::BPF_GUARD_EVENT_WIRE_BYTES];
        raw[0..8].copy_from_slice(&event.ts_ns.to_ne_bytes());
        raw[8..12].copy_from_slice(&event.pid.to_ne_bytes());
        raw[12..16].copy_from_slice(&event.tgid.to_ne_bytes());
        raw[16..20].copy_from_slice(&event.uid.to_ne_bytes());
        raw[20] = event.action;
        raw[21] = event.command;
        raw[22] = event.prog_type;
        raw[23] = event.reserved;
        raw[24..28].copy_from_slice(&event.helper_mask.to_ne_bytes());
        raw[28..30].copy_from_slice(&event.helper_ids[0].to_ne_bytes());
        raw[30..32].copy_from_slice(&event.helper_ids[1].to_ne_bytes());
        raw[32..34].copy_from_slice(&event.helper_ids[2].to_ne_bytes());
        raw[34..36].copy_from_slice(&event.helper_ids[3].to_ne_bytes());
        raw[36..40].copy_from_slice(&event.exe_dev.to_ne_bytes());
        raw[40..48].copy_from_slice(&event.exe_ino.to_ne_bytes());
        raw[48..64].copy_from_slice(&event.comm);
        raw
    }

    #[test]
    fn event_text_record_keeps_the_high_risk_denied_context() {
        // FIND-005: a DENIED record that follows a high-risk helper keeps its
        // accumulated `helper_mask` on the 15-field text wire, with the raw id
        // lanes zero (ids stay HELPER_RISK-only). The Go parser accepts this
        // shape unchanged; only the Rust decoder used to reject it.
        let mut event = sample_event();
        event.action = gedefense_common::BPF_GUARD_ACTION_DENIED;
        event.helper_mask = gedefense_common::HELPER_BIT_PROBE_WRITE_USER
            | gedefense_common::HELPER_BIT_SEND_SIGNAL;
        let record = encode_event_text(&event);
        let fields: Vec<&str> = record.split(':').collect();
        assert_eq!(fields.len(), 15);
        assert_eq!(fields[4], "3");
        assert_eq!(
            fields[7],
            (gedefense_common::HELPER_BIT_PROBE_WRITE_USER
                | gedefense_common::HELPER_BIT_SEND_SIGNAL)
                .to_string()
        );
        assert_eq!(&fields[8..12], &["0", "0", "0", "0"]);
        // The re-encoded record still round-trips through the shared decoder.
        assert_eq!(
            gedefense_common::decode_bpf_guard_event(&encode_wire(&event)),
            Some(event)
        );
        // And the same mask on an OBSERVED high-risk record survives too.
        let mut observed = sample_event();
        observed.helper_mask = gedefense_common::HELPER_BIT_SEND_SIGNAL;
        assert_eq!(
            gedefense_common::decode_bpf_guard_event(&encode_wire(&observed)),
            Some(observed)
        );
    }

    #[test]
    fn empty_drain_answers_use_the_reject_delta() {
        // FIND-005 regression: `empty` is a per-drain fact. A reject in an
        // earlier drain must not leak into later empty answers, while a reject
        // or a ring drop in *this* drain still produces `"<dropped>|"`.
        assert_eq!(empty_drain_text(0, 0), "empty");
        assert_eq!(empty_drain_text(0, 1), "0|");
        assert_eq!(empty_drain_text(3, 0), "3|");
        assert_eq!(empty_drain_text(2, 2), "2|");
    }

    #[test]
    fn btf_func_scan_answers_only_about_the_requested_function() {
        let image = synthetic_btf("check_helper_call");
        assert_eq!(btf_has_func_in(&image, "check_helper_call"), Ok(true));
        assert_eq!(btf_has_func_in(&image, "other"), Ok(false));
        assert_eq!(btf_has_func_in(&image, "absent"), Ok(false));

        let mut bad = image.clone();
        bad[0] ^= 0xff;
        assert!(btf_has_func_in(&bad, "check_helper_call").is_err());
        assert!(btf_has_func_in(&image[..16], "check_helper_call").is_err());
        let mut truncated = image;
        truncated.truncate(HEADER_TEST_LEN);
        assert!(btf_has_func_in(&truncated, "check_helper_call").is_err());
    }

    const HEADER_TEST_LEN: usize = 24;
}
