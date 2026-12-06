// STATUS: DIAMANT VGT SUPREME
// Cross-language MAC vector and VGT5 protocol regression tests.

use super::*;
const KEY: &[u8] = b"0123456789abcdef0123456789abcdef";
const NOW: u64 = 1_700_000_000;
const ID: &str = "00112233445566aa";
fn parse(line: &[u8], cache: &mut ReplayCache) -> Result<Request, ErrorCode> {
    parse_request(
        std::str::from_utf8(line).unwrap(),
        KEY,
        1000,
        1000,
        NOW,
        cache,
    )
}
fn create_fields() -> Vec<(&'static str, String)> {
    vec![
        ("profile", "pdf-viewer".to_string()),
        ("input_token", "ab".repeat(16)),
        ("input_sha256", "cd".repeat(32)),
        ("input_size", "1234".to_string()),
        ("ttl_seconds", "120".to_string()),
        ("max_rss_bytes", "268435456".to_string()),
        ("max_pids", "32".to_string()),
    ]
}
#[test]
fn valid_requests_roundtrip_and_replay_is_bounded() {
    for c in Command::ALL {
        assert_eq!(Command::from_str(c.as_str()), Some(c));
    }
    assert_eq!(Command::from_str("CELL_NOPE"), None);
    let line = encode_request(ID, NOW, Command::CellCreate, &create_fields(), KEY).unwrap();
    let mut cache = ReplayCache::new(REPLAY_CACHE_CAPACITY);
    let req = parse(&line, &mut cache).unwrap();
    assert_eq!((req.id.as_str(), req.command), (ID, Command::CellCreate));
    assert_eq!(req.get("profile").unwrap(), "pdf-viewer");
    assert_eq!(req.get_u64("ttl_seconds").unwrap(), 120);
    assert_eq!(parse(&line, &mut cache), Err(ErrorCode::Replay));
    let mut small = ReplayCache::new(2);
    assert!(
        small.check_and_insert("a") && small.check_and_insert("b") && small.check_and_insert("c")
    );
    assert_eq!(small.len(), 2);
    assert!(!small.check_and_insert("c"));
    // 0x1f framing only; space framing is not accepted
    let spaced = String::from_utf8(line)
        .unwrap()
        .trim_end()
        .replace('\u{1f}', " ");
    assert_eq!(
        parse(spaced.as_bytes(), &mut cache),
        Err(ErrorCode::BadRequest)
    );
}
#[test]
fn auth_time_and_identity_failures() {
    let mut line = encode_request(ID, NOW, Command::CellHealth, &[], KEY).unwrap();
    let pos = line.len() - 129; // first MAC char (128 hex + trailing newline)
    line[pos] = if line[pos] == b'a' { b'b' } else { b'a' };
    assert_eq!(
        parse(&line, &mut ReplayCache::new(4)),
        Err(ErrorCode::BadMac)
    );
    for (ts, want) in [(NOW - 31, ErrorCode::Stale), (NOW + 31, ErrorCode::Stale)] {
        let line = encode_request(ID, ts, Command::CellHealth, &[], KEY).unwrap();
        assert_eq!(parse(&line, &mut ReplayCache::new(4)), Err(want));
    }
    for ts in [NOW - 30, NOW + 30] {
        let line = encode_request(ID, ts, Command::CellHealth, &[], KEY).unwrap();
        assert!(parse(&line, &mut ReplayCache::new(4)).is_ok());
    }
    let line = encode_request(ID, NOW, Command::CellHealth, &[], KEY).unwrap();
    let s = std::str::from_utf8(&line).unwrap();
    assert_eq!(
        parse_request(s, KEY, 1001, 1000, NOW, &mut ReplayCache::new(4)),
        Err(ErrorCode::BadRequest)
    );
}
#[test]
fn structural_rejections() {
    let line = encode_request(ID, NOW, Command::CellHealth, &[], KEY).unwrap();
    let text = String::from_utf8(line).unwrap();
    assert_eq!(
        parse(
            text.replace("CELL_HEALTH", "CELL_EVIL").as_bytes(),
            &mut ReplayCache::new(4)
        ),
        Err(ErrorCode::UnknownCommand)
    );
    assert_eq!(
        parse(&vec![b'A'; MAX_REQUEST_BYTES + 1], &mut ReplayCache::new(4)),
        Err(ErrorCode::BadRequest)
    );
    let mut parts: Vec<&str> = text.trim_end().split('\u{1f}').collect();
    parts[4] = "!!!!";
    assert_eq!(
        parse(
            (parts.join("\u{1f}") + "\n").as_bytes(),
            &mut ReplayCache::new(4)
        ),
        Err(ErrorCode::BadRequest)
    );
    // valid base64url payload containing a space is rejected (value charset)
    let b64 = URL_SAFE_NO_PAD.encode(b"profile=pdf viewer");
    let mac = mac_hex(
        KEY,
        &[
            b"VGT5",
            ID.as_bytes(),
            NOW.to_string().as_bytes(),
            b"CELL_CREATE",
            b64.as_bytes(),
        ],
    )
    .unwrap();
    let line = format!(
        "VGT5\u{1f}{}\u{1f}{}\u{1f}CELL_CREATE\u{1f}{}\u{1f}{}\n",
        ID, NOW, b64, mac
    );
    assert_eq!(
        parse(line.as_bytes(), &mut ReplayCache::new(4)),
        Err(ErrorCode::BadRequest)
    );
    // unknown/missing fields
    let line = encode_request(
        ID,
        NOW,
        Command::CellCreate,
        &[("profile", "x".into()), ("evil", "1".into())],
        KEY,
    )
    .unwrap();
    assert_eq!(
        parse(&line, &mut ReplayCache::new(4)),
        Err(ErrorCode::BadRequest)
    );
    for cmd in [
        Command::CellCreate,
        Command::CellBurn,
        Command::CellFreeze,
        Command::CellExportRead,
    ] {
        let line = encode_request(ID, NOW, cmd, &[("uuid", "ab".repeat(16))], KEY).unwrap();
        assert_eq!(
            parse(&line, &mut ReplayCache::new(4)),
            Err(ErrorCode::BadRequest),
            "{:?}",
            cmd
        );
    }
    // value caps
    for (k, v) in [
        ("input_size", (HARD_MAX_INPUT_BYTES + 1).to_string()),
        ("ttl_seconds", "4".to_string()),
        ("max_pids", "0".to_string()),
        ("max_pids", "999999".to_string()),
        ("input_token", "zz".repeat(16)),
        ("input_sha256", "zz".repeat(32)),
    ] {
        let mut fields = create_fields();
        for f in fields.iter_mut() {
            if f.0 == k {
                *f = (k, v.clone());
            }
        }
        let line = encode_request(ID, NOW, Command::CellCreate, &fields, KEY).unwrap();
        assert_eq!(
            parse(&line, &mut ReplayCache::new(4)),
            Err(ErrorCode::BadRequest),
            "{}={}",
            k,
            v
        );
    }
}
#[test]
fn responses_and_list_payload() {
    let ok = encode_ok(ID, &[("burned", "true".into())], KEY).unwrap();
    assert_eq!(
        parse_response(std::str::from_utf8(&ok).unwrap(), KEY)
            .unwrap()
            .fields["burned"],
        "true"
    );
    let err = encode_err(ID, ErrorCode::ProfileUnknown, KEY).unwrap();
    let resp = parse_response(std::str::from_utf8(&err).unwrap(), KEY).unwrap();
    assert_eq!(
        (resp.status, resp.fields["code"].as_str()),
        (Status::Err, "profile-unknown")
    );
    assert_eq!(
        parse_response(
            std::str::from_utf8(&ok).unwrap(),
            b"ffffffffffffffffffffffffffffffff"
        ),
        Err(ErrorCode::BadMac)
    );
    let tampered = encode_line(ID, Status::Err, b"code=evil-code", KEY).unwrap();
    assert_eq!(
        parse_response(std::str::from_utf8(&tampered).unwrap(), KEY),
        Err(ErrorCode::BadRequest)
    );
    assert_eq!(
        encode_ok_raw(ID, &vec![b'x'; MAX_RESPONSE_BYTES], KEY),
        Err(ErrorCode::Internal)
    );
    let rows = vec![
        vec![
            ("uuid", "ab".repeat(16)),
            ("generation", "1".into()),
            ("state", "isolated".into()),
        ],
        vec![
            ("uuid", "cd".repeat(16)),
            ("generation", "2".into()),
            ("state", "burned".into()),
        ],
    ];
    let payload = encode_list_payload(&rows).unwrap();
    assert!(payload.starts_with(b"count=2\n"));
    let parsed = parse_list_payload(&payload).unwrap();
    assert_eq!((parsed.len(), parsed[1]["state"].as_str()), (2, "burned"));
    assert_eq!(parse_list_payload(b"count=3\n"), Err(ErrorCode::BadRequest));
    assert_eq!(
        parse_response(
            std::str::from_utf8(&encode_ok_raw(ID, &payload, KEY).unwrap()).unwrap(),
            KEY
        )
        .unwrap()
        .raw_payload,
        payload
    );
    assert_eq!(request_id_or_zeros("garbage"), "0000000000000000");
    assert_eq!(
        request_id_or_zeros("VGT5\u{1f}00112233445566aa\u{1f}x"),
        "00112233445566aa"
    );
}
#[test]
fn peer_cred_and_scm_rights() {
    let mut fds = [0 as RawFd; 2];
    assert_eq!(
        unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, fds.as_mut_ptr()) },
        0
    );
    assert_eq!(peer_uid(fds[0]).unwrap(), unsafe { libc::geteuid() });
    // SAFETY: memfd_create with static NUL-terminated name; fd checked.
    let memfd =
        unsafe { libc::syscall(libc::SYS_memfd_create, b"gd-scm-test\0".as_ptr(), 0) } as RawFd;
    assert!(memfd >= 0);
    assert_eq!(
        unsafe { libc::write(memfd, b"hello".as_ptr() as *const libc::c_void, 5) },
        5
    );
    assert_eq!(unsafe { libc::lseek(memfd, 0, libc::SEEK_SET) }, 0);
    send_fd(fds[0], memfd, b"VGTGC2R payload\n").unwrap();
    let (got_fd, data) = recv_fd(fds[1], 4096).unwrap();
    assert_eq!(data, b"VGTGC2R payload\n");
    let mut buf = [0u8; 5];
    assert_eq!(
        unsafe { libc::read(got_fd, buf.as_mut_ptr() as *mut libc::c_void, 5) },
        5
    );
    assert_eq!(&buf, b"hello");
    assert_eq!(send_fd(fds[0], fds[0], b""), Err(ErrorCode::Internal));
    assert_eq!(
        send_fd(fds[0], fds[0], &vec![b'x'; MAX_RESPONSE_BYTES + 1]),
        Err(ErrorCode::Internal)
    );
    unsafe {
        for fd in [memfd, got_fd, fds[0], fds[1]] {
            libc::close(fd);
        }
    }
}
#[test]
fn cross_language_mac_vector_matches_go() {
    // Pinned Go vector (control/parser_cells_mac_v2_test.go): same key/id/ts/
    // command/fields, HMAC-SHA-512 over MAC_DOMAIN_V2 || VGT5 || SEP || fields.
    const REQUEST_MAC: &str = "e67a25be76dada5822856d9ab24b4a1ff831460df6ab521fc87e4ce084d50f96d38aacbd5d557685c81de9032ad3f3b41f3f8e41f3e802c9ff2fc50922766ef8";
    const RESPONSE_MAC: &str = "48cc934c54f36f3c2d28fbaa02bd0aafdf20a828f1554ce73922a7471c6bd9b31a59aa218efd1910813cde3b20ca01d9dd205e44cbb694c70a86c3f0831cabc3";
    let request = encode_request(ID, NOW, Command::CellCreate, &create_fields(), KEY).unwrap();
    let request_text = std::str::from_utf8(&request).unwrap().trim_end();
    let request_parts: Vec<&str> = request_text.split('\u{1f}').collect();
    assert_eq!(request_parts.len(), 6);
    assert_eq!(request_parts[5], REQUEST_MAC);
    assert!(parse(&request, &mut ReplayCache::new(4)).is_ok());
    let response = encode_ok(ID, &[("burned", "true".into())], KEY).unwrap();
    let response_text = std::str::from_utf8(&response).unwrap().trim_end();
    let response_parts: Vec<&str> = response_text.split('\u{1f}').collect();
    assert_eq!(response_parts.len(), 5);
    assert_eq!(response_parts[4], RESPONSE_MAC);
    assert_eq!(
        parse_response(response_text, KEY).unwrap().fields["burned"],
        "true"
    );
    // Fail closed on the legacy tag and on a 64-hex SHA-256 MAC width.
    let legacy = request_text.replacen("VGT5", "VGTGC2", 1);
    assert_eq!(
        parse(legacy.as_bytes(), &mut ReplayCache::new(4)),
        Err(ErrorCode::BadRequest)
    );
    let legacy_response = response_text.replacen("VGT5R", "VGTGC2R", 1);
    assert_eq!(
        parse_response(&legacy_response, KEY),
        Err(ErrorCode::BadRequest)
    );
    let short_mac = format!(
        "{}\u{1f}{}",
        response_parts[..4].join("\u{1f}"),
        &response_parts[4][..64]
    );
    assert_eq!(parse_response(&short_mac, KEY), Err(ErrorCode::BadMac));
}

#[test]
fn replay_cache_is_monotonic_and_rejects_backwards_timestamps() {
    let mut cache = ReplayCache::new(4);
    assert!(cache.check_and_insert_at("aaaaaaaaaaaaaaaa", 100));
    assert!(cache.check_and_insert_at("bbbbbbbbbbbbbbbb", 100));
    // A backwards clock step must fail closed even for a never-seen ID.
    assert!(!cache.check_and_insert_at("cccccccccccccccc", 99));
    // A replayed ID is rejected even with a newer timestamp.
    assert!(!cache.check_and_insert_at("aaaaaaaaaaaaaaaa", 101));
    assert!(cache.check_and_insert_at("dddddddddddddddd", 102));
    // Old timestamps stay rejected after their IDs left the bounded FIFO.
    for index in 0..8u8 {
        let id = format!("{:016x}", index);
        assert!(cache.check_and_insert_at(&id, 200 + u64::from(index)));
    }
    assert!(!cache.check_and_insert_at("eeeeeeeeeeeeeeee", 150));
}
#[test]
fn prepare_and_start_command_shapes_are_closed_and_validated() {
    let mut cache = ReplayCache::new(8);
    let prepare = encode_request(ID, NOW, Command::CellPrepare, &create_fields(), KEY).unwrap();
    assert_eq!(
        parse(&prepare, &mut cache).unwrap().command,
        Command::CellPrepare
    );
    let start_fields = [
        ("uuid", "ab".repeat(16)),
        ("generation", "7".to_string()),
        ("cgroup_id", "42".to_string()),
    ];
    let start = encode_request(ID, NOW, Command::CellStart, &start_fields, KEY).unwrap();
    assert_eq!(
        parse(&start, &mut ReplayCache::new(8)).unwrap().command,
        Command::CellStart
    );
    // Missing required fields are rejected on both new commands.
    for (command, fields) in [
        (Command::CellPrepare, vec![("uuid", "ab".repeat(16))]),
        (Command::CellStart, vec![("uuid", "ab".repeat(16))]),
    ] {
        let line = encode_request(ID, NOW, command, &fields, KEY).unwrap();
        assert_eq!(
            parse(&line, &mut ReplayCache::new(4)),
            Err(ErrorCode::BadRequest)
        );
    }
}
