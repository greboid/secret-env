use super::*;

#[test]
fn grammar() {
    assert!(parse_config(b"# comment\n[exec]\npath = /bin/app\n[secrets]\nA = /run/a\n").is_ok());
    for text in [
        "",
        "[exec]\npath=/a\npath=/b",
        "[exec]\npath=/a\n[exec]",
        "[exec]\nother=/a",
        "[exec]\npath=relative",
        "[exec]\npath=\"/a\"",
        "[exec]\npath=/a\n[secrets]\nA=/a\nA=/b",
        "[exec]\npath=/a\n[unknown]",
        "[exec]\npath=/a\n[secrets]\n1A=/a",
        "[exec]\npath=/a\0",
    ] {
        assert!(parse_config(text.as_bytes()).is_err());
    }
}

#[test]
fn bounded_short_and_interrupted_reads() {
    struct ShortRead {
        interrupted: bool,
        remaining: usize,
    }
    impl Read for ShortRead {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.interrupted = !self.interrupted;
            if self.interrupted {
                return Err(io::ErrorKind::Interrupted.into());
            }
            let n = self.remaining.min(buf.len()).min(7);
            buf[..n].fill(b'x');
            self.remaining -= n;
            Ok(n)
        }
    }
    for length in [0, 1, LIMIT, LIMIT + 1] {
        let result = read_bounded(
            ShortRead {
                interrupted: false,
                remaining: length,
            },
            b"KEY=",
        );
        if length > LIMIT {
            assert!(result.is_err());
        } else {
            let result = result.unwrap();
            assert_eq!(result.len(), length + 4);
            assert_eq!(&result[..4], b"KEY=");
            assert!(result[4..].iter().all(|b| *b == b'x'));
        }
    }
}

#[test]
fn mapping_limit() {
    let mut text = String::from("[exec]\npath=/bin/app\n[secrets]\n");
    for n in 0..MAX_SECRETS {
        text.push_str(&format!("KEY{n}=/run/secret\n"));
    }
    assert!(parse_config(text.as_bytes()).is_ok());
    text.push_str("EXTRA=/run/secret\n");
    assert!(parse_config(text.as_bytes()).is_err());
}

#[test]
fn arbitrary_parser_input_does_not_panic() {
    let mut state = 1_u64;
    for length in 0..2048 {
        let mut bytes = vec![0; length];
        for byte in &mut bytes {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            *byte = (state >> 32) as u8;
        }
        let _ = parse_config(&bytes);
    }
}

#[test]
fn names_and_paths() {
    for path in [
        b"/".as_slice(),
        b"relative",
        b"/a/..",
        b"/a/./b",
        b"/a//b",
        b"/a/",
    ] {
        assert!(!valid_path(path));
    }
    for name in [b"..".as_slice(), b"../app", b".app", b"a/b", b""] {
        assert!(!valid_app(name));
    }
    assert!(valid_app(b"app-name_1.0"));
    assert!(valid_name("_TOKEN1"));
    assert!(!valid_name("TOKEN-1"));
}
