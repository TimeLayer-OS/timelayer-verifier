//! GENESIS NETWORKHEX GENESISPIN ROSTER ROSTERPIN CERT BUNDLE ACTION PROOF [UPDATE ...]
//! --wire GENESIS NETWORKHEX GENESISPIN ROSTER ROSTERPIN ACTION RESPONSE [UPDATE ...]
//! Supply the network and both pins independently of the files being verified.
mod net_verify;
mod network;

use std::{
    env,
    ffi::{OsStr, OsString},
    fs::{self, File},
    io::Read,
    process::ExitCode,
};
use tl_cohort_sig::{
    hex_decode,
    policy::{History, Limits},
};
use tl_verify_authn::{MAX_BUNDLE_BYTES, MAX_CERT_BYTES};

const MAX_ACTION_BYTES: usize = 16 * 1024 * 1024;
const PREFIX: &str = "NOTARIZED_PQ PASS cert_hex=";
const BUNDLE: &str = " bundle_hex=";
const PROOF: &str = " pq_hex=";

struct Receipt {
    cert: Vec<u8>,
    bundle: Vec<u8>,
    proof: Vec<u8>,
}

fn wire_limit(proof_limit: usize) -> usize {
    PREFIX.len()
        + BUNDLE.len()
        + PROOF.len()
        + 2 * (MAX_CERT_BYTES + MAX_BUNDLE_BYTES + proof_limit)
        + 1
}

fn decode_field(hex: &str, limit: usize) -> Result<Vec<u8>, ()> {
    // hex_decode trims whitespace, which is significant on the wire.
    if hex.is_empty() || hex.len() > 2 * limit || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(());
    }
    hex_decode(hex).ok_or(())
}

fn parse_wire(bytes: &[u8], proof_limit: usize) -> Result<Receipt, ()> {
    let line = std::str::from_utf8(bytes.strip_suffix(b"\n").unwrap_or(bytes)).map_err(|_| ())?;
    let fields = line.strip_prefix(PREFIX).ok_or(())?;
    let (cert, rest) = fields.split_once(BUNDLE).ok_or(())?;
    let (bundle, proof) = rest.split_once(PROOF).ok_or(())?;
    Ok(Receipt {
        cert: decode_field(cert, MAX_CERT_BYTES)?,
        bundle: decode_field(bundle, MAX_BUNDLE_BYTES)?,
        proof: decode_field(proof, proof_limit)?,
    })
}

fn anchor(value: &OsStr) -> Result<[u8; 32], ()> {
    let hex = value.to_str().ok_or(())?;
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(());
    }
    hex_decode(hex).ok_or(())?.try_into().map_err(|_| ())
}

fn read(path: &OsStr, limit: usize) -> Result<Vec<u8>, ()> {
    let meta = fs::symlink_metadata(path).map_err(|_| ())?;
    if !meta.is_file() || !(1..=limit as u64).contains(&meta.len()) {
        return Err(());
    }
    let file = File::open(path).map_err(|_| ())?;
    if !file.metadata().map_err(|_| ())?.is_file() {
        return Err(());
    }
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| ())?;
    if bytes.len() as u64 != meta.len() {
        return Err(());
    }
    Ok(bytes)
}

enum Input<'a> {
    Wire(&'a OsStr),
    Files(&'a OsStr, &'a OsStr, &'a OsStr),
}

fn run(args: &[OsString]) -> Result<(), ()> {
    let (wire, args) = match args {
        [flag, rest @ ..] if flag == "--wire" => (true, rest),
        _ => (false, args),
    };
    let [genesis, network, genesis_pin, roster, roster_pin, rest @ ..] = args else {
        return Err(());
    };
    let (action, input, updates) = match (wire, rest) {
        (true, [action, response, updates @ ..]) => (action, Input::Wire(response), updates),
        (false, [cert, bundle, action, proof, updates @ ..]) => {
            (action, Input::Files(cert, bundle, proof), updates)
        }
        _ => return Err(()),
    };
    let limits = Limits::default();
    if updates.len() >= limits.history_epochs {
        return Err(());
    }
    let network = anchor(network)?;
    let genesis_pin = anchor(genesis_pin)?;
    let roster_pin = anchor(roster_pin)?;
    let mut history = History::bootstrap(
        &read(genesis, limits.policy_bytes)?,
        network,
        genesis_pin,
        limits.clone(),
    )
    .map_err(|_| ())?;
    for path in updates {
        let remaining = limits.history_bytes - history.encoded_bytes();
        let update = read(path, limits.update_bytes.min(remaining))?;
        history = history.extend(&update).map_err(|_| ())?;
    }

    let nodes = history.latest().policy().roster.entries.len();
    // Allow a 1952-byte public key, node ID and framing for each roster entry.
    let roster = read(roster, 4096 + nodes * (1952 + 256))?;
    let proof_limit = 43 + nodes * 3309;
    let Receipt {
        cert,
        bundle,
        proof,
    } = match input {
        Input::Wire(path) => parse_wire(&read(path, wire_limit(proof_limit))?, proof_limit)?,
        Input::Files(cert, bundle, proof) => Receipt {
            cert: read(cert, MAX_CERT_BYTES)?,
            bundle: read(bundle, MAX_BUNDLE_BYTES)?,
            proof: read(proof, proof_limit)?,
        },
    };
    let action = read(action, MAX_ACTION_BYTES)?;
    net_verify::check(
        &history, &roster, roster_pin, &cert, &bundle, &action, &proof,
    )
    .map_err(|_| ())
}

fn main() -> ExitCode {
    let args: Vec<_> = env::args_os().skip(1).collect();
    match run(&args) {
        Ok(()) => {
            println!("TL_NETWORK_VERIFIED");
            ExitCode::SUCCESS
        }
        Err(()) => {
            eprintln!("TL_NETWORK_REJECTED");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RESPONSE: &str = "NOTARIZED_PQ PASS cert_hex=00aB bundle_hex=12 pq_hex=FF01";

    #[test]
    fn wire_decodes_exactly_one_record_with_optional_lf() {
        for suffix in ["", "\n"] {
            let receipt = parse_wire(format!("{RESPONSE}{suffix}").as_bytes(), 2).unwrap();
            assert_eq!(receipt.cert, [0, 0xab]);
            assert_eq!(receipt.bundle, [0x12]);
            assert_eq!(receipt.proof, [0xff, 1]);
        }
        for suffix in [
            " ",
            "\r\n",
            "\n\n",
            "\0",
            " extra=00",
            " pq_hex=00",
            RESPONSE,
        ] {
            assert!(parse_wire(format!("{RESPONSE}{suffix}").as_bytes(), 100).is_err());
        }
        assert!(parse_wire(format!("{RESPONSE}\n{RESPONSE}\n").as_bytes(), 100).is_err());
    }

    #[test]
    fn wire_requires_exact_status_fields_order_and_spacing() {
        for (from, to) in [
            ("NOTARIZED_PQ", "NOTARIZED"),
            ("PASS", "FAIL"),
            ("PASS ", "PASS  "),
            ("PASS ", "PASS\t"),
            ("cert_hex=00aB ", ""),
            ("bundle_hex=12 ", ""),
            (" pq_hex=FF01", ""),
            ("bundle_hex", "cert_hex"),
            ("pq_hex", "bundle_hex"),
            ("cert_hex=00aB", "cert_hex=00aB cert_hex=00aB"),
            ("bundle_hex=12", "bundle_hex=12 bundle_hex=12"),
            ("cert_hex=00aB bundle_hex=12", "bundle_hex=12 cert_hex=00aB"),
        ] {
            let bad = RESPONSE.replace(from, to);
            assert!(parse_wire(bad.as_bytes(), 100).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn wire_checks_each_hex_value_and_its_own_limit() {
        for (value, limit) in [
            ("00aB", MAX_CERT_BYTES),
            ("12", MAX_BUNDLE_BYTES),
            ("FF01", 2),
        ] {
            for bad in ["", "0", "0x12", "zz", " 12", "12\t", "1\n2", "12\u{a0}"] {
                assert!(parse_wire(RESPONSE.replace(value, bad).as_bytes(), 2).is_err());
            }
            let oversized = RESPONSE.replace(value, &"00".repeat(limit + 1));
            assert!(oversized.len() < wire_limit(2));
            assert!(parse_wire(oversized.as_bytes(), 2).is_err());
        }
        assert_eq!(
            wire_limit(2),
            "NOTARIZED_PQ PASS cert_hex= bundle_hex= pq_hex=\n".len()
                + 2 * (MAX_CERT_BYTES + MAX_BUNDLE_BYTES + 2)
        );
    }

    #[test]
    fn anchors_are_exactly_32_hex_encoded_bytes() {
        assert_eq!(anchor(OsStr::new(&"aB".repeat(32))).unwrap(), [0xab; 32]);
        for bad in [
            "0".repeat(63),
            "0".repeat(65),
            "gg".repeat(32),
            " 1".repeat(32),
        ] {
            assert!(anchor(OsStr::new(&bad)).is_err());
        }
    }

    #[test]
    fn requires_all_inputs_and_bounds_history() {
        assert!(run(&vec!["x".into(); 8]).is_err());
        assert!(run(&vec!["x".into(); 9 + Limits::default().history_epochs]).is_err());
    }

    #[test]
    fn reads_exact_action_bytes_with_a_hard_limit() {
        use std::io::Write;
        let path = OsString::from(format!(".net-action-{}", std::process::id()));
        let mut file = File::create_new(&path).unwrap();
        assert!(read(&path, 4).is_err());
        file.write_all(b"\0\xff\r\n").unwrap();
        assert_eq!(read(&path, 4).unwrap(), b"\0\xff\r\n");
        assert!(read(&path, 3).is_err());
        fs::remove_file(path).unwrap();
    }
}
