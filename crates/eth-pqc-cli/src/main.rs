use std::env;
use std::fs;
use std::process::ExitCode;

use eth_pqc_core::address::classify_eth_bytecode;
use eth_pqc_core::exposure::{EthAccountObservation, audit_observation};
use eth_pqc_core::wots::{WotsKeypair, compare_evm_verifiers, run_wots_benchmark, verify_wots};

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print_usage();
        return ExitCode::SUCCESS;
    }

    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn print_usage() {
    println!(
        "\
eth-pqc-cli — Offline Ethereum EIP-7702 Quantum Exposure Auditor & Keccak256 WOTS+ Benchmark

USAGE:
    eth-pqc-cli classify-code <HEX_BYTECODE>
    eth-pqc-cli audit-file <CSV_PATH> [--json]
    eth-pqc-cli demo-wots
    eth-pqc-cli benchmark [--iterations <N>] [--json]
"
    );
}

fn run(args: &[String]) -> Result<(), String> {
    match args[0].as_str() {
        "classify-code" => cmd_classify_code(&args[1..]),
        "audit-file" => cmd_audit_file(&args[1..]),
        "demo-wots" => cmd_demo_wots(),
        "benchmark" => cmd_benchmark(&args[1..]),
        other => Err(format!(
            "unknown subcommand '{other}'. Run --help for usage."
        )),
    }
}

fn cmd_classify_code(args: &[String]) -> Result<(), String> {
    let hex_code = args
        .first()
        .ok_or("usage: eth-pqc-cli classify-code <HEX_BYTECODE>")?;
    let kind = classify_eth_bytecode(hex_code).map_err(|e| e.to_string())?;
    let out = serde_json::to_string_pretty(&kind).map_err(|e| e.to_string())?;
    println!("{out}");
    Ok(())
}

fn cmd_audit_file(args: &[String]) -> Result<(), String> {
    let path = args
        .first()
        .ok_or("usage: eth-pqc-cli audit-file <CSV_PATH> [--json]")?;
    let as_json = args.iter().any(|a| a == "--json");
    let content = fs::read_to_string(path).map_err(|e| format!("failed to read '{path}': {e}"))?;

    let mut reports = Vec::new();
    for (idx, raw_line) in content.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if idx == 0 && line.to_ascii_lowercase().starts_with("address") {
            continue;
        }
        let cols: Vec<&str> = line.split(',').map(str::trim).collect();
        let addr = cols[0];
        let code_opt = cols.get(1).copied().filter(|s| !s.is_empty());
        let nonce_opt = cols
            .get(2)
            .copied()
            .filter(|s| !s.is_empty())
            .map(str::parse::<u64>)
            .transpose()
            .map_err(|e| format!("line {}: invalid nonce: {e}", idx + 1))?;
        let bal_opt = cols
            .get(3)
            .copied()
            .filter(|s| !s.is_empty())
            .map(str::parse::<f64>)
            .transpose()
            .map_err(|e| format!("line {}: invalid balance_eth: {e}", idx + 1))?;

        let account_kind = code_opt
            .map(classify_eth_bytecode)
            .transpose()
            .map_err(|e| format!("line {}: {e}", idx + 1))?;
        let data_complete = account_kind.is_some() && nonce_opt.is_some();

        let report = audit_observation(&EthAccountObservation {
            address: addr.to_string(),
            account_kind,
            tx_nonce: nonce_opt,
            balance_eth: bal_opt,
            data_complete,
        })
        .map_err(|e| format!("line {}: {e}", idx + 1))?;
        reports.push(report);
    }

    if as_json {
        let out = serde_json::to_string_pretty(&reports).map_err(|e| e.to_string())?;
        println!("{out}");
        return Ok(());
    }

    println!("| Address (EIP-55) | Exposure Class | Risk | Score |");
    println!("| :--- | :--- | :---: | ---: |");
    for r in reports {
        println!(
            "| `{}` | `{:?}` | `{:?}` | {} |",
            r.address, r.exposure_class, r.risk_level, r.score
        );
    }
    Ok(())
}

fn cmd_demo_wots() -> Result<(), String> {
    let kp = WotsKeypair::generate();
    let sample_hash = [0xABu8; 32];
    let sig = kp.sign(&sample_hash);
    let (valid, keccak_calls) = verify_wots(&kp.public_key, &sample_hash, &sig);
    println!("Scheme:            Keccak256 WOTS+ (w=16, n=32B, 67 chains)");
    println!("Signature Size:    {} bytes", sig.to_bytes().len());
    println!("KECCAK256 Calls:   {keccak_calls}");
    println!("Verification:      {}", if valid { "PASS" } else { "FAIL" });
    if !valid {
        return Err("WOTS+ verification failed".into());
    }
    Ok(())
}

fn cmd_benchmark(args: &[String]) -> Result<(), String> {
    let mut iterations = 20usize;
    let mut as_json = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--iterations" => {
                i += 1;
                iterations = args
                    .get(i)
                    .ok_or("--iterations requires an integer")?
                    .parse()
                    .map_err(|_| "--iterations must be a positive integer")?;
            }
            "--json" => as_json = true,
            flag => return Err(format!("unexpected argument '{flag}'")),
        }
        i += 1;
    }

    let wots = run_wots_benchmark(iterations);
    let evm = compare_evm_verifiers();

    if as_json {
        let payload = serde_json::json!({
            "wots_local_benchmark": wots,
            "evm_verifier_comparison": evm,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?
        );
        return Ok(());
    }

    println!(
        "Local Keccak256 WOTS+ Benchmark ({} iters): keygen={:.3} ms | sign={:.3} ms | verify={:.3} ms | avg KECCAK256 calls={:.1}\n",
        wots.iterations,
        wots.keygen_ms,
        wots.sign_ms,
        wots.verify_ms,
        wots.avg_keccak_calls_on_verify,
    );
    println!(
        "| Scheme | Trustless EVM Today? | Sig (B) | EIP-7623 Calldata Floor | Est. Exec Gas | Est. Total Tx Gas |"
    );
    println!("| :--- | :---: | ---: | ---: | ---: | ---: |");
    for row in evm {
        println!(
            "| {} | {} | {} | {} | {} | {} |",
            row.scheme,
            if row.trustless_on_evm_today {
                "yes"
            } else {
                "no"
            },
            row.signature_bytes,
            row.calldata_gas_eip7623_floor,
            row.est_execution_gas,
            row.est_total_tx_gas,
        );
    }
    Ok(())
}
