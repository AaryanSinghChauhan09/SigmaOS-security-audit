// SPDX-License-Identifier: GPL-3.0-or-later
use std::env;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        eprintln!("usage: sigmaos-arch-security <command>");
        eprintln!("commands: add remove list list-package list-severity critical stats save load");
        return Ok(());
    }

    let mut audit = security_audit::SecurityAudit::new();

    match args[0].as_str() {
        "add" => {
            if args.len() < 6 {
                return Err("usage: sigmaos-arch-security add <id> <type> <severity> <package> <version> [description] [url]".into());
            }
            let vtype = match args[2].as_str() {
                "CVE" => security_audit::VulnerabilityType::CVE,
                "XSA" => security_audit::VulnerabilityType::XSA,
                "SSA" => security_audit::VulnerabilityType::SSA,
                _ => security_audit::VulnerabilityType::Unknown,
            };
            let severity: security_audit::Severity = args[3].parse()?;
            let mut vuln =
                security_audit::Vulnerability::new(&args[1], vtype, severity, &args[4], &args[5]);
            if args.len() > 6 {
                vuln = vuln.with_description(&args[6]);
            }
            if args.len() > 7 {
                vuln = vuln.with_url(&args[7]);
            }
            audit.add_vulnerability(vuln);
            println!("vulnerability '{}' added", args[1]);
        }
        "remove" => {
            if args.len() != 2 {
                return Err("usage: sigmaos-arch-security remove <id>".into());
            }
            audit.remove_vulnerability(&args[1]);
            println!("vulnerability '{}' removed", args[1]);
        }
        "list" => {
            for (id, vuln) in &audit.vulnerabilities {
                println!(
                    "{}: {} {} {} ({})",
                    id,
                    vuln.vtype.as_str(),
                    vuln.severity.as_str(),
                    vuln.package,
                    vuln.version
                );
            }
        }
        "list-package" => {
            if args.len() != 2 {
                return Err("usage: sigmaos-arch-security list-package <package>".into());
            }
            for vuln in audit.list_by_package(&args[1]) {
                println!("{}: {} ({})", vuln.id, vuln.severity.as_str(), vuln.version);
            }
        }
        "list-severity" => {
            if args.len() != 2 {
                return Err("usage: sigmaos-arch-security list-severity <severity>".into());
            }
            let severity: security_audit::Severity = args[1].parse()?;
            for vuln in audit.list_by_severity(severity) {
                println!("{}: {} ({})", vuln.id, vuln.package, vuln.version);
            }
        }
        "critical" => {
            for vuln in audit.list_critical() {
                println!("{}: {} ({})", vuln.id, vuln.package, vuln.version);
            }
        }
        "stats" => {
            let (crit, high, med, low, info) = audit.stats();
            println!(
                "critical: {}, high: {}, medium: {}, low: {}, info: {}",
                crit, high, med, low, info
            );
        }
        "save" => {
            let path = security_audit::SecurityAudit::state_path();
            audit.save_to(&path)?;
            println!("audit saved to {}", path.display());
        }
        "load" => {
            let path = security_audit::SecurityAudit::state_path();
            audit = security_audit::SecurityAudit::load_from(&path)?;
            let (crit, high, med, low, info) = audit.stats();
            println!(
                "audit loaded from {} ({} total: {} critical, {} high, {} medium, {} low, {} info)",
                path.display(),
                audit.vulnerabilities.len(),
                crit,
                high,
                med,
                low,
                info
            );
        }
        _ => return Err(format!("unknown command: {}", args[0]).into()),
    }

    Ok(())
}
