// SPDX-License-Identifier: GPL-3.0-or-later
//! SigmaOS-security-audit: package security audit and vulnerability tracking.
//
//! Consolidated implementation covering vulnerability severity
//! classification, CVE/XSA/SSA tracking, and audit event correlation.
#![forbid(unsafe_code)]

pub mod sigmasecurityaudit;

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Critical => "critical",
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
            Self::Info => "info",
        }
    }
}

impl std::str::FromStr for Severity {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "critical" => Ok(Self::Critical),
            "high" => Ok(Self::High),
            "medium" => Ok(Self::Medium),
            "low" => Ok(Self::Low),
            "info" => Ok(Self::Info),
            _ => Err(format!("invalid severity: {s}")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum VulnerabilityType {
    CVE,
    XSA,
    SSA,
    Unknown,
}

impl VulnerabilityType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::CVE => "CVE",
            Self::XSA => "XSA",
            Self::SSA => "SSA",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Vulnerability {
    pub id: String,
    pub vtype: VulnerabilityType,
    pub severity: Severity,
    pub package: String,
    pub version: String,
    pub description: String,
    pub url: String,
}

impl Vulnerability {
    pub fn new(
        id: impl Into<String>,
        vtype: VulnerabilityType,
        severity: Severity,
        package: impl Into<String>,
        version: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            vtype,
            severity,
            package: package.into(),
            version: version.into(),
            description: String::new(),
            url: String::new(),
        }
    }

    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = description.into();
        self
    }

    pub fn with_url(mut self, url: impl Into<String>) -> Self {
        self.url = url.into();
        self
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityAudit {
    pub vulnerabilities: BTreeMap<String, Vulnerability>,
    pub last_updated: String,
}

impl SecurityAudit {
    pub fn new() -> Self {
        Self {
            vulnerabilities: BTreeMap::new(),
            last_updated: chrono::Utc::now().to_rfc3339(),
        }
    }

    pub fn add_vulnerability(&mut self, vuln: Vulnerability) {
        self.vulnerabilities.insert(vuln.id.clone(), vuln);
        self.last_updated = chrono::Utc::now().to_rfc3339();
    }

    pub fn remove_vulnerability(&mut self, id: &str) -> Option<Vulnerability> {
        self.vulnerabilities.remove(id)
    }

    pub fn get_vulnerability(&self, id: &str) -> Option<&Vulnerability> {
        self.vulnerabilities.get(id)
    }

    pub fn list_by_package(&self, package: &str) -> Vec<&Vulnerability> {
        self.vulnerabilities
            .values()
            .filter(|v| v.package == package)
            .collect()
    }

    pub fn list_by_severity(&self, severity: Severity) -> Vec<&Vulnerability> {
        self.vulnerabilities
            .values()
            .filter(|v| v.severity == severity)
            .collect()
    }

    pub fn list_critical(&self) -> Vec<&Vulnerability> {
        self.list_by_severity(Severity::Critical)
    }

    pub fn stats(&self) -> (usize, usize, usize, usize, usize) {
        let critical = self.list_by_severity(Severity::Critical).len();
        let high = self.list_by_severity(Severity::High).len();
        let medium = self.list_by_severity(Severity::Medium).len();
        let low = self.list_by_severity(Severity::Low).len();
        let info = self.list_by_severity(Severity::Info).len();
        (critical, high, medium, low, info)
    }

    pub fn state_path() -> PathBuf {
        if let Ok(p) = std::env::var("SIGMAOS_ARCH_SECURITY_FILE") {
            return PathBuf::from(p);
        }
        let base = std::env::var("XDG_STATE_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|_| {
                let mut p = std::env::var("HOME")
                    .map(PathBuf::from)
                    .unwrap_or_else(|_| PathBuf::from("/tmp"));
                p.push(".local/state");
                p
            });
        base.join("sigmaos/arch-security.json")
    }

    pub fn save_to(&self, path: &PathBuf) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let json = serde_json::to_string_pretty(self).map_err(|e| e.to_string())?;
        // Atomic write via sibling temp file + rename; owner-only mode —
        // security state must not be world-writable state.
        let mut tmp = path.clone().into_os_string();
        tmp.push(".tmp");
        let tmp = PathBuf::from(tmp);
        std::fs::write(&tmp, json).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))
                .map_err(|e| e.to_string())?;
        }
        std::fs::rename(&tmp, path).map_err(|e| e.to_string())
    }

    pub fn load_from(path: &PathBuf) -> Result<Self, String> {
        if !path.exists() {
            return Ok(Self::new());
        }
        let json = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
        serde_json::from_str(&json).map_err(|e| e.to_string())
    }

    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }

    pub fn from_json(s: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(s)
    }
}

impl Default for SecurityAudit {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_create_audit() {
        let audit = SecurityAudit::new();
        assert_eq!(audit.vulnerabilities.len(), 0);
    }

    #[test]
    fn test_add_vulnerability() {
        let mut audit = SecurityAudit::new();
        let vuln = Vulnerability::new(
            "CVE-2024-1234",
            VulnerabilityType::CVE,
            Severity::Critical,
            "test-pkg",
            "1.0.0",
        );
        audit.add_vulnerability(vuln);
        assert_eq!(audit.vulnerabilities.len(), 1);
    }

    #[test]
    fn test_list_by_package() {
        let mut audit = SecurityAudit::new();
        let vuln = Vulnerability::new(
            "CVE-2024-1234",
            VulnerabilityType::CVE,
            Severity::Critical,
            "test-pkg",
            "1.0.0",
        );
        audit.add_vulnerability(vuln);
        let results = audit.list_by_package("test-pkg");
        assert_eq!(results.len(), 1);
    }

    #[test]
    fn test_list_by_severity() {
        let mut audit = SecurityAudit::new();
        let vuln = Vulnerability::new(
            "CVE-2024-1234",
            VulnerabilityType::CVE,
            Severity::Critical,
            "test-pkg",
            "1.0.0",
        );
        audit.add_vulnerability(vuln);
        let critical = audit.list_by_severity(Severity::Critical);
        assert_eq!(critical.len(), 1);
    }

    #[test]
    fn test_stats() {
        let mut audit = SecurityAudit::new();
        audit.add_vulnerability(Vulnerability::new(
            "CVE-2024-1",
            VulnerabilityType::CVE,
            Severity::Critical,
            "pkg1",
            "1.0",
        ));
        audit.add_vulnerability(Vulnerability::new(
            "CVE-2024-2",
            VulnerabilityType::CVE,
            Severity::High,
            "pkg2",
            "1.0",
        ));
        let (crit, high, med, _low, _info) = audit.stats();
        assert_eq!(crit, 1);
        assert_eq!(high, 1);
        assert_eq!(med, 0);
    }

    #[test]
    fn test_persistence() {
        let mut audit = SecurityAudit::new();
        let vuln = Vulnerability::new(
            "CVE-2024-1234",
            VulnerabilityType::CVE,
            Severity::Critical,
            "test-pkg",
            "1.0.0",
        );
        audit.add_vulnerability(vuln);
        let path = PathBuf::from("/tmp/test-arch-security.json");
        audit.save_to(&path).unwrap();
        let audit2 = SecurityAudit::load_from(&path).unwrap();
        assert_eq!(audit2.vulnerabilities.len(), 1);
        std::fs::remove_file(path).ok();
    }
}
