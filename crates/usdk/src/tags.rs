//! Which wheels can this Python use?
//!
//! A wheel's filename ends with three tags, e.g. numpy-2.5.5-cp313-cp313-macosx_14_0_arm64.whl:
//! built for CPython 3.13, using its C interface, for macOS 14+ on Apple Silicon. Pure-Python
//! wheels say py3-none-any. We list every tag this interpreter accepts, best first (the order
//! pip and uv use), and pick the wheel whose best tag comes earliest.
use std::collections::HashMap;

use anyhow::{bail, Result};

#[derive(Debug, Clone)]
pub struct Interp {
    pub major: u32,
    pub minor: u32,
    pub implementation: String,
    pub platform: String,
    pub machine: String,
    pub mac_ver: String,
    pub gil_disabled: bool,
    pub glibc: String,
}

pub fn platform_tags(i: &Interp) -> Result<Vec<String>> {
    let mut tags = Vec::new();
    if i.platform.starts_with("macosx") {
        let arch = if i.machine == "arm64" {
            "arm64"
        } else {
            "x86_64"
        };
        let formats: &[&str] = if arch == "arm64" {
            &["arm64", "universal2"]
        } else {
            &[
                "x86_64",
                "intel",
                "fat64",
                "fat32",
                "universal2",
                "universal",
            ]
        };
        let mut parts = i.mac_ver.split('.').map(|p| p.parse::<u32>().unwrap_or(0));
        let major = parts.next().filter(|m| *m > 0).unwrap_or(11);
        let mut minor = parts.next().unwrap_or(0);
        if major >= 11 {
            // Since macOS 11 every yearly release bumps the major version.
            for version in (11..=major).rev() {
                tags.extend(formats.iter().map(|f| format!("macosx_{version}_0_{f}")));
            }
            minor = 16;
        }
        for version in (4..=minor).rev() {
            if arch == "x86_64" {
                tags.extend(formats.iter().map(|f| format!("macosx_10_{version}_{f}")));
            } else {
                tags.push(format!("macosx_10_{version}_universal2"));
            }
        }
        return Ok(tags);
    }
    if i.platform.starts_with("linux") {
        if let Some((gmajor, gminor)) = i.glibc.split_once('.') {
            let (gmajor, gminor): (u32, u32) =
                (gmajor.parse().unwrap_or(2), gminor.parse().unwrap_or(17));
            let lowest = if i.machine == "x86_64" || i.machine == "i686" {
                5
            } else {
                17
            };
            for version in (lowest..=gminor).rev() {
                tags.push(format!("manylinux_{gmajor}_{version}_{}", i.machine));
                let legacy = match version {
                    17 => Some("manylinux2014"),
                    12 => Some("manylinux2010"),
                    5 => Some("manylinux1"),
                    _ => None,
                };
                if let (Some(legacy), 2) = (legacy, gmajor) {
                    tags.push(format!("{legacy}_{}", i.machine));
                }
            }
        }
        tags.push(format!("linux_{}", i.machine));
        return Ok(tags);
    }
    bail!("platform {} isn't supported yet", i.platform)
}

pub fn supported_tags(i: &Interp) -> Result<Vec<String>> {
    if i.implementation != "cpython" {
        bail!("only CPython is supported yet (found {})", i.implementation);
    }
    let (major, minor) = (i.major, i.minor);
    let interp = format!("cp{major}{minor}");
    let plats = platform_tags(i)?;
    let abi = if i.gil_disabled {
        format!("{interp}t")
    } else {
        interp.clone()
    };
    let mut tags: Vec<String> = plats
        .iter()
        .map(|p| format!("{interp}-{abi}-{p}"))
        .collect();
    if !i.gil_disabled {
        tags.extend(plats.iter().map(|p| format!("{interp}-abi3-{p}"))); // "stable ABI": one build, many versions
    }
    tags.extend(plats.iter().map(|p| format!("{interp}-none-{p}")));
    if !i.gil_disabled {
        for older in (2..minor).rev() {
            tags.extend(plats.iter().map(|p| format!("cp{major}{older}-abi3-{p}")));
        }
    }
    let mut py_versions = vec![format!("py{major}{minor}"), format!("py{major}")];
    py_versions.extend((0..minor).rev().map(|m| format!("py{major}{m}")));
    for version in &py_versions {
        tags.extend(plats.iter().map(|p| format!("{version}-none-{p}")));
    }
    tags.push(format!("{interp}-none-any"));
    tags.extend(py_versions.iter().map(|v| format!("{v}-none-any")));
    Ok(tags)
}

/// Each accepted tag's position (lower is better).
pub fn ranking(i: &Interp) -> Result<HashMap<String, usize>> {
    let mut rank = HashMap::new();
    for (position, tag) in supported_tags(i)?.into_iter().enumerate() {
        rank.entry(tag).or_insert(position);
    }
    Ok(rank)
}

/// Best (lowest) rank of a wheel file for this interpreter, or None if it can't be used.
pub fn wheel_rank(filename: &str, rank: &HashMap<String, usize>) -> Option<usize> {
    let parts: Vec<&str> = filename.strip_suffix(".whl")?.split('-').collect();
    if parts.len() != 5 && parts.len() != 6 {
        return None;
    }
    let n = parts.len();
    let mut best: Option<usize> = None;
    for py in parts[n - 3].split('.') {
        for abi in parts[n - 2].split('.') {
            for plat in parts[n - 1].split('.') {
                if let Some(&r) = rank.get(&format!("{py}-{abi}-{plat}")) {
                    best = Some(best.map_or(r, |b| b.min(r)));
                }
            }
        }
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mac_arm_313() -> HashMap<String, usize> {
        ranking(&Interp {
            major: 3,
            minor: 13,
            implementation: "cpython".into(),
            platform: "macosx-11.0-arm64".into(),
            machine: "arm64".into(),
            mac_ver: "26.5.1".into(),
            gil_disabled: false,
            glibc: String::new(),
        })
        .unwrap()
    }

    #[test]
    fn native_wheels_beat_pure_python_and_newer_macos_wins() {
        let r = mac_arm_313();
        let native = wheel_rank("numpy-2.5.5-cp313-cp313-macosx_14_0_arm64.whl", &r).unwrap();
        let older = wheel_rank("numpy-2.5.5-cp313-cp313-macosx_11_0_arm64.whl", &r).unwrap();
        let pure = wheel_rank("six-1.17.0-py2.py3-none-any.whl", &r).unwrap();
        assert!(native < older && older < pure);
        assert!(wheel_rank("x-1-cp39-abi3-macosx_10_12_universal2.whl", &r).is_some());
    }

    #[test]
    fn incompatible_wheels_are_rejected() {
        let r = mac_arm_313();
        for name in [
            "x-1-cp313-cp313-manylinux_2_17_x86_64.whl",
            "x-1-cp312-cp312-macosx_11_0_arm64.whl",
            "x-1-cp313-cp313-macosx_11_0_x86_64.whl",
            "x-1-cp313-cp313t-macosx_11_0_arm64.whl",
        ] {
            assert!(wheel_rank(name, &r).is_none(), "{name}");
        }
    }
}
