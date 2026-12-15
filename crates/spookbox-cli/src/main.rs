//! Single-binary CLI and gateway entrypoint for Spookbox.

use spookbox_gateway::gateway_protocol_version;

fn banner() -> String {
    format!(
        "spookbox {} (protocol v{})",
        env!("CARGO_PKG_VERSION"),
        gateway_protocol_version()
    )
}

fn main() {
    println!("{}", banner());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn banner_contains_package_version_and_protocol() {
        let text = banner();
        assert!(text.starts_with("spookbox "));
        assert!(text.contains("protocol v1"));
    }
}
