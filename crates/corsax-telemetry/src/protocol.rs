//! Display label for the active plugin's backend protocol.

/// Fallback shown when neither a protocol name nor a display name is available.
pub const UNKNOWN_PROTOCOL_LABEL: &str = "Unknown";

/// Returns the protocol label for the active plugin.
///
/// The optional `protocol_name` from the plugin's `hello` response is preferred.
/// An absent or whitespace-only value falls back to the plugin display name and
/// finally to [`UNKNOWN_PROTOCOL_LABEL`].
#[must_use]
pub fn protocol_label(protocol_name: Option<&str>, plugin_display_name: Option<&str>) -> String {
    [protocol_name, plugin_display_name]
        .into_iter()
        .flatten()
        .map(str::trim)
        .find(|value| !value.is_empty())
        .map_or_else(|| UNKNOWN_PROTOCOL_LABEL.to_owned(), str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_name_is_trimmed_and_preferred() {
        assert_eq!(
            protocol_label(Some("  WireGuard  "), Some("Example Plugin")),
            "WireGuard"
        );
    }

    #[test]
    fn missing_or_empty_protocol_name_falls_back_to_display_name() {
        assert_eq!(
            protocol_label(None, Some("Example Plugin")),
            "Example Plugin"
        );
        assert_eq!(
            protocol_label(Some("   "), Some(" Example Plugin ")),
            "Example Plugin"
        );
    }

    #[test]
    fn missing_or_empty_names_fall_back_to_unknown() {
        assert_eq!(protocol_label(None, None), UNKNOWN_PROTOCOL_LABEL);
        assert_eq!(protocol_label(Some(""), Some("  ")), UNKNOWN_PROTOCOL_LABEL);
        assert_eq!(protocol_label(None, Some("")), UNKNOWN_PROTOCOL_LABEL);
    }
}
