//! Whether a guest's architecture fits a host: the one answer every place that offers a guest a
//! host asks (the placement view, a migration preflight), beside [`crate::allowed`].
//!
//! A guest built for one architecture does not start on another, and no pin or preference can
//! make it. The check is not a rule an operator sets or clears, so it is not a [`crate::Rule`]:
//! it only ever denies, and its reason says which two architectures differ.

/// What decides the question for one guest and one host. Architectures are PVE's names
/// (`amd64`, `arm64`), as the inventory holds them; `None` is not known, and is never filled in
/// here with a default.
#[derive(Clone, Copy, Debug, Default)]
pub struct ArchFit<'a> {
    /// The guest's architecture (`Host::guest_arch` of the host it runs on).
    pub guest: Option<&'a str>,
    /// The candidate host's architecture.
    pub host: Option<&'a str>,
    /// The candidate host is an appliance, a small board that only runs what it was built for:
    /// there, a guest or a board whose architecture is not known is not offered, because a wrong
    /// "yes" would put an x86 guest on an arm board.
    pub appliance: bool,
}

/// Why the guest may not be offered `host`, or `None` when nothing in its architecture stops it.
pub fn arch_refusal(host: &str, f: ArchFit<'_>) -> Option<String> {
    match (f.guest, f.host) {
        (Some(g), Some(h)) if g != h => Some(format!(
            "the guest is {g} and {host} is {h}: a guest cannot run on another architecture"
        )),
        (Some(_), Some(_)) => None,
        (None, _) if f.appliance => Some(format!(
            "{host} is an appliance and the guest's architecture is not known, so it is not offered there"
        )),
        (_, None) if f.appliance => Some(format!(
            "{host} is an appliance whose architecture has not been read, so a guest is not offered there"
        )),
        _ => None,
    }
}
