//! `/run/sbm/components/state.json` (`0644 root:sbm`, App. A.8).

use std::io;

use sbm_protocol::{
    BaseOsRelease, ComponentStatus, RUNTIME_STATE_MAX_BYTES, RuntimeComponentState,
};
use sbm_types::{ComponentId, SCHEMA_VERSION_V1};
use sbm_verify::{encode_capped, parse_strict_json};

use crate::fsutil::{chown_best_effort, read_bounded, write_atomic};
use crate::layout::Layout;
use crate::users::sbm_gid;

/// Every Linux component on its immutable base binary.
pub fn base_state(
    release: &BaseOsRelease,
    resolved: bool,
    note: Option<&str>,
) -> RuntimeComponentState {
    RuntimeComponentState {
        schema_version: SCHEMA_VERSION_V1.to_string(),
        base_abi: release.base_abi,
        production_trust: release.production_trust,
        boot_esp_resolved: resolved,
        components: ComponentId::LINUX
            .into_iter()
            .map(|id| ComponentStatus::base(id, note))
            .collect(),
    }
}

pub fn read_state(layout: &Layout) -> Option<RuntimeComponentState> {
    let bytes = read_bounded(&layout.state_json(), RUNTIME_STATE_MAX_BYTES as u64).ok()??;
    parse_strict_json(&bytes, RUNTIME_STATE_MAX_BYTES).ok()
}

pub fn write_state(layout: &Layout, state: &RuntimeComponentState) -> io::Result<()> {
    let bytes = encode_capped(state, RUNTIME_STATE_MAX_BYTES)
        .map_err(|e| io::Error::other(e.to_string()))?;
    let path = layout.state_json();
    write_atomic(&path, &bytes, 0o644)?;
    chown_best_effort(&path, 0, sbm_gid(layout));
    Ok(())
}

/// Replace (or append) the status of one component.
pub fn set_status(state: &mut RuntimeComponentState, status: ComponentStatus) {
    match state
        .components
        .iter_mut()
        .find(|c| c.component == status.component && c.asset_name == status.asset_name)
    {
        Some(slot) => *slot = status,
        None => state.components.push(status),
    }
}

/// Current status of a Linux component (base if unrecorded).
pub fn status_of(state: &RuntimeComponentState, id: ComponentId) -> ComponentStatus {
    state
        .status(id)
        .cloned()
        .unwrap_or_else(|| ComponentStatus::base(id, None))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inputs::fallback_release;
    use crate::testutil::scratch;
    use sbm_protocol::ComponentSource;

    #[test]
    fn roundtrip_and_update() {
        let layout = Layout::at(scratch("state"));
        std::fs::create_dir_all(layout.components()).unwrap();
        let mut state = base_state(&fallback_release(), false, Some("boot_esp_unresolved"));
        assert_eq!(state.components.len(), 4);
        assert!(
            state
                .components
                .iter()
                .all(|c| c.source == ComponentSource::Base)
        );
        let mut status = ComponentStatus::base(ComponentId::Ctl, None);
        status.source = ComponentSource::Ram;
        set_status(&mut state, status);
        assert_eq!(state.components.len(), 4);
        write_state(&layout, &state).unwrap();
        let back = read_state(&layout).unwrap();
        assert_eq!(back, state);
        assert_eq!(
            status_of(&back, ComponentId::Ctl).source,
            ComponentSource::Ram
        );
    }
}
