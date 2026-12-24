//! Subdomínio de execução de ações desktop, kill-switch e rate-limit de `ContainmentGate`.
//!
//! Este módulo congela o contrato público de `ContainmentGate` para o fluxo desktop:
//! - `ContainmentGate::with_desktop_policy`
//! - `ContainmentGate::desktop_policy`
//! - `ContainmentGate::trigger_desktop_kill_switch`
//! - `ContainmentGate::is_desktop_kill_switch_engaged`
//! - `ContainmentGate::execute_desktop_action`
//! - `ContainmentGate::execute_desktop_action_at`

#[cfg(test)]
mod contract_tests {
    use crate::containment::ContainmentGate;
    use crate::desktop::{DesktopAction, DesktopDriver, DesktopWindowPolicy};
    use crate::safety_plane::{ContainmentRejection, DesktopExecutionReceipt};
    use arkhe_jules_core::{Timestamp, WorkIntent};

    type ExecuteDesktopActionFn = fn(
        &ContainmentGate,
        &WorkIntent,
        &DesktopAction,
        &dyn DesktopDriver,
    ) -> Result<DesktopExecutionReceipt, ContainmentRejection>;
    type ExecuteDesktopActionAtFn = fn(
        &ContainmentGate,
        &WorkIntent,
        &DesktopAction,
        &dyn DesktopDriver,
        Timestamp,
    )
        -> Result<DesktopExecutionReceipt, ContainmentRejection>;

    #[test]
    fn desktop_containment_public_contract_signatures_are_frozen() {
        let _with_policy: fn(ContainmentGate, DesktopWindowPolicy) -> ContainmentGate =
            ContainmentGate::with_desktop_policy;
        let _desktop_policy: fn(&ContainmentGate) -> Option<&DesktopWindowPolicy> =
            ContainmentGate::desktop_policy;
        let _trigger_kill_switch: fn(&ContainmentGate) =
            ContainmentGate::trigger_desktop_kill_switch;
        let _is_kill_switch_engaged: fn(&ContainmentGate) -> bool =
            ContainmentGate::is_desktop_kill_switch_engaged;
        let _execute_action: ExecuteDesktopActionFn = ContainmentGate::execute_desktop_action;
        let _execute_action_at: ExecuteDesktopActionAtFn =
            ContainmentGate::execute_desktop_action_at;
    }
}
