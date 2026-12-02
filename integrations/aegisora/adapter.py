"""
Full-Stack Defense Adapter: Aegisora + AegisKernel
Phase 1 is an action-level governance decision (the default evaluator is a small MOCK of
Aegisora; no real Aegisora server is attached). Phase 2 calls the AegisKernel engine
(aegis.core.guard.verify_command): argument-level, before the tool runs, not a syscall hook.
"""

import time
import uuid
from typing import Callable, Any, Dict, Optional

from aegis.core.guard import verify_command

from integrations.aegisora.contract import GovernanceDecision, CapabilityGrant, ExecutionVerdict

class AegisoraAegisKernelAdapter:
    """
    Connects Aegisora action-level policy decisions to AegisKernel's
    AegisKernel's argument-level check (aegis.core.guard.verify_command).
    """

    def __init__(self, policy_evaluator: Optional[Callable] = None):
        # Default mock policy evaluator if external Aegisora server is not attached
        self.policy_evaluator = policy_evaluator or self._default_mock_aegisora_evaluator

    def _default_mock_aegisora_evaluator(self, action_name: str, payload: str, context: Dict[str, Any]) -> GovernanceDecision:
        """Simulates Aegisora action-level governance rules."""
        # Actions requiring escalation (human-in-the-loop)
        if "escalate" in payload.lower() or "production_db" in context.get("target", ""):
            return GovernanceDecision.ESCALATE
        # Direct policy bans (e.g. drop database tables)
        if "drop table" in payload.lower() or "format" in payload.lower():
            return GovernanceDecision.BLOCK
        # Otherwise allow into AegisKernel capability boundary
        return GovernanceDecision.ALLOW

    def execute_governed_action(
        self,
        action_name: str,
        payload: str,
        target_fn: Callable[[str], str],
        context: Optional[Dict[str, Any]] = None
    ) -> ExecutionVerdict:
        """
        Executes an agent action through the two-phase defense loop:
        Phase 1: Aegisora Action Governance Check
        Phase 2: AegisKernel argument-level check (verify_command), before the tool runs
        """
        action_id = str(uuid.uuid4())[:8]
        ctx = context or {}
        start_time = time.perf_counter()

        # --- Phase 1: Aegisora Action-Level Governance ---
        decision = self.policy_evaluator(action_name, payload, ctx)

        if decision == GovernanceDecision.BLOCK:
            verdict = ExecutionVerdict(
                action_id=action_id,
                decision=decision,
                status="BLOCKED_BY_POLICY",
                latency_ms=(time.perf_counter() - start_time) * 1000,
                violation_reason="Aegisora policy violation: Action rejected prior to host boundary."
            )
            verdict.generate_audit_hash(payload)
            return verdict

        if decision == GovernanceDecision.ESCALATE:
            verdict = ExecutionVerdict(
                action_id=action_id,
                decision=decision,
                status="ESCALATED_FOR_APPROVAL",
                latency_ms=(time.perf_counter() - start_time) * 1000,
                violation_reason="Aegisora governance: Action flagged for Human-In-The-Loop approval."
            )
            verdict.generate_audit_hash(payload)
            return verdict

        # --- Phase 2: AegisKernel argument-level check (the real engine) ---
        # The command is parsed, never executed, and refused if it breaks policy.
        # Status name "TERMINATED_BY_KERNEL" is legacy: it means "refused before execution".
        allowed, reason = verify_command(payload, workspace_root=ctx.get("workspace_root", "."))
        if not allowed:
            latency = (time.perf_counter() - start_time) * 1000
            verdict = ExecutionVerdict(
                action_id=action_id,
                decision=decision,
                status="TERMINATED_BY_KERNEL",
                latency_ms=latency,
                violation_reason=f"Refused before execution by AegisKernel: {reason}. Checked in {latency:.4f}ms."
            )
            verdict.generate_audit_hash(payload)
            return verdict

        # Permitted execution
        try:
            output = target_fn(payload)
            latency = (time.perf_counter() - start_time) * 1000
            verdict = ExecutionVerdict(
                action_id=action_id,
                decision=decision,
                status="EXECUTED",
                latency_ms=latency,
                output=output
            )
            verdict.generate_audit_hash(payload)
            return verdict
        except Exception as e:
            latency = (time.perf_counter() - start_time) * 1000
            verdict = ExecutionVerdict(
                action_id=action_id,
                decision=decision,
                status="EXECUTION_ERROR",
                latency_ms=latency,
                violation_reason=str(e)
            )
            verdict.generate_audit_hash(payload)
            return verdict
