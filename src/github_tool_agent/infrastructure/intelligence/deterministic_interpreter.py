from github_tool_agent.application.services.discovery import DeterministicRequirementInterpreter


class DeterministicInterpreterAdapter(DeterministicRequirementInterpreter):
    """Deterministic provider-independent fallback interpreter."""
