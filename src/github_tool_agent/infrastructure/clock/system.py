from datetime import UTC, datetime

from github_tool_agent.domain.shared.value_objects import Timestamp


class SystemClock:
    def now(self) -> Timestamp:
        return Timestamp(datetime.now(UTC))
