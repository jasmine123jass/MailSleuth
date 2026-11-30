from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any


@dataclass
class CostEvent:
    provider: str
    action: str
    units: int = 1
    estimated_cost_usd: float = 0.0
    latency_ms: int = 0
    status: str = "success"
    note: str = ""


class CostTracker:
    """Tracks estimated monetary cost and operational usage per investigation."""

    def __init__(self, budget_usd: float = 0.05) -> None:
        if budget_usd < 0:
            raise ValueError("Budget cannot be negative")
        self.budget_usd = float(budget_usd)
        self.events: list[CostEvent] = []

    def record(
        self,
        provider: str,
        action: str,
        *,
        units: int = 1,
        estimated_cost_usd: float = 0.0,
        latency_ms: int = 0,
        status: str = "success",
        note: str = "",
    ) -> None:
        if units < 0 or estimated_cost_usd < 0 or latency_ms < 0:
            raise ValueError("Cost, units, and latency must be non-negative")
        self.events.append(
            CostEvent(
                provider=provider,
                action=action,
                units=units,
                estimated_cost_usd=estimated_cost_usd,
                latency_ms=latency_ms,
                status=status,
                note=note,
            )
        )

    @property
    def total_cost_usd(self) -> float:
        return round(sum(event.estimated_cost_usd for event in self.events), 8)

    @property
    def total_latency_ms(self) -> int:
        return sum(event.latency_ms for event in self.events)

    @property
    def total_calls(self) -> int:
        return sum(event.units for event in self.events)

    @property
    def budget_remaining_usd(self) -> float:
        return round(max(0.0, self.budget_usd - self.total_cost_usd), 8)

    @property
    def within_budget(self) -> bool:
        return self.total_cost_usd <= self.budget_usd

    def as_rows(self) -> list[dict[str, Any]]:
        return [asdict(event) for event in self.events]

    @staticmethod
    def estimate_token_cost(
        input_tokens: int,
        output_tokens: int,
        input_price_per_million: float,
        output_price_per_million: float,
    ) -> float:
        """Generic LLM cost formula; prices are supplied by the user/config.

        This intentionally avoids hard-coding a model price that may change.
        """
        values = (
            input_tokens,
            output_tokens,
            input_price_per_million,
            output_price_per_million,
        )
        if any(value < 0 for value in values):
            raise ValueError("Token counts and prices must be non-negative")
        return (
            input_tokens * input_price_per_million
            + output_tokens * output_price_per_million
        ) / 1_000_000
