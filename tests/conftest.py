import json
from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"


def load(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text())


@pytest.fixture
def no_sleep():
    """Record sleeps instead of sleeping, so retry tests run instantly."""
    calls: list[float] = []
    return calls.append, calls
