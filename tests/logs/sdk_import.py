"""
Import helper for tests that need the real ``instana_client`` SDK.

Several older test modules replace ``instana_client`` in ``sys.modules`` with mocks at import
time and only restore it at the end of the session. A test collected after them would then fail
to import any module that needs a real SDK submodule. ``import_with_real_sdk`` imports a module
while the real SDK is visible again, then puts the mocks back, so it works both when the mocks
are present and when they are not.
"""

import importlib
import sys
import types
from typing import Tuple


def _is_sdk_module(name: str) -> bool:
    return name == "instana_client" or name.startswith("instana_client.")


def _sdk_is_real() -> bool:
    module = sys.modules.get("instana_client")
    return module is None or (isinstance(module, types.ModuleType) and hasattr(module, "__file__"))


def import_with_real_sdk(*module_names: str) -> Tuple[types.ModuleType, ...]:
    """Import ``module_names`` against the real SDK and return them (a single name returns a tuple of one)."""
    if _sdk_is_real():
        return tuple(importlib.import_module(name) for name in module_names)

    mocked = {name: mod for name, mod in sys.modules.items() if _is_sdk_module(name)}
    for name in mocked:
        del sys.modules[name]
    try:
        return tuple(importlib.import_module(name) for name in module_names)
    finally:
        for name in [n for n in sys.modules if _is_sdk_module(n)]:
            del sys.modules[name]
        sys.modules.update(mocked)
