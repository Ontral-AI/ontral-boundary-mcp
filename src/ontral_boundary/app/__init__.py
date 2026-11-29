"""BM-15 composition root: user configuration, ``compose(settings)`` and the ``Engine``.

Import the submodules directly (``ontral_boundary.app.compose``, ``.config``, ``.engine``,
``.signals``); this package imports only the standard ``logging`` module at import time, so
``boundary --help`` stays light.

Importing it attaches a ``logging.NullHandler`` to the ``ontral_boundary`` logger. A library logs
but never prints on its own: without a handler, Python's ``lastResort`` would print ERROR records
(with their tracebacks and exception text) to stderr in any script that uses the Python API without
configuring logging. The CLI installs its own handlers (stderr without tracebacks, and the local
log). The package ``__init__`` is BM-00's, so the handler is attached here, on every path to the engine.
"""

import logging as _logging

_ROOT_LOGGER = _logging.getLogger("ontral_boundary")
if not any(isinstance(h, _logging.NullHandler) for h in _ROOT_LOGGER.handlers):
    _ROOT_LOGGER.addHandler(_logging.NullHandler())

__all__: list[str] = []
