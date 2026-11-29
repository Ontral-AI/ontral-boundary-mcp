"""BM-05: the Docker execution backend and sandbox topologies.

Untrusted environment, grader, solution, probe and model-generated code runs only inside fresh
Docker containers started through the ``docker`` CLI with argument vectors (``shell=False``):
:mod:`.docker_cli` (the only place a host process is started), :mod:`.capabilities` (what the
backend can do, never raising), :mod:`.plan` (re-validation and hardening flags), :mod:`.build`,
:mod:`.run`, :mod:`.compose_override`, :mod:`.topology`, :mod:`.copy`, :mod:`.cleanup` and
:mod:`.receipts`. Import from the submodules; this package module imports nothing.
"""

__all__: list[str] = []
