"""BM-06: read-only environment inspection.

``service.InspectionService`` answers "what exactly is this environment?" without executing
anything: BM-01's safe walk and readers, BM-04's adapter description, BM-02's identity hashing
and store. Submodules: :mod:`.service`, :mod:`.manifest`, :mod:`.dockerfile`,
:mod:`.observations`, :mod:`.summary`, :mod:`.facts` and :mod:`.source`. Import from the
submodules; this package module imports nothing.
"""

__all__: list[str] = []
