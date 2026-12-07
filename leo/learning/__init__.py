"""Adaptive learning loop.

After every scan, confirmed findings are ingested into a persistent JSON knowledgebase
(``learned_patterns.json``). Probers read it at startup and extend their probe lists,
so the tool gets better at finding similar vulnerabilities on each new target.
"""

from .learner import ScanLearner
from .models import PatternStore
from .store import PatternStoreFile

__all__ = ["PatternStore", "PatternStoreFile", "ScanLearner"]
