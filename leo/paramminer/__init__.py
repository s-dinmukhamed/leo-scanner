"""Hidden-parameter discovery (Arjun-style).

Finds query parameters an endpoint silently accepts — especially id parameters
(``userId``, ``studentId`` …) that are the usual lever for bypassing an ownership
filter. Discovered id-like params are the leads the IDOR/BOLA agent should test.
Read-only (GET).
"""

from .miner import ParamMiner, classify
from .models import EndpointParams, ParamMinerConfig, ParamMinerResult

__all__ = ["ParamMiner", "classify", "EndpointParams", "ParamMinerConfig", "ParamMinerResult"]
