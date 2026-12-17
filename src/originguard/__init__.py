"""OriginGuard: an agent may only act on targets the user named."""

from importlib.metadata import version

from .guard import Blocked, Decision, Guard, Session
from .policy import PolicyError

__all__ = ["Blocked", "Decision", "Guard", "PolicyError", "Session"]
__version__ = version("originguard")
