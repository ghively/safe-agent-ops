"""Safe agent operations: a policy gateway that limits an AI agent to approved actions."""

from .gateway import Gateway, Result
from .policy import Decision, Outcome, Policy, PolicyError, decide

__all__ = ["Gateway", "Result", "Decision", "Outcome", "Policy", "PolicyError", "decide"]
__version__ = "0.1.0"
