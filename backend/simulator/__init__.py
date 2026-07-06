"""Simulator package for SentinelCorrelate event generation."""

from .telemetry import generate_telemetry_event
from .transactions import generate_transaction_event
from .segments import SEGMENTS, get_segment_for_user, is_new_account
from .inject_attack import run_attack_sequence, ATTACK_SEQUENCE
