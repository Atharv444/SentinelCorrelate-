"""Engine package for SentinelCorrelate correlation, scoring, and explainability."""

from .correlator import build_feature_vector
from .rule_engine import evaluate_patterns
from .ml_model import score_feature_vector, train_models, load_models
from .explainer import build_explanation
from .cross_account import detect_cross_account_signals
