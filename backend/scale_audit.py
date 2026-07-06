import sys, os, numpy as np
sys.path.insert(0, '.')
from engine.ml_model import _generate_normal_vectors, FEATURE_NAMES

UNITS = {
    'auth_failure_count':     'count (integer)',
    'new_device_flag':        'binary (0 or 1)',
    'geo_mismatch_flag':      'binary (0 or 1)',
    'concurrent_session_flag':'binary (0 or 1)',
    'has_high_value_tx':      'binary (0 or 1)',
    'tx_amount_normalized':   'ratio (0.0-1.0)',
    'time_delta_auth_to_tx':  'minutes',
    'beneficiary_is_new':     'binary (0 or 1)',
    'velocity_score':         'events/hour',
    'access_time_anomaly':    'binary (0 or 1)',
}

print('=' * 90)
print('FEATURE SCALE AUDIT - Training Corpus Ranges')
print('=' * 90)
print()

header = "  %-28s %-22s %8s %8s %8s  %s" % ("Feature", "Unit", "Min", "Max", "Range", "Per-segment ranges")
print(header)
sep = "  %-28s %-22s %8s %8s %8s  %s" % ("-"*28, "-"*22, "-"*8, "-"*8, "-"*8, "-"*40)
print(sep)

global_ranges = {}
for j, feat in enumerate(FEATURE_NAMES):
    seg_ranges = {}
    g_min = float('inf')
    g_max = float('-inf')
    for seg in ['HNI', 'RETAIL', 'CORPORATE']:
        X = _generate_normal_vectors(seg, n=1000)
        col = X[:, j]
        s_min, s_max = col.min(), col.max()
        seg_ranges[seg] = (s_min, s_max)
        g_min = min(g_min, s_min)
        g_max = max(g_max, s_max)
    
    rng = g_max - g_min
    global_ranges[feat] = (g_min, g_max, rng)
    
    seg_str = '  '.join('%s:[%.1f,%.1f]' % (s, seg_ranges[s][0], seg_ranges[s][1]) for s in ['HNI','RETAIL','CORPORATE'])
    line = "  %-28s %-22s %8.2f %8.2f %8.2f  %s" % (feat, UNITS[feat], g_min, g_max, rng, seg_str)
    print(line)

print()
print('=' * 90)
print('SCALE IMBALANCE ANALYSIS')
print('=' * 90)
print()

sorted_feats = sorted(global_ranges.items(), key=lambda x: x[1][2], reverse=True)
largest_name, (_, _, largest_range) = sorted_feats[0]

nonzero = [(n, r) for n, (_, _, r) in sorted_feats if r > 0]
smallest_nz_name, smallest_nz_range = nonzero[-1]

print("  Largest range:  %s = %.2f" % (largest_name, largest_range))
print("  Smallest range: %s = %.2f" % (smallest_nz_name, smallest_nz_range))
print("  Ratio:          %.1fx" % (largest_range / smallest_nz_range))
print()

print('  Feature ranges ranked (descending):')
for name, (mn, mx, rng) in sorted_feats:
    ratio = rng / smallest_nz_range if smallest_nz_range > 0 else 0
    bar = '#' * min(int(ratio), 60)
    print("    %-28s range=%8.2f  (%5.1fx)  %s" % (name, rng, ratio, bar))

print()
print('=' * 90)
print('INFERENCE-TIME RANGES (what correlator.py can actually produce)')
print('=' * 90)
print()
print("  Feature                      Possible inference range      Notes")
print("  ----------------------------  --------------------------   -----")
print("  auth_failure_count            0 to ~10+                    count of MFA_FAILURE in 15min window")
print("  new_device_flag               0 or 1                       binary")
print("  geo_mismatch_flag             0 or 1                       binary")
print("  concurrent_session_flag       0 or 1                       binary")
print("  has_high_value_tx             0 or 1                       binary")
print("  tx_amount_normalized          0.0 to 1.0                   amount/seg_avg, capped at 1.0")
print("  time_delta_auth_to_tx         0.0 to 900.0                 minutes between last auth and first tx")
print("  beneficiary_is_new            0 or 1                       binary")
print("  velocity_score                1.0 to ~50+                  count of events in 60min window")
print("  access_time_anomaly           0 or 1                       binary")
print()
print("  NOTE: time_delta_auth_to_tx at inference is computed as")
print("  (first_tx_time - last_auth_time).total_seconds() / 60.0")
print("  With a 15-minute correlation window, the theoretical max is 15.0 minutes.")
print("  But the correlator also looks at auth events from the full window,")
print("  so actual max depends on event timing.")
