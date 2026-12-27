import json

# Compare original vs fixed ground truth
gt_orig = json.load(open('test_data/witfoo_precinct6/ground_truth/all_ground_truth.json'))
gt_fixed = json.load(open('test_data/witfoo_precinct6_fixed/ground_truth/all_ground_truth.json'))

print('Original GT labels:', len(gt_orig['labels']))
print('Fixed GT labels:', len(gt_fixed['labels']))

# Check if they're the same
orig_ids = set(lbl['event_id'] for lbl in gt_orig['labels'])
fixed_ids = set(lbl['event_id'] for lbl in gt_fixed['labels'])
print('Original IDs == Fixed IDs:', orig_ids == fixed_ids)
print('Original IDs:', len(orig_ids))
print('Fixed IDs:', len(fixed_ids))

# Show a few original IDs
print('Original sample:', list(orig_ids)[:3])
print('Fixed sample:', list(fixed_ids)[:3])
