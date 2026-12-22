# Synthetic evaluation methodology

Run python -m backend.evaluation.run. Seed 49021 varies timing and latency across three deterministic repetitions for each of ten labeled scenarios. The unit is a final scenario classification. Uptime baseline flags any failed availability and assigns application failure; BGP baseline flags any detected BGP anomaly and assigns suspected routing. NET-TRACE computes its correlation decision from actual normalized observations and anomaly rules.

Binary positives are substantive incident classes; normal and insufficient-evidence cases are negative. Exact classification accuracy includes abstentions as their own category. Detection latency measures seconds from first event to first positive prediction, conditional on true incident and positive prediction. The JSON gives counts, precision, recall, F1, false positive rate, abstention rate, confusion matrices, per-trial labels and latency. These variants derive from development fixtures and share assumptions with rules, so generalization cannot be inferred. Independent curated/labeled Internet data is a later research milestone.

