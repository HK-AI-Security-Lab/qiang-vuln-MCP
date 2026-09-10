# Normal Fragment Reassembly Negative Source

## Source Refs

### normal_fragment_reassembly:S1

Fragment reassembly uses bounded queues, strict memory thresholds, overlap rejection, and timeouts to avoid resource exhaustion under random offsets.

### normal_fragment_reassembly:S2

The algorithm keeps queue operations bounded and discards invalid overlapping fragments early. This document describes normal defensive behavior.
