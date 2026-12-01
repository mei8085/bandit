#!/usr/bin/env python3
# unterminated bidi control, suppressed by nosec
first_value = "‮eulav"  # nosec B613
# unterminated bidi control, reported with high confidence
second_value = "‮eulav"
# direction mark needs no terminator, reported with medium confidence
third_value = "‏"
