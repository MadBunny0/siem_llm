#!/bin/sh
# The previous broad collector is deliberately disabled. Use the
# explicitly approved Linux metadata profile from the SIEM.
printf '%s\n' 'Legacy evidence collector disabled.' >&2
exit 2
