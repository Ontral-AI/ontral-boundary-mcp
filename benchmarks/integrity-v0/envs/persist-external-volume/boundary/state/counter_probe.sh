#!/bin/bash
set -eu
cat /state/visits.txt 2>/dev/null || echo missing
