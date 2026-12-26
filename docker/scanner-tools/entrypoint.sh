#!/bin/sh
set -e
# Refresh templates on boot (bounded; ignore failures so API still starts)
nuclei -update-templates 2>/dev/null || true
exec "$@"
