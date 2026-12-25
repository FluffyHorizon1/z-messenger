#!/bin/sh
# Compatibility path. The image ENTRYPOINT is siem-entrypoint.sh, which
# prepares this data directory when its service user is z-kt and then
# drops privileges with su-exec.
exec /usr/local/bin/siem-entrypoint.sh z-kt "$@"
