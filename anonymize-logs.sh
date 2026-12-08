#!/bin/sh
# Launcher for anonymize-logs. Can be symlinked anywhere on the PATH:
#   ln -s "$PWD/anonymize-logs.sh" ~/.local/bin/anonymize-logs
# Looks for the jar next to this script, then in target/ (after "mvn package").
set -e

self="$0"
# Follow symlinks so the jar is found from the real location.
while [ -L "$self" ]; do
  link=$(readlink "$self")
  case "$link" in
    /*) self="$link" ;;
    *) self="$(dirname "$self")/$link" ;;
  esac
done
dir=$(cd "$(dirname "$self")" && pwd)

for jar in "$dir/anonymize-logs.jar" "$dir/target/anonymize-logs.jar"; do
  [ -f "$jar" ] && break
done
if [ ! -f "$jar" ]; then
  echo "anonymize-logs: jar not found, build it first: (cd \"$dir\" && mvn package)" >&2
  exit 1
fi

if [ -n "$JAVA_HOME" ]; then
  java="$JAVA_HOME/bin/java"
else
  java=java
fi
if ! command -v "$java" >/dev/null 2>&1; then
  echo "anonymize-logs: java not found, install a JDK 11+ or set JAVA_HOME" >&2
  exit 1
fi

# Shared profiles: profiles/ next to this script, a clone of the private anonymize-logs-profiles repository.
# JAVA_OPTS for a very large input, e.g. JAVA_OPTS=-Xmx4g (the placeholder maps grow with distinct values).
# shellcheck disable=SC2086
exec "$java" $JAVA_OPTS -Danonymize.logs.profiles="$dir/profiles" -jar "$jar" "$@"
