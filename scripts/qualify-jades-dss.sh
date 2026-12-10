#!/usr/bin/env bash
set -euo pipefail

# Independent ETSI baseline qualification. Maven resolves the pinned DSS
# distribution; the entire live corpus and its generated test keys are temporary.
cd -- "$(dirname -- "$0")/.."
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

maven=${MAVEN:-mvn}
java=${JAVA_HOME:+$JAVA_HOME/bin/}java
"$maven" -B -ntp -f scripts/interop/jades/pom.xml \
  "-Djades.build.directory=$work/build" "-Dmdep.outputFile=$work/classpath" \
  compile org.apache.maven.plugins:maven-dependency-plugin:3.11.0:build-classpath

export JADES_DSS_JAVA="$java"
export JADES_DSS_CLASSPATH="$work/build/classes:$(cat "$work/classpath")"
export JADES_DSS_FIXTURES="$work/fixtures"
export CARGO_TARGET_DIR="$work/target"
"$java" -cp "$JADES_DSS_CLASSPATH" JadesOracle setup "$JADES_DSS_FIXTURES"
cargo nextest run --locked -p structured-jades --test lifecycle \
  --run-ignored only --no-capture -E 'test(dss_round_trip_qualification)'
