#!/bin/sh
# Runs the integration test of packages/broker in a throwaway container. The test runs the real
# `infisical broker start` on ports 53, 80 and 443 and points the container's resolver at it, so it must
# never run on the host itself.
#
#   CGO_ENABLED=0 GOOS=linux go build -o /tmp/broker/infisical .
#   CGO_ENABLED=0 GOOS=linux go test -c -o /tmp/broker/broker.test ./packages/broker
#   .github/scripts/broker-test.sh /tmp/broker alpine
#
# alpine and debian have the two system resolvers that differ most. docker adds a Docker daemon, which the
# container needs --privileged for.
set -eu

dir=${1:?usage: broker-test.sh <directory that holds infisical and broker.test> <alpine|debian|docker>}
case ${2:?usage: broker-test.sh <directory> <alpine|debian|docker>} in
  alpine) image=alpine:3.22 flags= setup='apk add -q curl ca-certificates' ;;
  debian) image=debian:12-slim flags= setup='apt-get update -qq && apt-get install -y -qq curl ca-certificates >/dev/null' ;;
  docker) image=docker:27-dind flags=--privileged setup='apk add -q curl ca-certificates
    (dockerd >/var/log/dockerd.log 2>&1 &)
    for i in $(seq 1 60); do docker info >/dev/null 2>&1 && break; sleep 1; done
    docker info >/dev/null 2>&1 || { tail -20 /var/log/dockerd.log; echo "the Docker daemon did not start"; exit 1; }
    export BROKER_TEST_DOCKER=1' ;;
  *) echo "unknown machine: $2"; exit 1 ;;
esac

docker run --rm $flags --entrypoint sh -v "$dir:/w:ro" \
  -e BROKER_TEST_ALLOWLIST_ONLY="${BROKER_TEST_ALLOWLIST_ONLY:-}" -e BROKER_TEST_DOCKER_AUTH="${BROKER_TEST_DOCKER_AUTH:-}" \
  -e BROKER_TEST_UPSTREAM="${BROKER_TEST_UPSTREAM:-}" \
  "$image" -c "
    set -eu
    $setup
    cp /w/infisical /w/broker.test /usr/local/bin/
    INFISICAL_BROKER_INTEGRATION=1 broker.test -test.run '^TestBrokerIntegration\$' -test.v
  "
