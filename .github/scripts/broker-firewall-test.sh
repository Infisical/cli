#!/bin/sh
# Runs TestRunnerIntegration (packages/broker) in a throwaway privileged container with its own Docker daemon.
# The test rewrites the firewall and removes sudo, so it must never run on the host itself.
#
#   CGO_ENABLED=0 GOOS=linux go test -c -o /tmp/broker/broker.test ./packages/broker
#   .github/scripts/broker-firewall-test.sh /tmp/broker
set -eu

dir=${1:?usage: broker-firewall-test.sh <directory that holds broker.test>}

docker run --rm --privileged --entrypoint sh -v "$dir:/w:ro" \
  -e BROKER_TEST_WARN="${BROKER_TEST_WARN:-}" -e BROKER_TEST_DOCKER_AUTH="${BROKER_TEST_DOCKER_AUTH:-}" \
  docker:27-dind -c '
    set -eu
    apk add -q curl ca-certificates shadow
    (dockerd >/var/log/dockerd.log 2>&1 &)
    for i in $(seq 1 60); do docker info >/dev/null 2>&1 && break; sleep 1; done
    docker info >/dev/null 2>&1 || { tail -20 /var/log/dockerd.log; echo "the Docker daemon did not start"; exit 1; }
    cp /w/broker.test /usr/local/bin/
    INFISICAL_CI_BROKER_INTEGRATION=1 broker.test -test.run "^TestRunnerIntegration$" -test.v
  '
