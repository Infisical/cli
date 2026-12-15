#!/bin/sh
# Runs an integration test of packages/broker in a throwaway privileged container with its own Docker daemon.
# The tests run the real `infisical ci-broker start`, which rewrites the firewall and removes sudo, so they
# must never run on the host itself.
#
#   CGO_ENABLED=0 GOOS=linux go build -o /tmp/broker/infisical .
#   CGO_ENABLED=0 GOOS=linux go test -c -o /tmp/broker/broker.test ./packages/broker
#   .github/scripts/broker-firewall-test.sh /tmp/broker [test name]
set -eu

dir=${1:?usage: broker-firewall-test.sh <directory that holds infisical and broker.test> [test name]}
test=${2:-TestRunnerIntegration}

docker run --rm --privileged --entrypoint sh -v "$dir:/w:ro" \
  -e BROKER_TEST_WARN="${BROKER_TEST_WARN:-}" -e BROKER_TEST_DOCKER_AUTH="${BROKER_TEST_DOCKER_AUTH:-}" \
  -e BROKER_TEST_FIREWALL_ONLY="${BROKER_TEST_FIREWALL_ONLY:-}" -e BROKER_TEST_NAME="$test" \
  docker:27-dind -c '
    set -eu
    apk add -q curl ca-certificates shadow
    (dockerd >/var/log/dockerd.log 2>&1 &)
    for i in $(seq 1 60); do docker info >/dev/null 2>&1 && break; sleep 1; done
    docker info >/dev/null 2>&1 || { tail -20 /var/log/dockerd.log; echo "the Docker daemon did not start"; exit 1; }
    cp /w/infisical /w/broker.test /usr/local/bin/
    INFISICAL_CI_BROKER_INTEGRATION=1 broker.test -test.run "^${BROKER_TEST_NAME}$" -test.v
  '
