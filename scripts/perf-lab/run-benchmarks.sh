#!/usr/bin/env bash
set -e

help() {
  echo "This script runs benchmarks."
  echo "It assumes you have the following things installed on your machine:"
  echo "  - git (https://github.com/git-guides/install-git)"
  echo "  - jbang (https://www.jbang.dev/download)"
  echo "  - jq (https://stedolan.github.io/jq)"
  echo
  echo "IMPORTANT: You need to have enough cpus in order to run this script. We recommend 14 cpus minimum allocated as follows:"
  echo "  - 4 CPUs for the application"
  echo "  - 3 CPUs for PostgreSQL"
  echo "  - 3 CPUs for the OpenTelemetry stack"
  echo "  - 3 CPUs for the load generator"
  echo "  - 1 CPU for monitoring the system during test execution"
  echo "  - 1 CPU for the time to first request measurement"
  echo "      NOTE: This CPU can share one of the cpus from the load generator, since the TTFR & load measurements are not done at the same time."
  echo
  echo "Using a tool like 'lscpu -e' can help you understand how many CPUs you have available and how best to allocate them."
  echo "  - Its important to avoid sharing physical cores between workloads and keep workloads on the same NUMA node when possible."
  echo
  echo "See https://github.com/quarkusio/spring-quarkus-perf-comparison/blob/main/scripts/perf-lab/README.md#usage for more information."
  echo
  echo "Syntax: run-benchmarks.sh [options]"
  echo "options:"
  echo "  --cpus-app <CPUS_APP>                                   CPU list for the application (e.g. 0,2,4,6)"
  echo "                                                              Default: ${CPUS_APP}"
  echo "  --cpus-db <CPUS_DB>                                     CPU list for the database (e.g. 8,10,12)"
  echo "                                                              Default: ${CPUS_DB}"
  echo "  --cpus-first-request <CPUS_FIRST_REQUEST>               CPU for time-to-first-request measurement (e.g. 1)"
  echo "                                                              Default: ${CPUS_FIRST_REQUEST}"
  echo "  --cpus-load-gen <CPUS_LOAD_GEN>                         CPU list for the load generator (e.g. 1,3,5)"
  echo "                                                              Default: ${CPUS_LOAD_GEN}"
  echo "  --cpus-monitoring <CPUS_MONITORING>                     CPU for monitoring (e.g. 7)"
  echo "                                                              Default: ${CPUS_MONITORING}"
  echo "  --cpus-otel <CPUS_OTEL>                                 CPU list for the OpenTelemetry stack (e.g. 14,16,18)"
  echo "                                                              Default: ${CPUS_OTEL}"
  echo "  --description <DESCRIPTION>                             A human-readable description to be added to the run output"
  echo "  --drop-fs-caches                                        Purge/drop OS filesystem caches between iterations"
  echo "  --extra-qdup-args <EXTRA_QDUP_ARGS>                     Any extra arguments that need to be passed to qDup ahead of the qDup scripts"
  echo "                                                              NOTE: This is an advanced option. Make sure you know what you are doing when using it."
  echo "  --graalvm-home <GRAALVM_HOME>                           Path to a locally installed GraalVM/Mandrel distribution"
  echo "                                                              If set, this takes precedence over --graalvm-version"
  echo "  --graalvm-version <GRAALVM_VERSION>                     The GraalVM version to use if running any native tests (from SDKMAN)"
  echo "                                                              Default: ${GRAALVM_VERSION}"
  echo "                                                              Ignored if --graalvm-home is set"
  echo "  --host <HOST>                                           The HOST to run the benchmarks on"
  echo "                                                              LOCAL is a keyword that can be used to run everything on the local machine"
  echo "                                                              Default: ${HOST}"
  echo "  --iterations <ITERATIONS>                               The number of iterations to run each test"
  echo "                                                              Default: ${ITERATIONS}"
  echo "  --java-home <JAVA_HOME>                                 Path to a locally installed Java distribution"
  echo "                                                              If set, this takes precedence over --java-version"
  echo "  --java-version <JAVA_VERSION>                           The Java version to use (from SDKMAN)"
  echo "                                                              Default: ${JAVA_VERSION}"
  echo "                                                              Ignored if --java-home is set"
  echo "  --jvm-args <JVM_ARGS>                                   Any runtime JVM args to be passed to the apps"
  echo "  --jvm-memory <JVM_MEMORY>                               JVM Memory setting (i.e. -Xmx -Xmn -Xms)"
  echo "                                                              Default: ${JVM_MEMORY}"
  echo "  --native-quarkus-build-options <NATIVE_QUARKUS_OPTS>    Native build options to be passed to Quarkus native build process"
  echo "  --native-spring3-build-options <NATIVE_SPRING3_OPTS>    Native build options to be passed to Spring 3.x native build process"
  echo "  --native-spring4-build-options <NATIVE_SPRING4_OPTS>    Native build options to be passed to Spring 4.x native build process"
  echo "  --output-dir <OUTPUT_DIR>                               The directory containing the run output"
  echo "                                                              Default: ${OUTPUT_DIR}"
  echo "  --profiler <PROFILER>                                   Enable profiling"
  echo "                                                              Accepted values: none, jfr, syncjfr, flamegraph, bpf, epsilon, nolla"
  echo "                                                              'jfr' and 'flamegraph' use async-profiler. 'syncjfr' uses the built-in JVM Java Flight Recorder (JFR)."
  echo "                                                              'bpf' counts allocations per HotSpot entry point with bpftrace uprobes (Linux, root, uprobes; see helpers/bpf.yml)."
  echo "                                                              'epsilon' takes two class histograms (jcmd GC.class_histogram -all) around the load window, for runs with"
  echo "                                                              -XX:+UseEpsilonGC; needs --epsilon-dump-dir (see helpers/epsilon.yml)."
  echo "                                                              'nolla' runs the load-test JVM with --enable-preview and the Nolla agent, then writes the Nolla report;"
  echo "                                                              needs --nolla-agent, --nolla-cli and --nolla-dir (see helpers/nolla.yml)."
  echo "                                                              Default: ${PROFILER}"
  echo "  --profiler-events <EVENTS>                              async-profiler events (jfr, flamegraph)"
  echo "                                                              Default: ${PROFILER_EVENTS}"
  echo "  --profiler-args <ARGS>                                  extra asprof options (jfr, flamegraph), e.g. '--alloc 1 --cstack vmx'"
  echo "  --profiler-window <steady|load>                         async-profiler window: 'steady' = 10 s, 10 s into the load;"
  echo "                                                              'load' = the whole load, warm-up included (as with bpf)"
  echo "                                                              epsilon: 'steady' = first dump in the pause before the load phase;"
  echo "                                                              'load' = first dump before the warm-up"
  echo "  --epsilon-dump-dir <DIR>                                Absolute directory for the epsilon histograms (on <HOST>)"
  echo "                                                              Default: ${PROFILER_WINDOW}"
  echo "  --epsilon-start-delay <DURATION>                       epsilon window steady: first dump this long after the load generator starts"
  echo "                                                              Default: 135s (warm-up 2m + half of the 30s pause)"
  echo "  --nolla-agent <JAR>                                     nolla: the Nolla agent jar (nolla.agent.jar)"
  echo "  --nolla-cli <JAR>                                       nolla: the Nolla CLI launcher jar (nolla.cli.jar), run with the app's java"
  echo "  --nolla-dir <DIR>                                       nolla: absolute directory (on <HOST>) for the agent's run directories"
  echo "                                                              (nolla.<runtime>-<iteration>/, with report.html and report.json)"
  echo "  --nolla-options <OPTIONS>                               nolla: extra agent options, comma-separated key=value, e.g. workCounter=..."
  echo "  --load-params <PARAMS>                                  Hyperfoil template parameters for the load test, e.g."
  echo "                                                              '-PWARMUP_DURATION=30s -PLOAD_DURATION=10s' (see load-tests/*.hf.yml)"
  echo "  --async-profiler-home <DIR>                             use this async-profiler build (with bin/asprof, lib/) instead of"
  echo "                                                              downloading a release (JDK 28 needs a build newer than 4.6)"
  echo "  --quarkus-build-config-args <QUARKUS_BUILD_CONFIG_ARGS> Quarkus app configuration properties fixed at build time"
  echo "  --quarkus-version <QUARKUS_VERSION>                     The Quarkus version to use"
  echo "                                                              Default: Whatever version is set in pom.xml of the Quarkus app"
  echo "                                                              NOTE: Its a good practice to set this manually to ensure proper version"
  echo "  --repo-branch <SCM_REPO_BRANCH>                         The branch in the SCM repo"
  echo "                                                              Default: '${SCM_REPO_BRANCH}'"
  echo "  --repo-url <SCM_REPO_URL>                               The SCM repo url"
  echo "                                                              Default: '${SCM_REPO_URL}'"
  echo "  --runtimes <RUNTIMES>                                   The runtimes to test, separated by commas"
  echo "                                                              Accepted values (1 or more of): quarkus3-jvm, quarkus3-leyden, quarkus3-virtual, quarkus3-virtual-leyden, quarkus3-native, spring3-jvm, spring3-leyden, spring3-virtual, spring3-virtual-leyden, spring3-jvm-aot, spring3-native, spring4-jvm, spring4-leyden, spring4-virtual, spring4-virtual-leyden, spring4-jvm-aot, spring4-native"
  echo "                                                              Default: 'quarkus3-jvm,quarkus3-leyden,quarkus3-virtual,quarkus3-virtual-leyden,quarkus3-native,spring3-jvm,spring3-leyden,spring3-jvm-aot,spring3-virtual,spring3-virtual-leyden,spring3-native,spring4-jvm,spring4-leyden,spring4-virtual,spring4-virtual-leyden,spring4-jvm-aot,spring4-native'"
  echo "  --run-identifier <RUN_IDENTIFIER>                       An optional identifier for this run to be added to the run output"
  echo "  --scenario <SCENARIO>                                   The scenario to run"
  echo "                                                              Accepted values: tuned, ootb"
  echo "                                                              Default: Depends on the value of --repo-branch"
  echo "                                                                If --repo-branch == 'main', then default == 'tuned"
  echo "                                                                If --repo-branch == 'ootb', then default == 'ootb"
  echo "                                                                If --repo-branch == anything else, then default == 'tuned"
  echo "                                                              'tuned' applies various performance tuning settings to the JVM and OS (generally from the 'main' branch)"
  echo "                                                              'ootb' runs with out-of-the-box/default settings (generally from the 'ootb' branch)"
  echo "  --springboot3-version <SPRING_BOOT3_VERSION>            The Spring Boot 3.x version to use"
  echo "                                                              Default: Whatever version is set in pom.xml of the Spring Boot 3 app"
  echo "                                                              NOTE: Its a good practice to set this manually to ensure proper version"
  echo "  --springboot4-version <SPRING_BOOT4_VERSION>            The Spring Boot 4.x version to use"
  echo "                                                              Default: Whatever version is set in pom.xml of the Spring Boot 4 app"
  echo "                                                              NOTE: Its a good practice to set this manually to ensure proper version"
  echo "  --tests <TESTS_TO_RUN>                                  The tests to run, separated by commas"
  echo "                                                              Accepted values (1 or more of): measure-build-times, measure-time-to-first-request, measure-rss, run-load-test"
  echo "                                                              Default: 'measure-time-to-first-request,measure-rss,run-load-test'"
  echo "                                                              NOTE: Build times (measure-build-times) are always measured during the build phase"
  echo "  --user <USER>                                           The user on <HOST> to run the benchmark"
  echo "  --use-container-host-network                            Use host networking instead of port mapping on infra containers"
  echo "  --wait-time <WAIT_TIME>                                 Wait time (in seconds) to wait for things like application startup"
  echo "                                                              Default: ${WAIT_TIME}"
}

exit_abnormal() {
  echo
  help
  exit 1
}

validate_values() {
  if [ -z "$HOST" ]; then
    echo "!! [ERROR] Please set the HOST!!"
    exit_abnormal
  fi

  if [ "$HOST" != "LOCAL" -a -z "$USER" ]; then
    echo "!! [ERROR] Please set the USER!!"
    exit_abnormal
  fi

  if [ -z "$OUTPUT_DIR" ]; then
    echo " [ERROR] Please set the OUTPUT_DIR!!"
    exit_abnormal
  fi

  if [ ! -d "$OUTPUT_DIR" ]; then
    mkdir -p $OUTPUT_DIR
  fi
}

# validate_nolla: prints an error and returns 1 unless --profiler nolla has absolute paths for the agent jar, the CLI
# jar and the directory (on <HOST>: helpers/nolla.yml checks that they exist there), and
# the extra options are key=value pairs without the out= that helpers/nolla.yml sets
validate_nolla() {
  [[ "$PROFILER" == "nolla" ]] || return 0
  local opt opts
  if [[ "$NOLLA_AGENT" != /*.jar ]]; then
    echo "!! [ERROR] --profiler nolla needs --nolla-agent with the absolute path of the agent jar (got '$NOLLA_AGENT')!!"
    return 1
  fi
  if [[ "$NOLLA_CLI" != /*.jar ]]; then
    echo "!! [ERROR] --profiler nolla needs --nolla-cli with the absolute path of the CLI launcher jar (got '$NOLLA_CLI')!!"
    return 1
  fi
  if [[ "$NOLLA_DIR" != /* ]]; then
    echo "!! [ERROR] --profiler nolla needs --nolla-dir with an absolute directory (got '$NOLLA_DIR')!!"
    return 1
  fi
  if [[ -n "$NOLLA_OPTIONS" ]]; then
    IFS=, read -ra opts <<< "$NOLLA_OPTIONS"
    for opt in "${opts[@]}"; do
      if [[ ! "$opt" =~ ^[A-Za-z]+=[^[:space:]]+$ || "$opt" == out=* ]]; then
        echo "!! [ERROR] --nolla-options: '$opt' is not key=value, or is out= (set by --nolla-dir)!!"
        return 1
      fi
    done
  fi
}

print_values() {
  echo
  echo "#####################"
  echo "Configuration Values:"
  echo "  CPUS_APP=$CPUS_APP"
  echo "  CPUS_DB=$CPUS_DB"
  echo "  CPUS_OTEL=$CPUS_OTEL"
  echo "  CPUS_LOAD_GEN=$CPUS_LOAD_GEN"
  echo "  CPUS_MONITORING=$CPUS_MONITORING"
  echo "  CPUS_FIRST_REQUEST=$CPUS_FIRST_REQUEST"
  echo "  GRAALVM_HOME: $GRAALVM_HOME"
  echo "  GRAALVM_VERSION: $GRAALVM_VERSION"
  echo "  HOST: $HOST"
  echo "  ITERATIONS: $ITERATIONS"
  echo "  JAVA_HOME: $JAVA_HOME"
  echo "  JAVA_VERSION: $JAVA_VERSION"
  echo "  NATIVE_QUARKUS_BUILD_OPTIONS: $NATIVE_QUARKUS_BUILD_OPTIONS"
  echo "  NATIVE_SPRING3_BUILD_OPTIONS: $NATIVE_SPRING3_BUILD_OPTIONS"
  echo "  NATIVE_SPRING4_BUILD_OPTIONS: $NATIVE_SPRING4_BUILD_OPTIONS"
  echo "  PROFILER: $PROFILER"
  echo "  PROFILER_EVENTS: $PROFILER_EVENTS"
  echo "  PROFILER_ARGS: $PROFILER_ARGS"
  echo "  PROFILER_WINDOW: $PROFILER_WINDOW"
  echo "  ASYNC_PROFILER_HOME: $ASYNC_PROFILER_HOME"
  echo "  EPSILON_DUMP_DIR: $EPSILON_DUMP_DIR"
  echo "  EPSILON_START_DELAY: $EPSILON_START_DELAY"
  echo "  LOAD_PARAMS: $LOAD_PARAMS"
  echo "  NOLLA_AGENT: $NOLLA_AGENT"
  echo "  NOLLA_CLI: $NOLLA_CLI"
  echo "  NOLLA_DIR: $NOLLA_DIR"
  echo "  NOLLA_OPTIONS: $NOLLA_OPTIONS"
  echo "  QUARKUS_BUILD_CONFIG_ARGS: $QUARKUS_BUILD_CONFIG_ARGS"
  echo "  QUARKUS_VERSION: $QUARKUS_VERSION"
  echo "  RUNTIMES: ${RUNTIMES[@]}"
  echo "  SCENARIO: ${SCENARIO}"
  echo "  SPRING_BOOT3_VERSION: $SPRING_BOOT3_VERSION"
  echo "  SPRING_BOOT4_VERSION: $SPRING_BOOT4_VERSION"
  echo "  TESTS_TO_RUN: ${TESTS_TO_RUN[@]}"
  echo "  USER: $USER"
  echo "  JVM_MEMORY: $JVM_MEMORY"
  echo "  WAIT_TIME: $WAIT_TIME"
  echo "  SCM_REPO_URL: $SCM_REPO_URL"
  echo "  SCM_REPO_BRANCH: $SCM_REPO_BRANCH"
  echo "  DROP_OS_FILESYSTEM_CACHES: $DROP_OS_FILESYSTEM_CACHES"
  echo "  USE_CONTAINER_HOST_NETWORK: $USE_CONTAINER_HOST_NETWORK"
  echo "  JVM_ARGS: $JVM_ARGS"
  echo "  EXTRA_QDUP_ARGS: $EXTRA_QDUP_ARGS"
  echo "  OUTPUT_DIR: $OUTPUT_DIR"
  echo "  DESCRIPTION: '${DESCRIPTION}'"
  echo "  RUN_IDENTIFIER: '${RUN_IDENTIFIER}'"
  echo
}

make_json_array() {
  local items=($@)  # Split on whitespace into array
  local json="["
  local first=true

  for item in "${items[@]}"; do
    if [ "$first" = true ]; then
      first=false
    else
      json+=","
    fi

    json+="\"$item\""
  done

  json+="]"
  echo "$json"
}

# Counts the number of CPUs in a taskset --cpu-list specification.
# Handles: single CPUs (5), ranges (0-3), step ranges (0-7:2), and combinations (0-3,8,10-12).
count_cpus() {
  local cpu_list="$1"
  local count=0

  IFS=',' read -ra parts <<< "$cpu_list"
  for part in "${parts[@]}"; do
    if [[ "$part" =~ ^([0-9]+)-([0-9]+):([0-9]+)$ ]]; then
      # Step range: start-end:step
      local start="${BASH_REMATCH[1]}"
      local end="${BASH_REMATCH[2]}"
      local step="${BASH_REMATCH[3]}"
      count=$(( count + (end - start) / step + 1 ))
    elif [[ "$part" =~ ^([0-9]+)-([0-9]+)$ ]]; then
      # Range: start-end
      local start="${BASH_REMATCH[1]}"
      local end="${BASH_REMATCH[2]}"
      count=$(( count + end - start + 1 ))
    else
      # Single CPU
      count=$(( count + 1 ))
    fi
  done

  echo "$count"
}

setup_jbang() {
  if command -v jbang &> /dev/null; then
    echo "Using installed jbang ($(jbang --version))"
    JBANG_CMD="jbang"
  else
    echo "jbang not found locally. Using jbang wrapper..."
    
    # Download the jbang wrapper if it doesn't exist
    if [ ! -f ".jbang-wrapper" ]; then
      curl -Ls https://sh.jbang.dev -o .jbang-wrapper
      chmod +x .jbang-wrapper
    fi
    
    JBANG_CMD="./.jbang-wrapper"
  fi
}

calculate_scenario() {
  if [[ -n "$SCENARIO_SET_BY_USER" ]]; then
    return  # User explicitly set the scenario, so we don't override it
  fi

  if [[ "$SCM_REPO_BRANCH" == "main" ]]; then
    SCENARIO="tuned"
  elif [[ "$SCM_REPO_BRANCH" == "ootb" ]]; then
    SCENARIO="ootb"
  fi
}

run_benchmarks() {
# jbang -Dqdup.console.level="ALL" qDup@hyperfoil \

  if [[ "$HOST" == "LOCAL" ]]; then
    local target="LOCAL"
    USER=$(whoami)
  else
    local target="${USER}@${HOST}"
  fi

#print_values

#  jbang qDup@hyperfoil --trace="target" \

${JBANG_CMD} io.hyperfoil.tools:qDup:0.11.0 \
    -B ${OUTPUT_DIR} \
    -ix \
    ${EXTRA_QDUP_ARGS} \
    ./main.yml \
    ./helpers/ \
    -S config.jvm.graalvm.home="${GRAALVM_HOME}" \
    -S config.jvm.graalvm.version=${GRAALVM_VERSION} \
    -S config.jvm.home="${JAVA_HOME}" \
    -S config.jvm.version=${JAVA_VERSION} \
    -S config.quarkus.native_build_options="${NATIVE_QUARKUS_BUILD_OPTIONS}" \
    -S config.jvm.args="${JVM_ARGS}" \
    -S config.profiler.name=${PROFILER} \
    -S config.resources.app_cpus="$(count_cpus "${CPUS_APP}")" \
    -S config.resources.cpu.app="${CPUS_APP}" \
    -S config.resources.cpu.db="${CPUS_DB}" \
    -S config.resources.cpu.load_generator="${CPUS_LOAD_GEN}" \
    -S config.resources.cpu.1st_request="${CPUS_FIRST_REQUEST}" \
    -S config.resources.cpu.monitor="${CPUS_MONITORING}" \
    -S config.resources.cpu.otel="${CPUS_OTEL}" \
    -S config.springboot3.version=${SPRING_BOOT3_VERSION} \
    -S config.springboot4.version=${SPRING_BOOT4_VERSION} \
    -S config.jvm.memory="${JVM_MEMORY}" \
    -S config.quarkus.build_config_args="${QUARKUS_BUILD_CONFIG_ARGS}" \
    -S config.quarkus.version=${QUARKUS_VERSION} \
    -S config.springboot3.native_build_options="${NATIVE_SPRING3_BUILD_OPTIONS}" \
    -S config.springboot4.native_build_options="${NATIVE_SPRING4_BUILD_OPTIONS}" \
    -S config.profiler.events="${PROFILER_EVENTS}" \
    -S config.profiler.args="${PROFILER_ARGS}" \
    -S config.profiler.window="${PROFILER_WINDOW}" \
    -S config.profiler.async_profiler_home="${ASYNC_PROFILER_HOME}" \
    -S config.profiler.epsilon_dump_dir="${EPSILON_DUMP_DIR}" \
    -S config.profiler.epsilon_start_delay="${EPSILON_START_DELAY}" \
    -S config.load.params="${LOAD_PARAMS}" \
    -S config.profiler.nolla_agent="${NOLLA_AGENT}" \
    -S config.profiler.nolla_cli="${NOLLA_CLI}" \
    -S config.profiler.nolla_dir="${NOLLA_DIR}" \
    -S config.profiler.nolla_options="${NOLLA_OPTIONS}" \
    -S config.repo.branch=${SCM_REPO_BRANCH} \
    -S config.repo.url=${SCM_REPO_URL} \
    -S config.repo.scenario=${SCENARIO} \
    -S config.run.description="${DESCRIPTION}" \
    -S config.run.identifier="${RUN_IDENTIFIER}" \
    -S config.run.dropOsFilesystemCaches=${DROP_OS_FILESYSTEM_CACHES} \
    -S config.run.useContainerHostNetwork=${USE_CONTAINER_HOST_NETWORK} \
    -S env.run.host.user=${USER} \
    -S env.run.host.target=${target} \
    -S env.run.host.name=${HOST} \
    -S config.num_iterations=${ITERATIONS} \
    -S PROJ_REPO_NAME="$(basename ${SCM_REPO_URL} .git)" \
    -S RUNTIMES="$(make_json_array $RUNTIMES)" \
    -S PAUSE_TIME=${WAIT_TIME} \
    -S TESTS="$(make_json_array $TESTS_TO_RUN)"
}

# Only run main logic when executed directly (not when sourced)
if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then

  # Define defaults
  CPUS_APP="0-3"
  CPUS_DB="4-6"
  CPUS_OTEL="7-9"
  CPUS_LOAD_GEN="10-12"
  CPUS_MONITORING="13"
  CPUS_FIRST_REQUEST="10"
  DESCRIPTION=""
  RUN_IDENTIFIER=""
  SCM_REPO_URL="https://github.com/quarkusio/spring-quarkus-perf-comparison.git"
  SCM_REPO_BRANCH="main"
  SCENARIO="tuned"
  SCENARIO_SET_BY_USER=""
  GRAALVM_HOME=""
  GRAALVM_VERSION="25.0.2-graalce"
  HOST="LOCAL"
  ITERATIONS="3"
  JAVA_HOME=""
  JAVA_VERSION="25.0.2-tem"
  NATIVE_QUARKUS_BUILD_OPTIONS=""
  NATIVE_SPRING3_BUILD_OPTIONS=""
  NATIVE_SPRING4_BUILD_OPTIONS=""
  PROFILER="none"
  PROFILER_EVENTS="cpu,alloc"
  PROFILER_ARGS=""
  PROFILER_WINDOW="steady"
  ASYNC_PROFILER_HOME=""
  EPSILON_DUMP_DIR=""
  EPSILON_START_DELAY="135s"
  LOAD_PARAMS=""
  NOLLA_AGENT=""
  NOLLA_CLI=""
  NOLLA_DIR=""
  NOLLA_OPTIONS=""
  QUARKUS_BUILD_CONFIG_ARGS=""
  QUARKUS_VERSION=""
  ALLOWED_RUNTIMES=("quarkus3-jvm" "quarkus3-leyden" "quarkus3-virtual" "quarkus3-virtual-leyden" "quarkus3-native" "spring3-jvm" "spring3-leyden" "spring3-virtual" "spring3-virtual-leyden" "spring3-jvm-aot" "spring3-native" "spring4-jvm" "spring4-leyden" "spring4-virtual" "spring4-virtual-leyden" "spring4-jvm-aot" "spring4-native")
  DEFAULT_RUNTIMES=("quarkus3-jvm" "quarkus3-leyden" "quarkus3-virtual" "quarkus3-virtual-leyden" "quarkus3-native" "spring3-jvm" "spring3-leyden" "spring3-virtual" "spring3-virtual-leyden" "spring3-native" "spring4-jvm" "spring4-leyden" "spring4-virtual" "spring4-virtual-leyden" "spring4-native")
  RUNTIMES=${DEFAULT_RUNTIMES[@]}
  SPRING_BOOT3_VERSION=""
  SPRING_BOOT4_VERSION=""
  ALLOWED_TESTS_TO_RUN=("measure-build-times" "measure-time-to-first-request" "measure-rss" "run-load-test")
  DEFAULT_TESTS_TO_RUN=("measure-time-to-first-request" "measure-rss" "run-load-test")
  TESTS_TO_RUN=${DEFAULT_TESTS_TO_RUN[@]}
  USER=""
  JVM_MEMORY="-Xms512m -Xmx512m"
  WAIT_TIME="20"
  DROP_OS_FILESYSTEM_CACHES=false
  USE_CONTAINER_HOST_NETWORK=false
  JVM_ARGS=""
  EXTRA_QDUP_ARGS=""
  OUTPUT_DIR="/tmp"

  # Process the inputs - Manual parsing for portability
  while [[ $# -gt 0 ]]; do
    case "$1" in
      -h|--help)
        help
        exit 0
        ;;

      --description)
        DESCRIPTION="$2"
        shift 2
        ;;

      --run-identifier)
        RUN_IDENTIFIER="$2"
        shift 2
        ;;

      --jvm-args)
        JVM_ARGS="$2"
        shift 2
        ;;

      --repo-branch)
        SCM_REPO_BRANCH="$2"
        shift 2
        ;;

      --drop-fs-caches)
        DROP_OS_FILESYSTEM_CACHES=true
        shift
        ;;

      --use-container-host-network)
        USE_CONTAINER_HOST_NETWORK=true
        shift
        ;;

      --extra-qdup-args)
        EXTRA_QDUP_ARGS="$2"
        shift 2
        ;;

      --output-dir)
        OUTPUT_DIR="$2"
        shift 2
        ;;

      --graalvm-home)
        GRAALVM_HOME="$2"
        shift 2
        ;;

      --graalvm-version)
        GRAALVM_VERSION="$2"
        shift 2
        ;;

      --host)
        HOST="$2"
        shift 2
        ;;

      --iterations)
        ITERATIONS="$2"
        shift 2
        ;;

      --java-home)
        JAVA_HOME="$2"
        shift 2
        ;;

      --java-version)
        JAVA_VERSION="$2"
        shift 2
        ;;

      --repo-url)
        SCM_REPO_URL="$2"
        shift 2
        ;;

      --native-quarkus-build-options)
        NATIVE_QUARKUS_BUILD_OPTIONS="$2"
        shift 2
        ;;

      --native-spring3-build-options)
        NATIVE_SPRING3_BUILD_OPTIONS="$2"
        shift 2
        ;;

      --native-spring4-build-options)
        NATIVE_SPRING4_BUILD_OPTIONS="$2"
        shift 2
        ;;

      --profiler)
        if [[ "$2" =~ ^(none|jfr|syncjfr|flamegraph|bpf|epsilon|nolla)$ ]]; then
          PROFILER="$2"
        else
          echo "!! [ERROR] --profiler option must be one of (none, jfr, syncjfr, flamegraph, bpf, epsilon, nolla)!!"
          exit_abnormal
        fi
        shift 2
        ;;

      --profiler-events)
        PROFILER_EVENTS="$2"
        shift 2
        ;;

      --profiler-args)
        PROFILER_ARGS="$2"
        shift 2
        ;;

      --profiler-window)
        if [[ "$2" =~ ^(steady|load)$ ]]; then
          PROFILER_WINDOW="$2"
        else
          echo "!! [ERROR] --profiler-window option must be one of (steady, load)!!"
          exit_abnormal
        fi
        shift 2
        ;;

      --async-profiler-home)
        ASYNC_PROFILER_HOME="$(realpath "$2")"
        shift 2
        ;;

      --epsilon-dump-dir)
        EPSILON_DUMP_DIR="$2"
        shift 2
        ;;

      --epsilon-start-delay)
        EPSILON_START_DELAY="$2"
        shift 2
        ;;

      --load-params)
        LOAD_PARAMS="$2"
        shift 2
        ;;

      --nolla-agent)
        NOLLA_AGENT="$2"
        shift 2
        ;;

      --nolla-cli)
        NOLLA_CLI="$2"
        shift 2
        ;;

      --nolla-dir)
        NOLLA_DIR="$2"
        shift 2
        ;;

      --nolla-options)
        NOLLA_OPTIONS="$2"
        shift 2
        ;;

      --quarkus-build-config-args)
        QUARKUS_BUILD_CONFIG_ARGS="$2"
        shift 2
        ;;

      --quarkus-version)
        QUARKUS_VERSION="$2"
        shift 2
        ;;

      --runtimes)
        rt=($(IFS=','; echo $2))

        for item in "${rt[@]}"; do
          if [[ ! "${ALLOWED_RUNTIMES[@]}" =~ "${item}" ]]; then
            echo "!! [ERROR] --runtimes option must contain 1 or more of [${ALLOWED_RUNTIMES[@]}]!!"
            exit_abnormal
          fi
        done

        RUNTIMES=${rt[@]}
        shift 2
        ;;

      --scenario)
        if [[ "$2" =~ ^(tuned|ootb)$ ]]; then
          SCENARIO="$2"
          SCENARIO_SET_BY_USER="true"
        else
          echo "!! [ERROR] --scenario option must be one of (tuned, ootb)!!"
          exit_abnormal
        fi
        shift 2
        ;;

      --springboot3-version)
        SPRING_BOOT3_VERSION="$2"
        shift 2
        ;;

      --springboot4-version)
        SPRING_BOOT4_VERSION="$2"
        shift 2
        ;;

      --tests)
        ttr=($(IFS=','; echo $2))

        for item in "${ttr[@]}"; do
          if [[ ! "${ALLOWED_TESTS_TO_RUN[@]}" =~ "${item}" ]]; then
            echo "!! [ERROR] --tests option must contain 1 or more of [${ALLOWED_TESTS_TO_RUN[@]}]!!"
            exit_abnormal
          fi
        done

        TESTS_TO_RUN=${ttr[@]}
        shift 2
        ;;

      --user)
        USER="$2"
        shift 2
        ;;

      --jvm-memory)
        JVM_MEMORY="$2"
        shift 2
        ;;

      --wait-time)
        WAIT_TIME="$2"
        shift 2
        ;;

      --cpus-app)
        CPUS_APP="$2"
        shift 2
        ;;

      --cpus-db)
        CPUS_DB="$2"
        shift 2
        ;;

      --cpus-otel)
        CPUS_OTEL="$2"
        shift 2
        ;;

      --cpus-load-gen)
        CPUS_LOAD_GEN="$2"
        shift 2
        ;;

      --cpus-monitoring)
        CPUS_MONITORING="$2"
        shift 2
        ;;

      --cpus-first-request)
        CPUS_FIRST_REQUEST="$2"
        shift 2
        ;;

      -*)
        echo "!! [ERROR] Unknown option: $1"
        exit_abnormal
        ;;

      *)
        echo "!! [ERROR] Unexpected argument: $1"
        exit_abnormal
        ;;
    esac
  done

  if [[ "$PROFILER" == "epsilon" && "$EPSILON_DUMP_DIR" != /* ]]; then
    echo "!! [ERROR] --profiler epsilon needs --epsilon-dump-dir with an absolute directory!!"
    exit_abnormal
  fi

  validate_nolla || exit_abnormal

  # Strip measure-build-times from TESTS_TO_RUN - it always runs during the build phase
  filtered_tests=()
  for item in ${TESTS_TO_RUN[@]}; do
    if [[ "$item" != "measure-build-times" ]]; then
      filtered_tests+=("$item")
    fi
  done
  TESTS_TO_RUN=${filtered_tests[@]}

  validate_values
  calculate_scenario
  print_values
  setup_jbang
  run_benchmarks

fi
