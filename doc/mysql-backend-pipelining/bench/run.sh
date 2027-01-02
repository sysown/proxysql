#!/usr/bin/env bash
# Usage: bash run.sh /path/to/proxysql /path/to/extracted/mysql-root NEW_RESULTS_DIR [benchmark|paired|timing|pressure|adaptive|followers|cooldown|cooldown-near|ordinary|metadata]
# Use "metadata multirow" for range reads with 10, 100 and 1000 rows.
set -euo pipefail
export LC_ALL=C
umask 077
here=$(dirname "$(realpath "$0")")
suite=${4:-shadow}
case "$suite" in
    shadow) profile=shadow ;;
    benchmark|paired|timing|pressure|adaptive|followers|cooldown|cooldown-near|ordinary|metadata) profile=benchmark ;;
    *) exit 1 ;;
esac
binary=$(realpath "$1")
if [[ "$suite" == followers ]]; then
    total=$(realpath "${5:?provide the total-latency comparison binary}")
    test -x "$total" && ! cmp -s "$binary" "$total" || exit 1
fi
mysqlroot=$(realpath "$2")
test -x "$binary" && test -x "$mysqlroot/usr/sbin/mysqld" || exit 1
test "$(id -u)" != 0 || { echo "Run as an ordinary user" >&2; exit 1; }
mkdir "$3"
cd "$3"
scratch=$(mktemp -d "$PWD/fixture.XXXXXXXX")
container=
cleanup() {
    if [[ -n $container ]]; then
        docker stop -t 2 "$container" >/dev/null
    fi
    python3 -c 'import shutil, sys; shutil.rmtree(sys.argv[1])' "$scratch"
}
trap cleanup EXIT
cp "$binary" "$scratch/proxysql"
cp "$here"/{setup,check,measure}.py "$scratch/"
if [[ "$suite" == ordinary || "$suite" == metadata ]]; then
    cp "$here"/{range_select,warning_point_select,metadata_select}.lua "$scratch/"
fi
container=$(docker run --rm -d --network none --cap-add NET_ADMIN --ulimit nofile=65536:65536 \
    --mount type=bind,src=/usr,dst=/usr,readonly \
    --mount "type=bind,src=$mysqlroot,dst=/mysql84,readonly" \
    --mount "type=bind,src=$scratch,dst=/bench" ubuntu:24.04 sleep 7200)
run=(docker exec -u "$(id -u):$(id -g)" -w /bench "$container" /usr/bin/python3)
if [[ "$suite" == ordinary || "$suite" == metadata ]]; then
    run=(docker exec -u "$(id -u):$(id -g)" -e PIPELINE_BENCH_WORKERS=1 -e PIPELINE_BENCH_CONNECTIONS=10
         -w /bench "$container" /usr/bin/python3)
fi
net=(docker exec "$container" tc)
"${run[@]}" setup.py
"${run[@]}" check.py "$profile" >check.log

arm() {
    local clients=${sweep_clients:-500}
    if [[ "$suite" == pressure && "$2" == 0 ]]; then clients=1; fi
    local suffix="" test_profile=$profile
    if [[ "$suite" == cooldown || "$suite" == cooldown-near || "$suite" == ordinary || "$suite" == metadata ]]; then
        suffix="-$clients"
        test_profile=cooldown
    fi
    "${run[@]}" measure.py "$@" "$test_profile" "$clients"
    cp "$scratch/runs.csv" .
    cp "$scratch/$1-$2-$3-$4-$5$suffix.log" .
}

# Put delay on MySQL responses only. All unclassified loopback traffic uses band 1.
delays=(0 100 500)
if [[ "$suite" == cooldown || "$suite" == cooldown-near ]]; then
    delays=(500 100 0)
    if [[ "$suite" == cooldown-near ]]; then delays=(500); fi
    sha256sum "$binary" | awk '{print $1}' > builds.txt
fi
if [[ "$suite" == followers ]]; then
    delays=(500 100 0)
    sha256sum "$total" "$binary" | awk '{print $1}' > builds.txt
fi
if [[ "$suite" == ordinary || "$suite" == metadata ]]; then
    delays=(0 100)
    sha256sum "$binary" | awk '{print $1}' > builds.txt
fi
if [[ "$suite" == metadata ]]; then delays=(0); fi
for delay in "${delays[@]}"; do
    if [[ "$suite" == pressure && "$delay" == 100 ]]; then continue; fi
    if ((delay)); then
        "${net[@]}" qdisc add dev lo root handle 1: prio bands 3 priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0
        "${net[@]}" qdisc add dev lo parent 1:3 handle 30: netem delay "${delay}us" limit 10000
        "${net[@]}" filter add dev lo parent 1: protocol ip prio 1 u32 match ip sport 27480 0xffff flowid 1:3
    fi
    if [[ "$suite" == metadata ]]; then
        shapes=(1-1 1-8 1-32 0-1 0-8 0-32 100-1 100-8 100-32)
        if [[ ${5:-} == multirow ]]; then shapes=(100-1 100-8 100-32 10-8 1000-8); fi
        for shape in "${shapes[@]}"; do
            for mode in off direct-rows direct-metadata; do
                arm "metadata-$shape" "$delay" "$mode" 1 500000
            done
            for mode in direct-metadata direct-rows off; do
                arm "metadata-$shape" "$delay" "$mode" 2 500000
            done
            if [[ "$shape" == 1-1 ]]; then
                for mode in direct-rows off direct-metadata; do arm metadata-1-1 "$delay" "$mode" 3 500000; done
                for mode in direct-metadata off direct-rows; do arm metadata-1-1 "$delay" "$mode" 4 500000; done
            fi
        done
    elif [[ "$suite" == ordinary ]]; then
        for workload in range text warnings-100 warnings-90 warnings-10 warnings-0; do
            if [[ "$workload" == warnings-* ]]; then
                a=warnings-capture
                b=warnings-learn
            else
                a=off
                b=direct-rows
            fi
            arm "$workload" "$delay" "$a" 1 500000
            arm "$workload" "$delay" "$b" 1 500000
            arm "$workload" "$delay" "$b" 2 500000
            arm "$workload" "$delay" "$a" 2 500000
        done
    elif [[ "$suite" == cooldown || "$suite" == cooldown-near ]]; then
        levels=(500)
        if ((delay == 500)); then levels=(500 1000 200 100 60 40 10); fi
        if [[ "$suite" == cooldown-near ]]; then levels=(44 50); fi
        for sweep_clients in "${levels[@]}"; do
            for mode in off benchmark bypass; do
                arm prepared "$delay" "$mode" 1 500000
            done
            for mode in bypass benchmark off; do
                arm prepared "$delay" "$mode" 2 500000
            done
        done
    elif [[ "$suite" == pressure ]]; then
        if ((delay == 0)); then
            arm prepared 0 off 1 1000000
            arm prepared 0 benchmark 1 1000000
        else
            for workload in prepared text mix; do
                arm "$workload" "$delay" benchmark 1 1000000
            done
        fi
    elif [[ "$suite" == followers ]]; then
        # Compare total, inter-reply, inter-reply, total. Each arm starts
        # a new proxy. Only the two timing implementations differ.
        cp "$total" "$scratch/proxysql"
        arm prepared "$delay" benchmark 1 500000
        cp "$binary" "$scratch/proxysql"
        arm prepared "$delay" benchmark 2 500000
        arm prepared "$delay" benchmark 3 500000
        cp "$total" "$scratch/proxysql"
        arm prepared "$delay" benchmark 4 500000
    elif [[ "$suite" == adaptive ]]; then
        arm prepared "$delay" off 1 500000
        arm prepared "$delay" benchmark 1 500000
    elif [[ "$suite" == timing ]]; then
        arm prepared "$delay" benchmark 1 1000
    else
        for workload in prepared text mix; do
            arm "$workload" "$delay" off 1 1000
            if [[ "$suite" != paired ]]; then arm "$workload" "$delay" shadow 1 1000; fi
            if [[ "$profile" == benchmark ]]; then
                # Use a high ceiling. The checkout wait estimate still applies.
                arm "$workload" "$delay" benchmark 1 1000000
                arm "$workload" "$delay" benchmark 2 1000000
            fi
            if [[ "$suite" != paired ]]; then arm "$workload" "$delay" shadow 2 1000; fi
            arm "$workload" "$delay" off 2 1000
        done
        if [[ "$suite" != paired ]]; then arm text "$delay" shadow 1 1000000; fi
    fi
    if ((delay)); then
        "${net[@]}" -s qdisc show dev lo | tee -a netem.log
        "${net[@]}" qdisc del dev lo root
    fi
done
python3 "$here/report.py" < runs.csv
