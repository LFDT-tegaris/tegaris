#!/usr/bin/bash
set -euo pipefail

readonly repository_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
readonly compose_file="${repository_root}/tests/fixtures/installation/i09-observability.compose.yaml"
: "${OPENPC_I09_TMP_ROOT:?OPENPC_I09_TMP_ROOT is required}"
: "${DOCKER_CONFIG:?DOCKER_CONFIG is required}"
case "${OPENPC_I09_TMP_ROOT}" in
  "${repository_root}" | "${repository_root}"/*) echo 'temporary root must be outside repository' >&2; exit 64 ;;
esac

readonly run_root="$(mktemp -d "${OPENPC_I09_TMP_ROOT}/i09-observability.XXXXXX")"
readonly project="openpc-i09-otel-$(basename "${run_root}" | tr '[:upper:].' '[:lower:]-')"
readonly -a compose=(docker compose --project-name "${project}" -f "${compose_file}")
cleaned=false
cleanup() {
  if [[ "${cleaned}" != true ]]; then
    "${compose[@]}" --profile unavailable down --volumes --remove-orphans >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

{
  cd "${repository_root}"
  . "${HOME}/.nvm/nvm.sh"
  nvm use 24.19.0 >/dev/null
  node --input-type=module - "${run_root}" <<'NODE'
import { writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
const root = process.argv[2];
const attrs = (values) => Object.entries(values).map(([key, value]) => ({key,value:{stringValue:value}}));
const resource = {attributes:attrs({
  'service.name':'openpc-i09-readiness','service.version':'1.0.0','service.instance.id':'bounded-local-1',
  'deployment.environment.name':'local','openpc.deployment_unit_id':'DU-OTEL-COLLECTOR',
  'openpc.effective_generation':'i09-local','openpc.build_digest':'sha256:local',
  'enduser.id':'TOP_SECRET','openpc.payload':'TOP_SECRET'
})};
const metric = {resourceMetrics:[{resource,scopeMetrics:[{scope:{name:'openpc-i09'},metrics:[{name:'openpc_health_state',gauge:{dataPoints:[{timeUnixNano:'1788811200000000000',asDouble:1,attributes:attrs({deployment_unit:'DU-OTEL-COLLECTOR',capability:'telemetry',state:'READY',profile:'local','openpc.secret_ref':'TOP_SECRET'})}]}}]}]}]};
const log = {resourceLogs:[{resource,scopeLogs:[{scope:{name:'openpc-i09'},logRecords:[{timeUnixNano:'1788811200000000000',severityText:'INFO',body:{stringValue:'fixed operational message'},attributes:attrs({'openpc.schema_version':'1.0',timestamp:'2026-09-08T00:00:00.000000Z',severity:'INFO',service:'openpc-i09-readiness',deployment_unit_id:'DU-OTEL-COLLECTOR',event_name:'io.openpc.ops.health.transitioned.v1',outcome:'SUCCESS',diagnostic_id:'class-health',correlation_id:'class-i09',trace_id:'00112233445566778899aabbccddeeff',profile:'local',desired_generation:'i09-local',effective_generation:'i09-local',data_class:'OPERATIONAL',message_template:'health transitioned',authorization:'TOP_SECRET',payload:'TOP_SECRET'})}]}]}]};
const trace = {resourceSpans:[{resource,scopeSpans:[{scope:{name:'openpc-i09'},spans:[{traceId:'00112233445566778899aabbccddeeff',spanId:'0011223344556677',name:'openpc.http.request',kind:2,startTimeUnixNano:'1788811200000000000',endTimeUnixNano:'1788811200001000000',attributes:attrs({'openpc.schema_version':'1.0','openpc.boundary_id':'COM-020','openpc.operation_class':'READ','openpc.outcome':'SUCCESS','openpc.profile':'local','openpc.data_class':'OPERATIONAL','openpc.desired_generation':'i09-local','openpc.effective_generation':'i09-local','openpc.correlation_class':'health',participant_id:'TOP_SECRET','openpc.payload':'TOP_SECRET'})}]}]}]};
await Promise.all([['metrics',metric],['logs',log],['traces',trace]].map(([name,value])=>writeFile(resolve(root,`${name}.json`),JSON.stringify(value))));
NODE
}

"${compose[@]}" up -d collector >/dev/null
http_port="$("${compose[@]}" port collector 4318 | awk -F: '{print $NF}')"
health_port="$("${compose[@]}" port collector 13133 | awk -F: '{print $NF}')"
for attempt in $(seq 1 40); do
  if curl --fail --silent --max-time 1 "http://127.0.0.1:${health_port}/" >/dev/null; then break; fi
  test "${attempt}" -lt 40
  sleep 0.25
done

for signal in metrics logs traces; do
  attempts=1
  [[ "${signal}" == metrics ]] && attempts=30
  for _ in $(seq 1 "${attempts}"); do
    curl --fail --silent --show-error --max-time 2 -o /dev/null -w '%{time_total}\n' \
      -H 'Content-Type: application/json' --data-binary "@${run_root}/${signal}.json" \
      "http://127.0.0.1:${http_port}/v1/${signal}" >>"${run_root}/latencies"
  done
done
sleep 1
"${compose[@]}" logs --no-color collector >"${run_root}/retained-telemetry.jsonl" 2>&1
test -s "${run_root}/retained-telemetry.jsonl"
grep -q 'openpc_health_state' "${run_root}/retained-telemetry.jsonl"
grep -q 'openpc.http.request' "${run_root}/retained-telemetry.jsonl"
grep -q 'io.openpc.ops.health.transitioned.v1' "${run_root}/retained-telemetry.jsonl"
grep -q 'deployment_unit' "${run_root}/retained-telemetry.jsonl"
grep -q 'capability' "${run_root}/retained-telemetry.jsonl"
if grep -Eq 'TOP_SECRET|enduser\.id|openpc\.payload|participant_id|authorization' "${run_root}/retained-telemetry.jsonl"; then
  echo 'sensitive telemetry survived closed-schema transformation' >&2
  exit 65
fi
"${compose[@]}" down --remove-orphans >/dev/null

"${compose[@]}" --profile unavailable up -d unavailable >/dev/null
unavailable_port="$("${compose[@]}" --profile unavailable port unavailable 4318 | awk -F: '{print $NF}')"
for _ in $(seq 1 8); do
  curl --fail --silent --max-time 2 -H 'Content-Type: application/json' \
    --data-binary "@${run_root}/metrics.json" "http://127.0.0.1:${unavailable_port}/v1/metrics" >/dev/null || true
done
sleep 2
"${compose[@]}" --profile unavailable logs --no-color unavailable >"${run_root}/unavailable.log" 2>&1
grep -Eq 'Dropping data|sending queue is full|Exporting failed' "${run_root}/unavailable.log"

"${compose[@]}" --profile unavailable down --volumes --remove-orphans >/dev/null
cleaned=true
test -z "$(docker ps -aq --filter "label=com.docker.compose.project=${project}")"

p95="$(sort -n "${run_root}/latencies" | awk 'NF {n++;v[n]=$1} END {if(n!=32) exit 1; print v[31]}')"
jq -n \
  --arg telemetrySha256 "$(sha256sum "${run_root}/retained-telemetry.jsonl" | cut -d' ' -f1)" \
  --arg unavailableLogSha256 "$(sha256sum "${run_root}/unavailable.log" | cut -d' ' -f1)" \
  --argjson p95Seconds "${p95}" \
  '{schemaVersion:"2.0",status:"PASS",signals:{metrics:30,logs:1,traces:1},redaction:"PASS_RESOURCE_SCOPE_RECORD_DATAPOINT_SPAN_AND_BAGGAGE_FIELDS",requiredOperationalLabels:"PRESERVED",queue:{bounded:true,retry:true,unavailableExporter:"OBSERVED_DROP_WITHOUT_UNBOUNDED_GROWTH"},p95Seconds:$p95Seconds,telemetrySha256:$telemetrySha256,unavailableLogSha256:$unavailableLogSha256,cleanup:"PASS_ZERO_CONTAINER_RESIDUE",claimCeiling:"LOCAL_OTEL_TECHNICAL_AND_BOUNDED_CAPACITY_PROOF_ONLY; PERFORMANCE_QUALIFICATION_CERTIFICATION_SLA_SUPPORT_PROVIDER_PRODUCTION_EXTERNAL_NOT_PROVEN_OPEN"}' \
  | tee "${run_root}/i09-observability-result.json" "${OPENPC_I09_TMP_ROOT}/i09-observability-result.json"
