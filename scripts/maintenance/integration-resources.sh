#!/usr/bin/env bash
openpc_build_services=(control-worker fact-service policy-service identity-service participant-service control-api admin-web)
openpc_image_owner=openpc-r1-local-runtime-v1

openpc_image_tag() { printf 'openpc-r1-dev/%s:local' "$1"; }

openpc_require_execution() {
  local canonical
  canonical=$(git rev-parse --show-toplevel) || return
  bash "$canonical/scripts/maintenance/run-bounded.sh" --profile "$1" --reuse -- true
}

source "$(dirname -- "${BASH_SOURCE[0]}")/heavy-lock.sh"

openpc_other_retained_fixture_bytes() {
  local canonical
  canonical=$(git rev-parse --show-toplevel) || return
  timeout 30s node "$canonical/tests/integration/runtime-fixtures/rpc-journal-enospc-runtime.mjs" phase-reservation
}

# Dependency and complete resource admission; stdin is rendered Compose JSON.
openpc_target_service_order() {
  local configuration other_fixture_bytes
  configuration=$(cat) || return
  other_fixture_bytes=$(printf '%s' "$configuration" | openpc_other_retained_fixture_bytes) || return
  [[ $other_fixture_bytes =~ ^[0-9]{1,12}$ ]] || return 96
  printf '%s' "$configuration" | node --input-type=module -e '
    import fs from "node:fs";
    const config=JSON.parse(fs.readFileSync(0,"utf8"));
    const services=config.services;
    const fixture=config["x-openpc-rpc-enospc"];
    let fixtureBytes=0;
    if(fixture!==undefined) {
      if(JSON.stringify(Object.keys(fixture).sort())!==JSON.stringify(["additionalExternalMemoryBytes","identity"]) ||
        fixture.additionalExternalMemoryBytes!==320*1024**2 ||
        !/^[0-9a-f]{32}$/.test(fixture.identity?.token??"") ||
        fixture.identity?.volumeName!==`openpc-rpc-enospc-${fixture.identity.token}` ||
        !/^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(fixture.identity?.targetRuntimeId??""))
        throw Error("invalid external spool fixture reservation");
      // One reservation for the out-of-Compose keeper and filesystem. Do not
      // also add it as a selected service or trust a caller-provided amount.
      if(Object.values(services).some(s=>s.labels?.["io.openpc.fixture"]==="rpc-journal-enospc"))
        throw Error("duplicate spool fixture resource owner");
      fixtureBytes=fixture.additionalExternalMemoryBytes;
    }
    const retainedBytes=Number(process.argv[1]);
    const roots=process.argv.slice(2);
    const candidateLive=roots.includes("candidate-index-pg");
    const admitted=process.env.OPENPC_ADMITTED_EXTERNAL_MEMORY_KIB??"0";
    if(!/^[0-9]+$/.test(admitted))throw Error("invalid external memory admission");
    // Eight GiB remains the minimum supported target profile. Larger live
    // slices must have an explicit bounded admission and include the database
    // in their requested roots; an incidental dependency cannot activate it.
    const externalCap=Math.max(8*1024**3,Number(admitted)*1024);
    if(!Number.isSafeInteger(externalCap))throw Error("invalid external memory admission");
    function closure(ids) {
      const selected=new Set();
      function add(id) {
        if(selected.has(id))return;
        if(!services[id])throw Error(`missing service ${id}`);
        selected.add(id);
        for(const dependency of Object.keys(services[id].depends_on??{}))add(dependency);
        selected.delete(id);selected.add(id);
      }
      ids.forEach(add);return selected;
    }
    const startup=closure(roots);
    for(const id of startup) {
      if(!candidateLive && id!=="candidate-index-migrate" && services[id].depends_on?.["candidate-index-pg"])
        throw Error(`live candidate-index dependency: ${id}`);
    }
    const migration=new Set(["control-pg","fact-pg","candidate-index-pg","control-migrate","fact-migrate","candidate-index-migrate"]);
    for(const id of startup)if(id.endsWith("-migrate"))startup.delete(id);
    if(!candidateLive)startup.delete("candidate-index-pg");
    const target=closure([...startup,"runtime-target","runtime-envoy"]);
    if(closure(["runtime-target","runtime-envoy"]).has("participant-service"))
      throw Error("target acquired a live Participant dependency");
    for(const id of target) {
      if(!candidateLive && id!=="candidate-index-migrate" && services[id].depends_on?.["candidate-index-pg"])
        throw Error(`live candidate-index dependency: ${id}`);
    }
    target.delete("participant-service");
    for(const id of target)if(id.endsWith("-migrate"))target.delete(id);
    if(!candidateLive)target.delete("candidate-index-pg");
    for(const [phase,ids] of [["migration",migration],["startup",startup],["target",target]]) {
      // Include the bounded transient fixture/cleanup container.
      let bytes=128*1024**2+fixtureBytes+retainedBytes;
      for(const id of ids) {
        const value=services[id].mem_limit;
        if(!/^[1-9][0-9]*$/.test(String(value)))throw Error(`invalid memory cap ${id}`);
        const cap=Number(value);
        if(!Number.isSafeInteger(cap)||cap<=0)throw Error(`unbounded service ${id}`);
        bytes+=cap;
      }
      if(bytes>externalCap)throw Error(`target ${phase} exceeds external memory admission`);
      console.error(`OPENPC_TARGET_RESOURCE_PHASE|${phase}|bytes=${bytes}|cap=${externalCap}|fixture_bytes=${fixtureBytes}|other_retained_bytes=${retainedBytes}|union=verified`);
    }
    console.log([...startup].filter(id=>!id.endsWith("-pg")).join("\n"));
  ' "$other_fixture_bytes" "$@"
}
