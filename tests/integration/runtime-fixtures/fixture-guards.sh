# Invoked by the fixture in a fresh Bash process as well as by this runner.
# Reconstruct inputs from arguments; never recurse into the fixture helper.
openpc_owned_compose_preflight() {
  local owned_root=$1 compose_json=$2 spool=${3:-0} owner ancestor expected
  openpc_require_heavy_lock || return
  expected="$owned_root/.openpc-local-runtime-owner"
  [[ $owned_root == /* && ! -L $owned_root && ! -L $expected && -f $expected ]] || return 96
  [[ $(realpath -e "$owned_root") == "$owned_root" ]] || return 96
  owner=${OPENPC_RUNTIME_OWNER_PID:-}
  [[ $owner =~ ^[1-9][0-9]*$ ]] || return 96
  ancestor=$$
  while [[ $ancestor -gt 1 && $ancestor != "$owner" ]]; do
    ancestor=$(awk '/^PPid:/ {print $2}' "/proc/$ancestor/status") || return 96
    [[ $ancestor =~ ^[1-9][0-9]*$ ]] || return 96
  done
  [[ $ancestor == "$owner" && $(readlink "/proc/$owner/fd/8") == "$expected" ]] || return 96
  if flock -n "$expected" true; then return 96; fi
  node --input-type=module -e '
    import fs from "node:fs"; import path from "node:path";
    try {
    const [root,text,repo,spool]=process.argv.slice(1), args=JSON.parse(text);
    const owner=/^openpc-local-runtime:(openpc-local-e2e-[0-9a-f]{12}):([0-9a-f]{64})\n$/.exec(fs.readFileSync(path.join(root,".openpc-local-runtime-owner"),"utf8"));
    if(!owner||owner[1]!==`openpc-local-e2e-${owner[2].slice(0,12)}`||!Array.isArray(args)||args[0]!=="docker"||args[1]!=="compose")throw Error("fixture owner rejected");
    const projects=[],files=[];
    for(let i=2;i<args.length;i+=2){
      const [flag,value]=args.slice(i,i+2);
      if(typeof value!=="string"||value.includes("\0")||value.includes("\n"))throw Error("invalid compose argument");
      if(["-p","--project-name"].includes(flag))projects.push(value);
      else if(["-f","--file"].includes(flag)) {
        if(!path.isAbsolute(value)||fs.realpathSync(value)!==value||
          !(value===path.join(repo,"tests/fixtures/installation/compose.render.yaml")||value.startsWith(`${root}/`)))throw Error("foreign compose input");
        files.push(value);
      } else throw Error("unsupported compose option");
    }
    if(projects.length!==1||projects[0]!==owner[1]||new Set(files).size!==files.length||files.length===0)throw Error("fixture topology rejected");
    if(spool === "1") {
    if(!files.includes(path.join(root,"data/runtime-bootstrap/compose.json")))throw Error("spool overlay missing");
    const input=JSON.parse(fs.readFileSync(path.join(root,"evidence/runtime-bootstrap/discovery-credential-input.json")));
    if(input.rpcJournalEnospc?.ownerToken!==owner[2]||input.rpcJournalEnospc?.project!==owner[1])throw Error("fixture scope rejected");
    } else if(!files.includes(path.join(repo,"tests/fixtures/installation/compose.render.yaml")))throw Error("runtime base missing");
    process.stdout.write(args.join("\n"));
    } catch { console.error("OPENPC_RUNTIME_INPUTS|FAIL|compose-owner"); process.exit(96); }
  ' "$owned_root" "$compose_json" "$(git rev-parse --show-toplevel)" "$spool"
}

openpc_rpc_enospc_preflight() {
  local owned_root=$1 compose_json=$2 action=$3 encoded
  local -a command
  [[ $action =~ ^(prepare|inspect|resolve|retain|restore|cleanup)$ ]] || return 96
  encoded=$(openpc_owned_compose_preflight "$owned_root" "$compose_json" 1) || return
  mapfile -t command <<< "$encoded"
  [[ ${#command[@]} -ge 6 ]] || return 96
  # Inspection starts no service and changes no fixture state. Its caller admits
  # the actual next phase; preserve the owner/lock checks above for every action.
  if [[ $action != inspect && $action != retain && $action != restore && $action != cleanup ]]; then
    "${command[@]}" --profile astra05 config --format json | openpc_target_service_order \
      admin-web participant-service control-api control-worker rpc-provider signing-provider workload-issuer envoy oidc-emulator candidate-index-pg >/dev/null || return
  fi
}

openpc_rpc_enospc_present() {
  local input="$run_root/evidence/runtime-bootstrap/discovery-credential-input.json"
  [[ -e $input || -L $input ]] || return 3
  [[ -f $input && ! -L $input ]] || return 96
  node -e 'try {const v=JSON.parse(require("fs").readFileSync(process.argv[1]));process.exit(Object.hasOwn(v,"rpcJournalEnospc")?0:3)} catch {process.exit(96)}' "$input"
}

openpc_rpc_enospc_before_resume() {
  local detected command_json count
  if openpc_rpc_enospc_present; then :; else detected=$?; [[ $detected == 3 ]] && return 0; return "$detected"; fi
  # Restore this exact original overlay once, including when it is already in
  # an underlying network/target wrapper. Never create a replacement keeper.
  command_json=$(openpc_compose_json) || return
  count=$(node -e 'const args=JSON.parse(process.argv[1]),path=process.argv[2];let n=0;for(let i=2;i<args.length;i+=2)if(["-f","--file"].includes(args[i])&&args[i+1]===path)n++;process.stdout.write(String(n));' \
    "$command_json" "$run_root/data/runtime-bootstrap/compose.json") || return
  case "$count" in
    0) compose+=(-f "$run_root/data/runtime-bootstrap/compose.json") ;;
    1) ;;
    *) return 96 ;;
  esac
  node "$repository_root/tests/integration/runtime-fixtures/rpc-journal-enospc-runtime.mjs" inspect \
    "$run_root" "$(openpc_compose_json)" >/dev/null
}

openpc_rpc_enospc_on_exit() {
  local exit_status=$1 retain=0 result detected
  if openpc_rpc_enospc_present; then :; else detected=$?; [[ $detected == 3 ]] && return 0; return "$detected"; fi
  [[ $exit_status != 0 || ${OPENPC_LOCAL_RUNTIME_RETAIN_ENVIRONMENT:-0} == 1 ]] && retain=1
  # Validate/retain before any generic teardown. A failed inspection preserves
  # containers, keys and data; it never grants permission for broad cleanup.
  result=$(node "$repository_root/tests/integration/runtime-fixtures/rpc-journal-enospc-runtime.mjs" retain \
    "$run_root" "$(openpc_compose_json)") || return 99
  if [[ $retain == 1 ]]; then
    export OPENPC_LOCAL_RUNTIME_RETAIN_ENVIRONMENT=1
    openpc_rpc_enospc_retained=1
    printf 'OPENPC_RPC_ENOSPC_RUNTIME|retained|keeper=running-or-original-partial-state\n' >&2
    return 0
  fi
  "${compose[@]}" --profile astra05 rm --stop --force runtime-target >/dev/null || return 99
  result=$(node "$repository_root/tests/integration/runtime-fixtures/rpc-journal-enospc-runtime.mjs" cleanup \
    "$run_root" "$(openpc_compose_json)" 0 0) || return 99
  printf '%s' "$result" | node -e 'let s="";process.stdin.on("data",v=>s+=v).on("end",()=>{const v=JSON.parse(s);if(v.dataCleanupSafe!==true||v.disposition!=="released")process.exit(1)})' || return 99
}

# Child processes need the actual executable arguments, not the in-shell
# admission wrapper. Their own guarded entrypoints enforce inherited admission.
openpc_compose_json() {
  local -a command=("${compose[@]}")
  if [[ ${command[0]:-} == openpc_target_compose ]]; then
    command=("${openpc_target_compose_command[@]}" "${command[@]:1}")
  fi
  if [[ ${command[0]:-} == openpc_network_compose ]]; then
    # A command handoff is also used by fresh-input inspection. It must not
    # allocate an anchor before that owner's empty-project checks have passed.
    openpc_network_check before "${command[@]:1}" >/dev/null || return
    command=("${openpc_network_compose_command[@]}" "${command[@]:1}")
  fi
  [[ ${command[0]:-} == docker && ${command[1]:-} == compose ]] || return 96
  node -e 'process.stdout.write(JSON.stringify(process.argv.slice(1)))' "${command[@]}"
}
