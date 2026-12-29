#!/usr/bin/expect -f

log_user 0
set timeout 30
if {[gets stdin response_count_line] < 0 || ![string is integer -strict $response_count_line] || $response_count_line < 0} {
  puts stderr "i04-pkcs11-expect: exact response count is required"
  exit 1
}
set responses {}
for {set index 0} {$index < $response_count_line} {incr index} {
  if {[gets stdin response] < 0} {
    puts stderr "i04-pkcs11-expect: response stream ended early"
    exit 1
  }
  if {[string length $response] < 8} {
    puts stderr "i04-pkcs11-expect: signer-internal PIN response shorter than policy"
    exit 1
  }
  lappend responses $response
}
if {$argc == 0} {
  puts stderr "i04-pkcs11-expect: fixed command is required"
  exit 1
}

proc inspect_process {role process_id} {
  set forbidden 0
  foreach metadata_file [list cmdline environ] {
    set path "/proc/$process_id/$metadata_file"
    if {![file readable $path]} {
      puts stderr "i04-pkcs11-expect: process metadata disappeared before inspection"
      exit 1
    }
    set channel [open $path rb]
    set value [read $channel]
    close $channel
    if {[regexp -nocase {pkcs11:|pin-source|/custody|\.pin|SOFTHSM2_CONF} $value]} {
      set forbidden 1
    }
  }
  set mount_path "/proc/$process_id/mountinfo"
  if {![file readable $mount_path]} {
    puts stderr "i04-pkcs11-expect: process mountinfo disappeared before inspection"
    exit 1
  }
  set channel [open $mount_path r]
  set mountinfo [read $channel]
  close $channel
  set custody_mount [expr {[string first "/custody" $mountinfo] >= 0 ? "true" : "false"}]
  puts "OPENPC_I04_DESCENDANT_INSPECTION role=$role forbidden_metadata=$forbidden custody_mount=$custody_mount mountinfo_inspected=true"
  if {$forbidden} {
    puts stderr "i04-pkcs11-expect: descendant metadata contained a forbidden custody route"
    exit 1
  }
}

set response_index 0
set captured ""
spawn -noecho {*}$argv
inspect_process expect [pid]
inspect_process fixed-tool [exp_pid]
while {1} {
  expect {
    -re {PIN[^:\r\n]*: ?$} {
      append captured $expect_out(buffer)
      if {$response_index >= [llength $responses]} {
        puts stderr "i04-pkcs11-expect: unexpected additional PIN prompt"
        exit 1
      }
      send -- "[lindex $responses $response_index]\n"
      incr response_index
      exp_continue
    }
    eof {
      append captured $expect_out(buffer)
      break
    }
    timeout {
      puts stderr "i04-pkcs11-expect: fixed PKCS11 command timed out"
      exit 1
    }
  }
}
set child_status [wait]
if {$response_index != [llength $responses] || [lindex $child_status 3] != 0} {
  foreach secret $responses {
    set captured [string map [list $secret "REDACTED"] $captured]
  }
  puts stderr $captured
  puts stderr "i04-pkcs11-expect: fixed PKCS11 command failed closed (responses=[llength $responses], used=$response_index, child_status=[lindex $child_status 3])"
  exit 1
}
puts -nonewline $captured
