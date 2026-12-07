# ORIGINAL snapshot: native_owner/examples/generated/n8_k64.manifest.json

Part 09; payload lines 1–508. These are original bytes, not revised code or review conclusions.

Source byte length: 10235; source SHA-256: `7211db91b37cac86177a441a600c9e5a2db9865afcb6befe5e20f5ac4b6a6d9a`.

Payload encoding: utf-8; payload bytes in this part: 10235; payload SHA-256: `7211db91b37cac86177a441a600c9e5a2db9865afcb6befe5e20f5ac4b6a6d9a`.

The exact payload starts immediately after the following marker; read the declared number of UTF-8 bytes for lossless reconstruction.

````text
<!-- PAYLOAD BEGIN -->
{
  "format": "veyra-owner-spike-1",
  "N": 8,
  "K": 64,
  "B": 128,
  "F": 112,
  "E": 128,
  "entry": 4096,
  "text_rva": 4096,
  "text_size": 536,
  "ro_size": 176,
  "functions": [
    {
      "name": "main",
      "start": 4096,
      "end": 4496
    },
    {
      "name": "clobber",
      "start": 4496,
      "end": 4588
    },
    {
      "name": "release",
      "start": 4588,
      "end": 4632
    }
  ],
  "labels": {
    "main": 4096,
    "body_start": 4184,
    "take": 4208,
    "view": 4240,
    "ptr": 4248,
    "spill_view": 4260,
    "spill_ptr": 4268,
    "overwrite_offset": 4272,
    "call_clobber": 4276,
    "reload_view": 4280,
    "reload_ptr": 4288,
    "read": 4292,
    "end_view": 4296,
    "put": 4300,
    "cleanup": 4320,
    "cleanup_entry": 4320,
    "loop": 4324,
    "next": 4368,
    "finished": 4376,
    "return": 4384,
    "epilogue": 4400,
    "fail_index": 4444,
    "fail_empty": 4456,
    "fail_offset": 4468,
    "stack_abort": 4492,
    "clobber": 4496,
    "clobber_body": 4504,
    "clobber_epilogue": 4576,
    "release": 4588,
    "release_body": 4596,
    "release_epilogue": 4620
  },
  "homes": {
    "view_base": 72,
    "view_length": 80,
    "ptr": 88
  },
  "fixups": [
    {
      "kind": "headroom_E_lo16",
      "section": "text",
      "offset": 0,
      "site_rva": 4096,
      "target": "main:E",
      "target_rva": null,
      "mask": 2097120,
      "signed": false,
      "scale": 1,
      "min": 0,
      "max": 65535,
      "pair": "main:E",
      "value": 128
    },
    {
      "kind": "headroom_E_hi16",
      "section": "text",
      "offset": 4,
      "site_rva": 4100,
      "target": "main:E",
      "target_rva": null,
      "mask": 2097120,
      "signed": false,
      "scale": 1,
      "min": 0,
      "max": 65535,
      "pair": "main:E",
      "value": 0
    },
    {
      "kind": "branch_cond19",
      "section": "text",
      "offset": 16,
      "site_rva": 4112,
      "target": "main:stack_abort",
      "target_rva": 4492,
      "mask": 16777184,
      "signed": true,
      "scale": 4,
      "min": -1048576,
      "max": 1048572,
      "pair": null,
      "value": 380
    },
    {
      "kind": "branch_cond19",
      "section": "text",
      "offset": 24,
      "site_rva": 4120,
      "target": "main:stack_abort",
      "target_rva": 4492,
      "mask": 16777184,
      "signed": true,
      "scale": 4,
      "min": -1048576,
      "max": 1048572,
      "pair": null,
      "value": 372
    },
    {
      "kind": "frame_F_lo16",
      "section": "text",
      "offset": 28,
      "site_rva": 4124,
      "target": "main:F",
      "target_rva": null,
      "mask": 2097120,
      "signed": false,
      "scale": 1,
      "min": 0,
      "max": 65535,
      "pair": "main:F",
      "value": 112
    },
    {
      "kind": "frame_F_hi16",
      "section": "text",
      "offset": 32,
      "site_rva": 4128,
      "target": "main:F",
      "target_rva": null,
      "mask": 2097120,
      "signed": false,
      "scale": 1,
      "min": 0,
      "max": 65535,
      "pair": "main:F",
      "value": 0
    },
    {
      "kind": "branch_cond19",
      "section": "text",
      "offset": 116,
      "site_rva": 4212,
      "target": "main:fail_index",
      "target_rva": 4444,
      "mask": 16777184,
      "signed": true,
      "scale": 4,
      "min": -1048576,
      "max": 1048572,
      "pair": null,
      "value": 232
    },
    {
      "kind": "branch_cond19",
      "section": "text",
      "offset": 132,
      "site_rva": 4228,
      "target": "main:fail_empty",
      "target_rva": 4456,
      "mask": 16777184,
      "signed": true,
      "scale": 4,
      "min": -1048576,
      "max": 1048572,
      "pair": null,
      "value": 228
    },
    {
      "kind": "branch_cond19",
      "section": "text",
      "offset": 156,
      "site_rva": 4252,
      "target": "main:fail_offset",
      "target_rva": 4468,
      "mask": 16777184,
      "signed": true,
      "scale": 4,
      "min": -1048576,
      "max": 1048572,
      "pair": null,
      "value": 216
    },
    {
      "kind": "call26",
      "section": "text",
      "offset": 180,
      "site_rva": 4276,
      "target": "function:clobber",
      "target_rva": 4496,
      "mask": 67108863,
      "signed": true,
      "scale": 4,
      "min": -134217728,
      "max": 134217724,
      "pair": null,
      "value": 220
    },
    {
      "kind": "branch_cond19",
      "section": "text",
      "offset": 232,
      "site_rva": 4328,
      "target": "main:finished",
      "target_rva": 4376,
      "mask": 16777184,
      "signed": true,
      "scale": 4,
      "min": -1048576,
      "max": 1048572,
      "pair": null,
      "value": 48
    },
    {
      "kind": "branch_cond19",
      "section": "text",
      "offset": 248,
      "site_rva": 4344,
      "target": "main:next",
      "target_rva": 4368,
      "mask": 16777184,
      "signed": true,
      "scale": 4,
      "min": -1048576,
      "max": 1048572,
      "pair": null,
      "value": 24
    },
    {
      "kind": "call26",
      "section": "text",
      "offset": 264,
      "site_rva": 4360,
      "target": "function:release",
      "target_rva": 4588,
      "mask": 67108863,
      "signed": true,
      "scale": 4,
      "min": -134217728,
      "max": 134217724,
      "pair": null,
      "value": 228
    },
    {
      "kind": "branch26",
      "section": "text",
      "offset": 276,
      "site_rva": 4372,
      "target": "main:loop",
      "target_rva": 4324,
      "mask": 67108863,
      "signed": true,
      "scale": 4,
      "min": -134217728,
      "max": 134217724,
      "pair": null,
      "value": -48
    },
    {
      "kind": "call26",
      "section": "text",
      "offset": 284,
      "site_rva": 4380,
      "target": "function:release",
      "target_rva": 4588,
      "mask": 67108863,
      "signed": true,
      "scale": 4,
      "min": -134217728,
      "max": 134217724,
      "pair": null,
      "value": 208
    },
    {
      "kind": "branch26",
      "section": "text",
      "offset": 300,
      "site_rva": 4396,
      "target": "main:epilogue",
      "target_rva": 4400,
      "mask": 67108863,
      "signed": true,
      "scale": 4,
      "min": -134217728,
      "max": 134217724,
      "pair": null,
      "value": 4
    },
    {
      "kind": "branch26",
      "section": "text",
      "offset": 356,
      "site_rva": 4452,
      "target": "main:cleanup_entry",
      "target_rva": 4320,
      "mask": 67108863,
      "signed": true,
      "scale": 4,
      "min": -134217728,
      "max": 134217724,
      "pair": null,
      "value": -132
    },
    {
      "kind": "branch26",
      "section": "text",
      "offset": 368,
      "site_rva": 4464,
      "target": "main:cleanup_entry",
      "target_rva": 4320,
      "mask": 67108863,
      "signed": true,
      "scale": 4,
      "min": -134217728,
      "max": 134217724,
      "pair": null,
      "value": -144
    },
    {
      "kind": "call26",
      "section": "text",
      "offset": 384,
      "site_rva": 4480,
      "target": "function:release",
      "target_rva": 4588,
      "mask": 67108863,
      "signed": true,
      "scale": 4,
      "min": -134217728,
      "max": 134217724,
      "pair": null,
      "value": 108
    },
    {
      "kind": "branch26",
      "section": "text",
      "offset": 392,
      "site_rva": 4488,
      "target": "main:cleanup_entry",
      "target_rva": 4320,
      "mask": 67108863,
      "signed": true,
      "scale": 4,
      "min": -134217728,
      "max": 134217724,
      "pair": null,
      "value": -168
    }
  ],
  "operations": [
    {
      "op": "take",
      "pc": 4208,
      "end": 4240,
      "line": 5
    },
    {
      "op": "view",
      "pc": 4240,
      "end": 4248,
      "line": 6
    },
    {
      "op": "ptr",
      "pc": 4248,
      "end": 4260,
      "line": 7
    },
    {
      "op": "spill_view",
      "pc": 4260,
      "end": 4268,
      "line": 8
    },
    {
      "op": "spill_ptr",
      "pc": 4268,
      "end": 4272,
      "line": 9
    },
    {
      "op": "overwrite_offset",
      "pc": 4272,
      "end": 4276,
      "line": 10,
      "value": 4095
    },
    {
      "op": "call_clobber",
      "pc": 4276,
      "end": 4280,
      "line": 11
    },
    {
      "op": "reload_view",
      "pc": 4280,
      "end": 4288,
      "line": 12
    },
    {
      "op": "reload_ptr",
      "pc": 4288,
      "end": 4292,
      "line": 13
    },
    {
      "op": "read",
      "pc": 4292,
      "end": 4296,
      "line": 14
    },
    {
      "op": "end_view",
      "pc": 4296,
      "end": 4300,
      "line": 15
    },
    {
      "op": "put",
      "pc": 4300,
      "end": 4320,
      "line": 16
    },
    {
      "op": "cleanup",
      "pc": 4320,
      "end": 4384,
      "line": 17
    },
    {
      "op": "return",
      "pc": 4384,
      "end": 4400,
      "line": 18
    }
  ],
  "stats": {
    "source_stream_iterations": 1,
    "source_body_entries": 1,
    "source_lines": 19,
    "source_line_visits": {
      "1": 1,
      "2": 1,
      "3": 1,
      "4": 1,
      "5": 1,
      "6": 1,
      "7": 1,
      "8": 1,
      "9": 1,
      "10": 1,
      "11": 1,
      "12": 1,
      "13": 1,
      "14": 1,
      "15": 1,
      "16": 1,
      "17": 1,
      "18": 1,
      "19": 1
    },
    "source_utf8_bytes": 298,
    "statements": 18,
    "tokens_consumed": 30,
    "max_transient_source_tokens": 10,
    "source_seek_calls": 0,
    "source_body_replays": 0,
    "finalizer_source_reads": 0,
    "retained_body_ast_nodes": 0,
    "retained_source_body_text_bytes": 0,
    "optimizer_passes": 0,
    "external_subprocess_invocations": 0,
    "emission_window_operations": 1,
    "native_instructions_committed": 134,
    "native_bytes_committed": 536,
    "patch_writes": 20,
    "source_operations_emitted": 14,
    "homes_allocated_at_source_encounter": 3,
    "source_sha256": "38c9b03bf864f70b9b842efdf58e97ae1000c8c79e044d23339b84cab4f8b7df",
    "text_bytes": 536,
    "elf_bytes": 4632,
    "fixup_count": 20,
    "function_count": 3,
    "local_bytes": 24,
    "retained_proof_debug_records": 14,
    "all_patch_fields_resolved": true,
    "generated_helper_instructions": 34
  }
}
<!-- PAYLOAD END -->
````
