# R1 revised checker: native_owner/admission_tests.py

Part 14; payload lines 325–349. These are R1 revised bytes for an informed follow-up review, not original code.

Source byte length: 17990; source SHA-256: `855e23c4d265fd9d2e23e100376db17c6b678f19f3c6e14bc41481ed837134fb`.

Payload encoding: utf-8; payload bytes in this part: 1524; payload SHA-256: `3b55478791dabb1e5fd52a0b39278c0eb2173992e1b3e96faabe23b346485804`.

The exact payload starts immediately after the following marker; read the declared number of UTF-8 bytes for lossless reconstruction.

````text
<!-- PAYLOAD BEGIN -->
                self.assert_source_result(result,2,offset)
                provenance=result['provenance']
                self.assertEqual(provenance['execution_mode'],'forced_rejected_probe')
                self.assertFalse(provenance['candidate_accepted'])
                self.assertTrue(provenance['reference_accepted'])
                self.assertEqual(provenance['shadow_source'],'verified_reference_verifier_result')
                self.assertEqual(provenance['reference_elf_sha256'],hashlib.sha256(self.elf).hexdigest())
                self.assertTrue(provenance['candidate_rejection_reasons'])

    def test_rejected_probe_failure_carries_distinct_provenance(self):
        mutant=bytearray(self.elf)
        read=struct.unpack_from('<I',self.elf,self.manifest['labels']['read'])[0]
        struct.pack_into('<I',mutant,self.manifest['labels']['end_view'],read)
        with self.assertRaisesRegex(RejectedProbeFailure,'forced rejected probe: buffer read without live view') as caught:
            execute_rejected_probe(bytes(mutant),self.manifest,self.arena,2,7,
                reference_elf=self.elf,reference_manifest=self.manifest,
                expected_interface=self.expected)
        provenance=caught.exception.provenance
        self.assertEqual(provenance['execution_mode'],'forced_rejected_probe')
        self.assertFalse(provenance['candidate_accepted'])
        self.assertEqual(provenance['shadow_source'],'verified_reference_verifier_result')


if __name__=='__main__':
    unittest.main()
<!-- PAYLOAD END -->
````
