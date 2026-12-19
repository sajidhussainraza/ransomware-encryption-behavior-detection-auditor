# Checks

## Mass file modification not alerted

Key `mass_modification_alerted`, severity critical, weight 20. Bulk renames and writes are the clearest encryption signal. Fix: Alert on per-process mass file modification.

## Entropy spikes not monitored

Key `entropy_spikes_monitored`, severity critical, weight 18. Encrypted files show sudden high entropy. Fix: Monitor file entropy change on shares.

## Shadow-copy deletion not alerted

Key `shadow_copy_deletion_alerted`, severity high, weight 14. Recovery inhibition precedes or follows encryption. Fix: Alert on vssadmin, bcdedit and snapshot deletion.

## No canary files deployed

Key `canary_files_deployed`, severity high, weight 12. Without canaries, detection waits for real damage. Fix: Deploy monitored canary files on shares.

## Ransom-note drops not detected

Key `ransom_note_drops_detected`, severity high, weight 12. Note files in many folders confirm encryption. Fix: Detect ransom-note filenames and content patterns.

## Extension changes not tracked

Key `extension_change_tracking`, severity medium, weight 10. New extensions spread before anyone notices. Fix: Track sudden file-extension changes per host.

## Encryptor lineage not captured

Key `process_lineage_captured`, severity medium, weight 8. Unknown parent process slows containment. Fix: Capture process lineage for file-modification alerts.

## Encryption detection never drilled

Key `detection_drilled`, severity low, weight 6. Untested rules fail during the real event. Fix: Drill with safe simulated encryption markers.
