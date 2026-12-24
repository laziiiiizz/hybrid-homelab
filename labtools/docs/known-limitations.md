# Known limitations (hl-detect 0.1.0)

1. Synthetic only. No rule has seen a real Windows or Linux log. Field lists for 4728/4729/4733/4756/4757/4722/4724/4725/4726/4794 are inferred from the subcategory docs, not read event by event.
2. Linux line formats other than sudo are representative upstream wording; confirm against the Linux host's journal. Distribution and version differences are not covered.
3. Alloy's windowsevent log-line format is not in Grafana's documentation, so the mapping from a shipped line to this fixture shape is not built. HL-02 keeps only source, event_id and host labels, so LogQL rules will need line parsing.
4. HL-DET-010 record-id gaps are opt-in per stream (`record_gap_streams`) because a filtered collector creates false gaps. Which component owns this check is not decided.
5. HL-DET-008 counts 4625, sshd failures, 4771 with status 0x18 and 4776 with 0xC000006A or 0xC0000064. Each event type is counted on its own, because a DC writes 4625 and 4776 for the same bad logon; guesses spread across protocols can stay under the threshold. The 4771 and 4776 field lists are inferred, not checked against a real DC log. No password-spraying view (one source, many accounts).
6. HL-DET-003 skips privileged groups (HL-DET-001 pages instead), so the correlator gets no approval check for Domain Admins changes.
7. Host identity: dedupe and streams key on `host`, which must be a unique host name, never a role.
8. Dedupe keeps the earliest copy; a conflicting copy raises HL-DET-011 but which copy is genuine is not decided.

## Identity (hl_identity)
9. Directory columns use Get-ADUser property names, but no real export has been tested. Group membership needs a small custom export script (`GroupSID,GroupName,MemberSID`), because Get-ADGroupMember has no group column.
10. An employee is a leaver from terminationDate 00:00 UTC. If HR means "last working day", IAM-001 fires a day early. Confirm with the IGA owner.
11. Nested groups need an owner to be reviewable; a campaign containing a nested group row stays blocked (UNASSIGNED) until groups get owners in the registry.
12. The revocation verifier checks direct and nested membership in exports. It does not prove the IGA tool sent the change; that remains the IGA evidence pack's job.
13. The account registry (`account_registry.csv`) is a proposed lab convention, not an existing file.

## DR (hl_dr)
14. manifest.json keys are provisional until the IGA ad-proof layout is known. Run metadata (clock offsets, versions) is not modelled yet.
15. Restore evidence files are hashed, not interpreted: a check marked passed with a matching evidence file is trusted.
16. The failure scenario catalog is PROPOSED; no recovery has been run.
