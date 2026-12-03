/*
 * Dedicated integration-test rule — NOT a production detection rule.
 *
 * It exists only to prove that the optional YARA rule-directory path works
 * against the harmless synthetic fixture
 * `netsentry_benign_fixture.elf` (SHA-256
 * d909f8d1b002942b0d0cf3df762cd7b8ed06bb4d027138060477c9a3032ce913).
 *
 * Do not add this directory to a production rule set. No YARA rules are
 * bundled or enabled by default by the application.
 */
rule NetSentry_Synthetic_Integration_Test
{
    meta:
        description = "Test-only rule for the harmless NetSentry synthetic ELF fixture"
        author = "NetSentry integration test"
        scope = "test-only; not production detection"
        sample_sha256 = "d909f8d1b002942b0d0cf3df762cd7b8ed06bb4d027138060477c9a3032ce913"

    strings:
        $marker = "NetSentry benign ELF fixture" ascii

    condition:
        $marker
}
