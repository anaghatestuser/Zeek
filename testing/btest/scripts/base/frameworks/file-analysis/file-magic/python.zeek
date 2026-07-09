# Unit-tests the Python bytecode file signatures in
# scripts/base/frameworks/files/magic/python.sig (the set finalized/reorganized
# by zeek/zeek#4095, which added the 3.8-3.14 magic numbers and split the Python
# signatures out of executable.sig into their own file). Each signature's
# minimal magic-byte prefix is fed to the file_magic() BIF and the returned
# mime_matches vector is recorded. file_magic() sends the raw string bytes
# straight through file_mgr->DetectMIME() -> rule_matcher->Match() -- the exact
# FILE_MAGIC rule-matcher DFA path these signatures compile into -- so a
# regression in any single python.sig regex shows up as a diff on exactly that
# row, with no pcap, protocol analyzer, or file-ID plumbing required.
#
# Adding coverage for a new Python bytecode version is one new row in the table
# below. Other magic/*.sig families can be covered by sibling files in this
# directory that replicate this same {note, input} harness (each re-declares the
# Case record and the zeek_init loop -- this is a copy-the-idiom pattern, there
# is no shared module to import).
#
# Determinism / why no canonifier: unlike identify_data() -- whose libmagic
# descriptive text carries a version-dependent "; charset=..." suffix that
# testing/btest/bifs/identify_data.zeek strips with sed -- file_magic() returns
# only the literal MIME strings from the matched signatures' `file-mime` lines,
# so no charset suffix is ever emitted and no canonifier is needed for the
# Python rows. Each crafted prefix is only 4 bytes, though, so in principle it
# could also match another loaded family (general.sig, or the libmagic-derived
# libmagic.sig, etc.) and add a secondary row. Printing the FULL mime_matches
# vector records that honestly. If the btest-generated baseline shows any
# non-python or libmagic-derived secondary row, filter it (or add a canonifier)
# so the baseline stays stable across libmagic versions. The baseline MUST be
# produced with `btest -u`/`-U`, never hand-authored.
#
# @TEST-EXEC: zeek -b %INPUT >output
# @TEST-EXEC: btest-diff output

# Pulls in base/frameworks/files/__load__.zeek -> `@load ./magic` ->
# magic/__load__.zeek's `@load-sigs ./python`, compiling python.sig into the
# rule matcher under bare mode.
@load base/frameworks/files

type Case: record {
	# The python.sig signature this row exercises (used as the print label so a
	# baseline diff points straight at the broken signature).
	note:  string;
	# Minimal leading bytes that satisfy that signature's file-magic regex: the
	# smallest byte that lands in its character class / alternation, followed by
	# the literal \x0d\x0a or \x0d\x0d\x0a terminator.
	input: string;
};

# One row per signature in magic/python.sig, in file order (17 total: Python 1,
# Python 2, and Python 3.0 through 3.14-prerelease).
global cases: vector of Case = {
	# file-magic /^(\xfc\xc4|\x99\x4e)\x0d\x0a/
	[$note="file-pyc-1",    $input="\xfc\xc4\x0d\x0a"],
	# file-magic /^(\x87\xc6|[\x2a\x2d]\xed|[\x3b\x45\x59\x63\x6d\x77\x81\x8b\x8c\x95\x9f\xa9\xb3\xc7\xd1\xdb\xe5\xef\xf9]\xf2|\x03\xf3)\x0d\x0a/
	[$note="file-pyc-2",    $input="\x03\xf3\x0d\x0a"],
	# file-magic /^([\xb8\xc2\xcc\xd6\xe0\xea\xf4\xf5\xff]\x0b|[\x09\x13\x1d\x1f\x27\x3b]\x0c)\x0d\x0a/
	[$note="file-pyc-3-0",  $input="\xff\x0b\x0d\x0a"],
	# file-magic /^[\x45\x4f]\x0c\x0d\x0a/
	[$note="file-pyc-3-1",  $input="\x45\x0c\x0d\x0a"],
	# file-magic /^[\x58\x62\x6c]\x0c\x0d\x0a/
	[$note="file-pyc-3-2",  $input="\x58\x0c\x0d\x0a"],
	# file-magic /^[\x76\x80\x94\x9e]\x0c\x0d\x0a/
	[$note="file-pyc-3-3",  $input="\x76\x0c\x0d\x0a"],
	# file-magic /^[\xb2\xcc\xc6\xd0\xda\xe4\xee]\x0c\x0d\x0a/
	[$note="file-pyc-3-4",  $input="\xb2\x0c\x0d\x0a"],
	# file-magic /^(\xf8\x0c|[\x02\x0c\x16\x17]\x0d)\x0d\x0a/
	[$note="file-pyc-3-5",  $input="\xf8\x0c\x0d\x0a"],
	# file-magic /^[\x20\x21\x2a-\x2d\x2f-\x33]\x0d\x0d\x0a/
	[$note="file-pyc-3-6",  $input="\x20\x0d\x0d\x0a"],
	# file-magic /^[\x3e-\x42]\x0d\x0d\x0a/
	[$note="file-pyc-3-7",  $input="\x3e\x0d\x0d\x0a"],
	# file-magic /^[\x48\x49\x52-\x55]\x0d\x0d\x0a/
	[$note="file-pyc-3-8",  $input="\x48\x0d\x0d\x0a"],
	# file-magic /^[\x5c-\x61]\x0d\x0d\x0a/
	[$note="file-pyc-3-9",  $input="\x5c\x0d\x0d\x0a"],
	# file-magic /^[\x66-\x6f]\x0d\x0d\x0a/
	[$note="file-pyc-3-10", $input="\x66\x0d\x0d\x0a"],
	# file-magic /^[\x7a-\xa7]\x0d\x0d\x0a/
	[$note="file-pyc-3-11", $input="\x7a\x0d\x0d\x0a"],
	# file-magic /^[\xac-\xcb]\x0d\x0d\x0a/
	[$note="file-pyc-3-12", $input="\xac\x0d\x0d\x0a"],
	# file-magic /^[\xde-\xf3]\x0d\x0d\x0a/
	[$note="file-pyc-3-13", $input="\xde\x0d\x0d\x0a"],
	# file-magic /^[\x10-\x19]\x0e\x0d\x0a/  (3.14 pre-release)
	[$note="file-pyc-3-14", $input="\x10\x0e\x0d\x0a"],
};

event zeek_init()
	{
	# Iterating a vector yields indices in ascending order, so the output ordering
	# is deterministic. Within a single file_magic() call, mime_matches is built
	# from a strength-keyed std::map ordered strongest-first (std::greater<>), then
	# lexicographically by MIME string (RuleMatcher.h) -- also deterministic.
	# Printing the full vector records strength, MIME, and any honest secondary
	# matches for the baseline.
	for ( i in cases )
		print cases[i]$note, file_magic(cases[i]$input);
	}
